//! Integration tests for deterministic packing, incremental rebuilds, compression, encryption,
//! tamper detection, and runtime reading.

use std::{
    fmt, fs,
    io::SeekFrom,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use bevy_app::{App, TaskPoolPlugin};
use bevy_asset::{
    Asset, AssetApp, AssetLoader, AssetPlugin, AssetServer, Assets, AsyncSeekExt, Handle,
    LoadContext,
    io::{AssetReader, AssetReaderError, Reader},
};
use bevy_exto_assets::{
    Compression, DEFAULT_BUCKETS, DEFAULT_EXTENSION, Encryption, EncryptionKey, ExtoAssetPlugin,
    ExtoAssetReader, ExtoConfig, bucket_for_path, pack,
};
use bevy_reflect::TypePath;
use futures_lite::{StreamExt, future::block_on};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "encryption")]
const KEY_A_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
#[cfg(feature = "encryption")]
const KEY_B_B64: &str = "7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u4=";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bevy_exto_assets_{label}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_asset(root: &Path, rel: &str, contents: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, contents).unwrap();
}

#[cfg(feature = "encryption")]
fn key_a() -> EncryptionKey {
    EncryptionKey::from_base64(KEY_A_B64).unwrap()
}

#[cfg(feature = "encryption")]
fn key_b() -> EncryptionKey {
    EncryptionKey::from_base64(KEY_B_B64).unwrap()
}

fn read_all_bytes(reader: &ExtoAssetReader, path: &str) -> Vec<u8> {
    block_on(async {
        let mut bytes = Vec::new();
        reader
            .read(Path::new(path))
            .await
            .unwrap()
            .read_to_end(&mut bytes)
            .await
            .unwrap();
        bytes
    })
}

#[cfg(feature = "compression")]
fn bucket_total_size(dir: &Path, buckets: usize, ext: &str) -> u64 {
    (0..buckets)
        .map(|i| fs::metadata(dir.join(format!("{i}.{ext}"))).unwrap().len())
        .sum()
}

fn assert_deterministic_pack(label: &str, cfg_a: &ExtoConfig, cfg_b: &ExtoConfig) {
    let tmp = TempDir::new(label);
    let assets_a = tmp.path().join("assets_a");
    let assets_b = tmp.path().join("assets_b");

    let repetitive = b"repeatable-asset-data-".repeat(128);
    let files = [
        ("alpha.txt", b"hello".as_slice()),
        ("empty.bin", b"".as_slice()),
        ("subdir/beta.txt", repetitive.as_slice()),
        ("açèt.txt", b"unicode".as_slice()),
        ("subdir/deep/gamma.bin", &[0, 1, 2, 3, 255]),
    ];
    for (rel, data) in files {
        write_asset(&assets_a, rel, data);
    }
    for (rel, data) in files.into_iter().rev() {
        write_asset(&assets_b, rel, data);
    }

    pack(&assets_a, cfg_a).unwrap();
    pack(&assets_b, cfg_b).unwrap();

    for idx in 0..cfg_a.buckets().get() {
        let ext = cfg_a.extension();
        let bytes_a = fs::read(cfg_a.output_dir().join(format!("{idx}.{ext}"))).unwrap();
        let bytes_b = fs::read(cfg_b.output_dir().join(format!("{idx}.{ext}"))).unwrap();
        assert_eq!(bytes_a, bytes_b, "bucket {idx} differed");
    }
}

#[test]
fn packing_is_bit_for_bit_deterministic() {
    let tmp = TempDir::new("deterministic_default");
    let out_a = tmp.path().join("out_a");
    let out_b = tmp.path().join("out_b");
    let cfg_a = ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, &out_a).unwrap();
    let cfg_b = ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, &out_b).unwrap();
    assert_deterministic_pack("deterministic_default_assets", &cfg_a, &cfg_b);

    let out_plain_a = tmp.path().join("plain_a");
    let out_plain_b = tmp.path().join("plain_b");
    let plain_a = ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, &out_plain_a)
        .unwrap()
        .with_compression(Compression::None)
        .unwrap();
    let plain_b = ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, &out_plain_b)
        .unwrap()
        .with_compression(Compression::None)
        .unwrap();
    assert_deterministic_pack("deterministic_plain_assets", &plain_a, &plain_b);
}

#[cfg(feature = "encryption")]
#[test]
fn packing_with_encryption_is_bit_for_bit_deterministic() {
    let tmp = TempDir::new("deterministic_encrypted");
    let out_a = tmp.path().join("out_a");
    let out_b = tmp.path().join("out_b");
    let cfg_a = ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, &out_a)
        .unwrap()
        .with_encryption(Encryption::AesGcmSiv(key_a()))
        .unwrap();
    let cfg_b = ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, &out_b)
        .unwrap()
        .with_encryption(Encryption::AesGcmSiv(key_a()))
        .unwrap();
    assert_deterministic_pack("deterministic_encrypted_assets", &cfg_a, &cfg_b);
}

#[test]
fn incremental_rebuild_only_rewrites_affected_bucket() {
    let tmp = TempDir::new("incremental");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("out");

    for i in 0..24 {
        write_asset(
            &assets,
            &format!("item_{i:02}.txt"),
            format!("payload-{i}-{}", "abc".repeat(32)).as_bytes(),
        );
    }

    let cfg = ExtoConfig::new(8, "gamedat", &out).unwrap();
    let initial = pack(&assets, &cfg).unwrap();
    assert_eq!(initial.rebuilt_buckets, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(initial.skipped_buckets, Vec::<usize>::new());
    assert_eq!(initial.total_assets, 24);

    // Unchanged pack skips every bucket.
    let noop = pack(&assets, &cfg).unwrap();
    assert_eq!(noop.rebuilt_buckets, Vec::<usize>::new());
    assert_eq!(noop.skipped_buckets, vec![0, 1, 2, 3, 4, 5, 6, 7]);

    // Adding one asset rebuilds only its single bucket.
    let added = "subdir/new_asset.txt";
    let added_bucket = bucket_for_path(added, NonZeroUsize::new(8).unwrap());
    let before_bytes: Vec<Vec<u8>> = (0..8)
        .map(|i| fs::read(out.join(format!("{i}.gamedat"))).unwrap())
        .collect();
    write_asset(&assets, added, b"brand new");

    let on_add = pack(&assets, &cfg).unwrap();
    assert_eq!(on_add.rebuilt_buckets, vec![added_bucket]);
    assert_eq!(on_add.skipped_buckets.len(), 7);
    assert!(!on_add.skipped_buckets.contains(&added_bucket));
    for (idx, prev) in before_bytes.iter().enumerate() {
        let now = fs::read(out.join(format!("{idx}.gamedat"))).unwrap();
        if idx == added_bucket {
            assert_ne!(&now, prev);
        } else {
            assert_eq!(&now, prev);
        }
    }

    // Modifying one asset rebuilds only that bucket.
    write_asset(&assets, added, b"modified content");
    let on_edit = pack(&assets, &cfg).unwrap();
    assert_eq!(on_edit.rebuilt_buckets, vec![added_bucket]);
    assert_eq!(on_edit.skipped_buckets.len(), 7);

    // Deleting that asset rebuilds only that bucket, and the reader no longer sees it.
    fs::remove_file(assets.join(added)).unwrap();
    let on_delete = pack(&assets, &cfg).unwrap();
    assert_eq!(on_delete.rebuilt_buckets, vec![added_bucket]);
    assert_eq!(on_delete.skipped_buckets.len(), 7);

    let reader = ExtoAssetReader::open(cfg).unwrap();
    assert!(matches!(
        block_on(reader.read(Path::new(added))),
        Err(AssetReaderError::NotFound(_))
    ));
}

#[cfg(all(feature = "compression", feature = "encryption"))]
#[test]
fn incremental_rebuild_with_compression_encryption_and_config_changes() {
    let tmp = TempDir::new("incremental_full");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("out");

    for i in 0..20 {
        write_asset(
            &assets,
            &format!("textures/tile_{i:02}.dat"),
            format!("pixel-row-{i}-{}", "RGBA".repeat(64)).as_bytes(),
        );
    }

    let cfg = ExtoConfig::new(8, "gamedat", &out)
        .unwrap()
        .with_compression(Compression::Zstd(3))
        .unwrap()
        .with_encryption(Encryption::AesGcmSiv(key_a()))
        .unwrap();

    let first = pack(&assets, &cfg).unwrap();
    assert_eq!(first.rebuilt_buckets.len(), 8);

    // No-op skips all 8 encrypted+compressed buckets.
    let noop = pack(&assets, &cfg).unwrap();
    assert_eq!(noop.rebuilt_buckets, Vec::<usize>::new());
    assert_eq!(noop.skipped_buckets.len(), 8);

    // Adding one asset rebuilds only its bucket.
    let added = "audio/click.wav";
    let added_bucket = bucket_for_path(added, NonZeroUsize::new(8).unwrap());
    write_asset(&assets, added, b"RIFF-fake-wave-data");
    let on_add = pack(&assets, &cfg).unwrap();
    assert_eq!(on_add.rebuilt_buckets, vec![added_bucket]);
    assert_eq!(on_add.skipped_buckets.len(), 7);

    // Changing compression level invalidates and rebuilds all buckets.
    let cfg_level7 = cfg.with_compression(Compression::Zstd(7)).unwrap();
    let on_level = pack(&assets, &cfg_level7).unwrap();
    assert_eq!(on_level.rebuilt_buckets.len(), 8);

    // Rotating the encryption key invalidates and rebuilds all buckets.
    let cfg_key_b = cfg_level7
        .clone()
        .with_encryption(Encryption::AesGcmSiv(key_b()))
        .unwrap();
    let on_rotate = pack(&assets, &cfg_key_b).unwrap();
    assert_eq!(on_rotate.rebuilt_buckets.len(), 8);

    // Old key fails to open rotated buckets; new key reads every asset cleanly.
    assert!(ExtoAssetReader::open(cfg_level7).is_err());
    let reader = ExtoAssetReader::open(cfg_key_b).unwrap();
    assert_eq!(read_all_bytes(&reader, added), b"RIFF-fake-wave-data");
}

#[test]
fn custom_config_and_stale_bucket_cleanup() {
    let tmp = TempDir::new("cleanup");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("out");
    write_asset(&assets, "hello.txt", b"hi");

    let cfg4 = ExtoConfig::new(4, "pak", &out).unwrap();
    pack(&assets, &cfg4).unwrap();
    for idx in 0..4 {
        assert!(out.join(format!("{idx}.pak")).is_file());
    }

    // Unrelated non-EXTO file with a numeric stem must never be deleted.
    let user_file = out.join("99.pak");
    fs::write(&user_file, b"USERDATA").unwrap();

    // Shrinking bucket count removes stale EXTO buckets 2 and 3.
    let cfg2 = ExtoConfig::new(2, "pak", &out).unwrap();
    let shrink = pack(&assets, &cfg2).unwrap();
    assert_eq!(shrink.removed_stale, 2);
    assert!(out.join("0.pak").is_file());
    assert!(out.join("1.pak").is_file());
    assert!(!out.join("2.pak").exists());
    assert!(!out.join("3.pak").exists());
    assert!(user_file.is_file());

    // Changing extension cleans up old EXTO buckets with the previous extension.
    let cfg_ext = ExtoConfig::new(2, "custom", &out).unwrap();
    let rename_ext = pack(&assets, &cfg_ext).unwrap();
    assert_eq!(rename_ext.removed_stale, 2);
    assert!(out.join("0.custom").is_file());
    assert!(out.join("1.custom").is_file());
    assert!(!out.join("0.pak").exists());
    assert!(!out.join("1.pak").exists());
    assert!(user_file.is_file());
}

fn verify_reader_semantics(cfg: ExtoConfig, assets: &Path) {
    let large_text = "The quick brown fox jumps over the lazy dog.\n".repeat(256);
    // Pseudo-random incompressible bytes (simple deterministic LCG).
    let incompressible: Vec<u8> = (0_u32..512)
        .map(|i| {
            let v = i.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            u8::try_from((v >> 24) & 0xff).unwrap()
        })
        .collect();

    write_asset(assets, "example.test", b"hello world");
    write_asset(assets, "example.test.meta", b"(meta: true)");
    write_asset(assets, "empty.bin", b"");
    write_asset(assets, "large.txt", large_text.as_bytes());
    write_asset(assets, "noise.bin", &incompressible);
    write_asset(assets, "README", b"no extension");
    write_asset(assets, "README.meta", b"(readme_meta: true)");
    write_asset(assets, ".hidden", b"secret");
    write_asset(assets, "açèt.test", b"special");
    write_asset(assets, "subdir/one.test", b"1");
    write_asset(assets, "subdir/two.test", b"2");
    write_asset(assets, "subdir/deep/three.test", b"3");

    pack(assets, &cfg).unwrap();
    let reader = ExtoAssetReader::open(cfg).unwrap();

    block_on(async {
        // Read + seek check.
        let mut handle = reader.read(Path::new("example.test")).await.unwrap();
        let seekable = handle.seekable().unwrap();
        seekable.seek(SeekFrom::Start(6)).await.unwrap();
        let mut tail = Vec::new();
        seekable.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"world");

        // Empty, large compressible, and incompressible payloads round-trip accurately.
        assert_eq!(read_all_bytes(&reader, "empty.bin"), b"");
        assert_eq!(read_all_bytes(&reader, "large.txt"), large_text.as_bytes());
        assert_eq!(read_all_bytes(&reader, "noise.bin"), incompressible);

        // Meta files for extensioned and extensionless paths.
        let meta = reader
            .read_meta_bytes(Path::new("example.test"))
            .await
            .unwrap();
        assert_eq!(meta, b"(meta: true)");
        let readme_meta = reader.read_meta_bytes(Path::new("README")).await.unwrap();
        assert_eq!(readme_meta, b"(readme_meta: true)");

        // Unicode and hidden files remain directly readable.
        assert_eq!(read_all_bytes(&reader, "açèt.test"), b"special");
        assert_eq!(read_all_bytes(&reader, ".hidden"), b"secret");

        // Directory queries match Bevy's FileAssetReader semantics.
        assert!(reader.is_directory(Path::new("")).await.unwrap());
        assert!(reader.is_directory(Path::new("subdir")).await.unwrap());
        assert!(reader.is_directory(Path::new("subdir/")).await.unwrap());
        assert!(reader.is_directory(Path::new("subdir/deep")).await.unwrap());
        assert!(
            !reader
                .is_directory(Path::new("example.test"))
                .await
                .unwrap()
        );
        assert!(!reader.is_directory(Path::new("missing")).await.unwrap());

        let root_entries: Vec<PathBuf> = reader
            .read_directory(Path::new(""))
            .await
            .unwrap()
            .collect()
            .await;
        assert_eq!(
            root_entries,
            vec![
                PathBuf::from("README"),
                PathBuf::from("açèt.test"),
                PathBuf::from("empty.bin"),
                PathBuf::from("example.test"),
                PathBuf::from("large.txt"),
                PathBuf::from("noise.bin"),
                PathBuf::from("subdir"),
            ]
        );

        let subdir_entries: Vec<PathBuf> = reader
            .read_directory(Path::new("subdir"))
            .await
            .unwrap()
            .collect()
            .await;
        assert_eq!(
            subdir_entries,
            vec![
                PathBuf::from("subdir/deep"),
                PathBuf::from("subdir/one.test"),
                PathBuf::from("subdir/two.test"),
            ]
        );

        assert!(matches!(
            reader.read_directory(Path::new("example.test")).await,
            Err(AssetReaderError::NotFound(_))
        ));
    });
}

#[test]
fn reader_handles_read_meta_directories_and_seeking_across_modes() {
    // Plain (no compression, no encryption).
    let tmp_plain = TempDir::new("reader_plain");
    let cfg_plain = ExtoConfig::new(8, "gamedat", tmp_plain.path().join("out"))
        .unwrap()
        .with_compression(Compression::None)
        .unwrap();
    verify_reader_semantics(cfg_plain, &tmp_plain.path().join("assets"));

    // Compression only.
    #[cfg(feature = "compression")]
    {
        let tmp_zstd = TempDir::new("reader_zstd");
        let cfg_zstd = ExtoConfig::new(8, "gamedat", tmp_zstd.path().join("out"))
            .unwrap()
            .with_compression(Compression::Zstd(3))
            .unwrap();
        verify_reader_semantics(cfg_zstd, &tmp_zstd.path().join("assets"));
    }

    // Encryption only.
    #[cfg(feature = "encryption")]
    {
        let tmp_enc = TempDir::new("reader_enc");
        let cfg_enc = ExtoConfig::new(8, "gamedat", tmp_enc.path().join("out"))
            .unwrap()
            .with_compression(Compression::None)
            .unwrap()
            .with_encryption(Encryption::AesGcmSiv(key_a()))
            .unwrap();
        verify_reader_semantics(cfg_enc, &tmp_enc.path().join("assets"));
    }

    // Compression + encryption together (including empty buckets).
    #[cfg(all(feature = "compression", feature = "encryption"))]
    {
        let tmp_both = TempDir::new("reader_both");
        let cfg_both = ExtoConfig::new(16, "gamedat", tmp_both.path().join("out"))
            .unwrap()
            .with_compression(Compression::Zstd(3))
            .unwrap()
            .with_encryption(Encryption::AesGcmSiv(key_a()))
            .unwrap();
        verify_reader_semantics(cfg_both, &tmp_both.path().join("assets"));
    }
}

#[cfg(feature = "compression")]
#[test]
fn zstd_compression_reduces_bucket_size_for_compressible_assets() {
    let tmp = TempDir::new("zstd_ratio");
    let assets = tmp.path().join("assets");
    let out_plain = tmp.path().join("plain");
    let out_zstd = tmp.path().join("zstd");

    let text = "bevy_exto_assets structured_zstd compression benchmark text.\n".repeat(500);
    write_asset(&assets, "dialogue/chapter_01.txt", text.as_bytes());
    write_asset(&assets, "dialogue/chapter_02.txt", text.as_bytes());

    let cfg_plain = ExtoConfig::new(4, "gamedat", &out_plain)
        .unwrap()
        .with_compression(Compression::None)
        .unwrap();
    let cfg_zstd = ExtoConfig::new(4, "gamedat", &out_zstd)
        .unwrap()
        .with_compression(Compression::Zstd(3))
        .unwrap();

    pack(&assets, &cfg_plain).unwrap();
    pack(&assets, &cfg_zstd).unwrap();

    let plain_size = bucket_total_size(&out_plain, 4, "gamedat");
    let zstd_size = bucket_total_size(&out_zstd, 4, "gamedat");
    assert!(
        zstd_size < plain_size / 5,
        "expected strong compression ratio: plain={plain_size}, zstd={zstd_size}"
    );
}

#[cfg(feature = "encryption")]
#[test]
fn encryption_hides_paths_and_payloads_and_rejects_tampering_or_wrong_key() {
    let tmp = TempDir::new("encryption_security");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("out");

    let secret_path = "secrets/final_boss_twist.txt";
    let secret_body = b"SUPER_SECRET_FINAL_BOSS_DIALOGUE_99999";
    write_asset(&assets, secret_path, secret_body);
    write_asset(&assets, "public/readme.txt", b"hello player");

    let cfg = ExtoConfig::new(4, "gamedat", &out)
        .unwrap()
        .with_encryption(Encryption::AesGcmSiv(key_a()))
        .unwrap();
    pack(&assets, &cfg).unwrap();

    // Neither asset paths nor plaintext payloads appear anywhere in packed bucket files.
    for idx in 0..4 {
        let raw = fs::read(out.join(format!("{idx}.gamedat"))).unwrap();
        assert!(
            !raw.windows(secret_path.len())
                .any(|w| w == secret_path.as_bytes()),
            "secret path leaked in bucket {idx}"
        );
        assert!(
            !raw.windows(secret_body.len()).any(|w| w == secret_body),
            "secret payload leaked in bucket {idx}"
        );
    }

    // Wrong key rejected.
    let wrong_key_cfg = cfg
        .clone()
        .with_encryption(Encryption::AesGcmSiv(key_b()))
        .unwrap();
    assert!(ExtoAssetReader::open(wrong_key_cfg).is_err());

    // Missing key rejected.
    let unencrypted_cfg = cfg.clone().with_encryption(Encryption::None).unwrap();
    assert!(ExtoAssetReader::open(unencrypted_cfg).is_err());

    // Downgrade protection: unencrypted buckets rejected when encryption is configured.
    let plain_out = tmp.path().join("plain_out");
    let plain_cfg = ExtoConfig::new(4, "gamedat", &plain_out).unwrap();
    pack(&assets, &plain_cfg).unwrap();
    let expecting_encrypted = plain_cfg
        .with_encryption(Encryption::AesGcmSiv(key_a()))
        .unwrap();
    assert!(ExtoAssetReader::open(expecting_encrypted).is_err());

    // Swapping two buckets (0 <-> 1) fails TOC AAD authentication.
    let b0_path = out.join("0.gamedat");
    let b1_path = out.join("1.gamedat");
    let b0_orig = fs::read(&b0_path).unwrap();
    let b1_orig = fs::read(&b1_path).unwrap();
    fs::write(&b0_path, &b1_orig).unwrap();
    fs::write(&b1_path, &b0_orig).unwrap();
    assert!(ExtoAssetReader::open(cfg.clone()).is_err());
    fs::write(&b0_path, &b0_orig).unwrap();
    fs::write(&b1_path, &b1_orig).unwrap();

    // Flipping a byte in the encrypted payload fails entry AEAD authentication on read.
    // `secret_path` sorts after `public/readme.txt`, so `toc_offset - 1` is always inside
    // `secret_path`'s ciphertext even if both paths hash to the same bucket.
    let secret_bucket = bucket_for_path(secret_path, NonZeroUsize::new(4).unwrap());
    let secret_bucket_path = out.join(format!("{secret_bucket}.gamedat"));
    let mut tampered = fs::read(&secret_bucket_path).unwrap();
    let toc_offset =
        usize::try_from(u64::from_le_bytes(tampered[48..56].try_into().unwrap())).unwrap();
    tampered[toc_offset - 1] ^= 0x01;
    fs::write(&secret_bucket_path, &tampered).unwrap();

    let reader = ExtoAssetReader::open(cfg).unwrap();
    assert!(block_on(reader.read(Path::new(secret_path))).is_err());
}

#[test]
fn rejects_corrupt_and_truncated_buckets() {
    let tmp = TempDir::new("corrupt");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("out");
    write_asset(&assets, "data.txt", b"hello world");

    let cfg = ExtoConfig::new(2, "gamedat", &out).unwrap();
    pack(&assets, &cfg).unwrap();

    // Bad magic.
    let b0 = out.join("0.gamedat");
    let original = fs::read(&b0).unwrap();
    let mut bad_magic = original.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    fs::write(&b0, &bad_magic).unwrap();
    assert!(ExtoAssetReader::open(cfg.clone()).is_err());

    // Unsupported format version.
    let mut bad_version = original.clone();
    bad_version[4..8].copy_from_slice(&99_u32.to_le_bytes());
    fs::write(&b0, &bad_version).unwrap();
    assert!(ExtoAssetReader::open(cfg.clone()).is_err());

    // Truncated bucket (TOC cut off).
    let target_bucket = bucket_for_path("data.txt", NonZeroUsize::new(2).unwrap());
    fs::write(&b0, &original).unwrap();
    let target_path = out.join(format!("{target_bucket}.gamedat"));
    let target_bytes = fs::read(&target_path).unwrap();
    fs::write(&target_path, &target_bytes[..target_bytes.len() - 1]).unwrap();
    assert!(ExtoAssetReader::open(cfg).is_err());
}

#[cfg(not(feature = "compression"))]
#[test]
fn zstd_rejected_when_compression_feature_disabled() {
    let cfg = ExtoConfig::new(4, "gamedat", "exto").unwrap();
    assert_eq!(cfg.compression(), Compression::None);
    assert!(cfg.with_compression(Compression::Zstd(3)).is_err());
}

#[cfg(feature = "encryption")]
#[test]
fn plugin_with_encryption_key_uses_baked_settings_and_attaches_key() {
    let key = key_a();
    let plugin = ExtoAssetPlugin::with_encryption_key(key.clone()).unwrap();
    let baked = ExtoConfig::from_build();
    assert_eq!(plugin.config().buckets(), baked.buckets());
    assert_eq!(plugin.config().extension(), baked.extension());
    assert_eq!(plugin.config().output_dir(), baked.output_dir());
    assert_eq!(plugin.config().compression(), baked.compression());
    assert_eq!(plugin.config().encryption(), &Encryption::AesGcmSiv(key));
}

#[cfg(not(feature = "encryption"))]
#[test]
fn encryption_rejected_when_encryption_feature_disabled() {
    let cfg = ExtoConfig::new(4, "gamedat", "exto").unwrap();
    let key = EncryptionKey::from_bytes([0x42; 32]);
    assert!(
        cfg.with_encryption(Encryption::AesGcmSiv(key.clone()))
            .is_err()
    );
    assert!(ExtoAssetPlugin::with_encryption_key(key).is_err());
}

#[derive(Asset, TypePath, Debug)]
struct TextAsset(String);

#[derive(Default, TypePath)]
struct TextAssetLoader;

#[derive(Debug)]
struct LoadErr(String);

impl fmt::Display for LoadErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoadErr {}

impl AssetLoader for TextAssetLoader {
    type Asset = TextAsset;
    type Settings = ();
    type Error = LoadErr;

    async fn load(
        &self,
        reader: &mut dyn Reader,
        _settings: &(),
        _load_context: &mut LoadContext<'_>,
    ) -> Result<Self::Asset, Self::Error> {
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .await
            .map_err(|err| LoadErr(err.to_string()))?;
        String::from_utf8(bytes)
            .map(TextAsset)
            .map_err(|err| LoadErr(err.to_string()))
    }

    fn extensions(&self) -> &[&str] {
        &["test"]
    }
}

#[test]
fn loads_packed_assets_through_bevy_asset_server() {
    let tmp = TempDir::new("bevy_app");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("packed");

    let long_nested = "nested asset payload ".repeat(100);
    write_asset(&assets, "example.test", b"hello from bucket");
    write_asset(&assets, "açèt.test", b"with accents");
    write_asset(&assets, "subdir/other.test", long_nested.as_bytes());

    let cfg = ExtoConfig::new(5, "dat", &out).unwrap();
    #[cfg(feature = "encryption")]
    let cfg = cfg.with_encryption(Encryption::AesGcmSiv(key_a())).unwrap();
    pack(&assets, &cfg).unwrap();

    let mut app = App::new();
    app.add_plugins((
        TaskPoolPlugin::default(),
        ExtoAssetPlugin::new(cfg),
        AssetPlugin::default(),
    ))
    .init_asset::<TextAsset>()
    .init_asset_loader::<TextAssetLoader>();
    app.finish();

    let server = app.world().resource::<AssetServer>();
    let h1: Handle<TextAsset> = server.load("example.test");
    let h2: Handle<TextAsset> = server.load("açèt.test");
    let h3: Handle<TextAsset> = server.load("subdir/other.test");

    for _ in 0..20 {
        app.update();
        let store = app.world().resource::<Assets<TextAsset>>();
        if store.get(&h1).is_some() && store.get(&h2).is_some() && store.get(&h3).is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    let store = app.world().resource::<Assets<TextAsset>>();
    assert_eq!(store.get(&h1).unwrap().0, "hello from bucket");
    assert_eq!(store.get(&h2).unwrap().0, "with accents");
    assert_eq!(store.get(&h3).unwrap().0, long_nested);
}

#[test]
fn parallel_pack_into_same_output_dir_does_not_clobber_buckets() {
    let tmp = TempDir::new("parallel_pack");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("packed");

    let payload_a = vec![b'A'; 128 * 1024];
    let payload_b = (0..64 * 1024_usize)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect::<Vec<_>>();
    write_asset(&assets, "a.bin", &payload_a);
    write_asset(&assets, "b.bin", &payload_b);
    write_asset(&assets, "nested/c.txt", b"concurrent bucket test");

    let cfg = ExtoConfig::new(2, "gamedat", &out).unwrap();
    let worker_count = 6_usize;

    for _round in 0..4 {
        let _ = fs::remove_dir_all(&out);
        let barrier = std::sync::Barrier::new(worker_count);
        std::thread::scope(|scope| {
            let handles = (0..worker_count)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        pack(&assets, &cfg)
                    })
                })
                .collect::<Vec<_>>();

            for handle in handles {
                handle.join().unwrap().unwrap();
            }
        });

        let reader = ExtoAssetReader::new(cfg.clone());
        assert_eq!(read_all_bytes(&reader, "a.bin"), payload_a);
        assert_eq!(read_all_bytes(&reader, "b.bin"), payload_b);
        assert_eq!(
            read_all_bytes(&reader, "nested/c.txt"),
            b"concurrent bucket test"
        );

        let leftover_temps = fs::read_dir(&out)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftover_temps, 0);
    }
}
