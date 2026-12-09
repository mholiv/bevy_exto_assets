//! Integration tests for deterministic packing, incremental rebuilds, compression, encryption,
//! tamper detection, and runtime reading.

use std::{
    fmt, fs,
    io::{self, SeekFrom},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use bevy::reflect::TypePath;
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
use futures_lite::{AsyncRead, StreamExt, future::block_on};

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
        let bytes_a = fs::read(cfg_a.bucket_path_in(cfg_a.output_dir(), idx)).unwrap();
        let bytes_b = fs::read(cfg_b.bucket_path_in(cfg_b.output_dir(), idx)).unwrap();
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

    // Growing to a two-digit bucket count writes zero-padded filenames (`00`..`09`) and cleans up
    // the previous unpadded buckets without touching unrelated numeric files.
    let cfg10 = ExtoConfig::new(10, "custom", &out).unwrap();
    let grow10 = pack(&assets, &cfg10).unwrap();
    assert_eq!(grow10.removed_stale, 2);
    for idx in 0..10 {
        assert!(out.join(format!("{idx:02}.custom")).is_file());
    }
    assert!(!out.join("0.custom").exists());
    assert!(!out.join("1.custom").exists());
    assert!(user_file.is_file());
    let reader10 = ExtoAssetReader::open(cfg10).unwrap();
    assert_eq!(read_all_bytes(&reader10, "hello.txt"), b"hi");

    // Shrinking back to single-digit buckets removes all zero-padded buckets.
    let shrink2 = pack(&assets, &cfg_ext).unwrap();
    assert_eq!(shrink2.removed_stale, 10);
    assert!(out.join("0.custom").is_file());
    assert!(out.join("1.custom").is_file());
    for idx in 0..10 {
        assert!(!out.join(format!("{idx:02}.custom")).exists());
    }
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
    block_on(async {
        let mut handle = reader.read(Path::new(secret_path)).await.unwrap();
        let mut out = Vec::new();
        assert!(handle.read_to_end(&mut out).await.is_err());
        assert_eq!(out, b"");
    });
}

#[cfg(feature = "encryption")]
fn verify_encrypted_delta_stability(
    label: &str,
    compression: Compression,
    unchanged_body: &[u8],
    prepended: &[(&str, &[u8])],
    expect_compressed: bool,
) {
    let tmp = TempDir::new(label);
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("out");

    write_asset(&assets, "a_unchanged.bin", unchanged_body);
    write_asset(&assets, "z_changing.txt", b"version-1");

    let cfg = ExtoConfig::new(1, "gamedat", &out)
        .unwrap()
        .with_compression(compression)
        .unwrap()
        .with_encryption(Encryption::AesGcmSiv(key_a()))
        .unwrap();

    pack(&assets, &cfg).unwrap();
    let bucket_path = out.join("0.gamedat");
    let before = fs::read(&bucket_path).unwrap();
    let before_toc =
        usize::try_from(u64::from_le_bytes(before[48..56].try_into().unwrap())).unwrap();

    // `a_unchanged.bin` starts right after the 72-byte header; `z_changing.txt` (9 bytes) never
    // shrinks under Zstd and sits right before the TOC.
    let changing_v1_len = b"version-1".len() + 16;
    let unchanged_ct = before[72..before_toc - changing_v1_len].to_vec();
    let changing_v1_ct = before[before_toc - changing_v1_len..before_toc].to_vec();
    if expect_compressed {
        assert!(
            unchanged_ct.len() < unchanged_body.len(),
            "unchanged entry must compress under {compression:?}"
        );
        assert!(
            unchanged_ct.len() > 64 * 1024 + 16,
            "compressed unchanged entry must still span multiple 64 KiB AEAD chunks"
        );
    } else {
        assert_eq!(
            unchanged_ct.len(),
            unchanged_body.len() + unchanged_body.len().div_ceil(64 * 1024) * 16
        );
    }

    // Mutate sibling (same length) and prepend new file(s) to shift offsets and exercise
    // preceding frames/aborts on the shared `BucketCompressor`.
    write_asset(&assets, "z_changing.txt", b"version-2");
    for (name, body) in prepended {
        write_asset(&assets, name, body);
    }
    let report = pack(&assets, &cfg).unwrap();
    assert_eq!(report.rebuilt_buckets, vec![0]);

    let after = fs::read(&bucket_path).unwrap();
    assert_ne!(before[12..44], after[12..44], "bucket digest must change");
    assert!(
        after
            .windows(unchanged_ct.len())
            .any(|window| window == unchanged_ct.as_slice()),
        "unchanged entry ciphertext must remain byte-identical after sibling edits"
    );

    let reader = ExtoAssetReader::open(cfg.clone()).unwrap();
    assert_eq!(read_all_bytes(&reader, "a_unchanged.bin"), unchanged_body);
    assert_eq!(read_all_bytes(&reader, "z_changing.txt"), b"version-2");
    for (name, body) in prepended {
        assert_eq!(read_all_bytes(&reader, name), *body);
    }

    // Cross-version rollback/mix-and-match must still fail AEAD authentication:
    // splice `z_changing.txt`'s v1 ciphertext over its v2 ciphertext (right before TOC).
    let mut mixed = after;
    let toc_offset =
        usize::try_from(u64::from_le_bytes(mixed[48..56].try_into().unwrap())).unwrap();
    mixed[toc_offset - changing_v1_len..toc_offset].copy_from_slice(&changing_v1_ct);
    fs::write(&bucket_path, &mixed).unwrap();

    let mixed_reader = ExtoAssetReader::open(cfg).unwrap();
    block_on(async {
        let mut handle = mixed_reader
            .read(Path::new("z_changing.txt"))
            .await
            .unwrap();
        let mut buf = Vec::new();
        assert!(handle.read_to_end(&mut buf).await.is_err());
    });
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_unchanged_entry_ciphertext_is_stable_across_bucket_rebuilds() {
    // Uncompressed multi-chunk unchanged asset (> 2x 64 KiB AEAD chunks).
    let unchanged_plain: Vec<u8> = (0..(140 * 1024))
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
        .collect();
    verify_encrypted_delta_stability(
        "enc_delta_stable",
        Compression::None,
        &unchanged_plain,
        &[("0_prepended.txt", b"shifts offsets")],
        false,
    );

    // Default Zstd(3) + encryption mode: prepend both a compressible file (completed frame) and
    // a >128 KiB incompressible file (triggers `abandon_frame()` mid-stream) before the unchanged
    // compressible multi-chunk entry on the shared `BucketCompressor`.
    #[cfg(feature = "compression")]
    {
        let mut unchanged_zstd = pseudo_random_bytes(80 * 1024, 41);
        unchanged_zstd.extend_from_slice(&b"EXTO_ZSTD_DELTA_".repeat(5 * 1024));
        let prepended_compressible = b"prepended compressible frame content\n".repeat(4096);
        let prepended_incompressible = pseudo_random_bytes(128 * 1024 + 1, 42);
        verify_encrypted_delta_stability(
            "enc_zstd_delta_stable",
            Compression::Zstd(3),
            &unchanged_zstd,
            &[
                ("0_compressible.txt", &prepended_compressible),
                ("1_incompressible.bin", &prepended_incompressible),
            ],
            true,
        );
    }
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
    let plugin = ExtoAssetPlugin::with_encryption_key(key.clone());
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
    assert!(cfg.with_encryption(Encryption::AesGcmSiv(key)).is_err());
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
    let stale_wide_cfg = ExtoConfig::new(5, "gamedat", &out).unwrap();
    let stale_ext_cfg = ExtoConfig::new(2, "old", &out).unwrap();
    let worker_count = 6_usize;

    for _round in 0..4 {
        let _ = fs::remove_dir_all(&out);
        // Seed stale buckets from a previous extension and larger bucket count (5 stale files:
        // 0.old, 1.old, 2.gamedat, 3.gamedat, 4.gamedat).
        pack(&assets, &stale_ext_cfg).unwrap();
        let seed_wide = pack(&assets, &stale_wide_cfg).unwrap();
        assert_eq!(seed_wide.removed_stale, 2);
        // Re-create old-extension EXTO files alongside the extra buckets so both stale kinds race.
        for idx in 0..2 {
            fs::copy(
                out.join(format!("{idx}.gamedat")),
                out.join(format!("{idx}.old")),
            )
            .unwrap();
        }

        let barrier = std::sync::Barrier::new(worker_count);
        let reports: Vec<_> = std::thread::scope(|scope| {
            let handles = (0..worker_count)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        pack(&assets, &cfg)
                    })
                })
                .collect::<Vec<_>>();

            handles
                .into_iter()
                .map(|handle| handle.join().unwrap().unwrap())
                .collect()
        });
        let total_removed: usize = reports.iter().map(|r| r.removed_stale).sum();
        let total_rebuilt: usize = reports.iter().map(|r| r.rebuilt_buckets.len()).sum();
        assert_eq!(total_removed, 5);
        assert_eq!(total_rebuilt, 2);

        let reader = ExtoAssetReader::new(cfg.clone());
        assert_eq!(read_all_bytes(&reader, "a.bin"), payload_a);
        assert_eq!(read_all_bytes(&reader, "b.bin"), payload_b);
        assert_eq!(
            read_all_bytes(&reader, "nested/c.txt"),
            b"concurrent bucket test"
        );

        let mut remaining: Vec<String> = fs::read_dir(&out)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        assert_eq!(remaining, vec!["0.gamedat", "1.gamedat"]);
    }
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            // SplitMix64 step produces incompressible deterministic bytes.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            u8::try_from((z ^ (z >> 31)) & 0xff).unwrap()
        })
        .collect()
}

async fn read_in_chunks(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
    step: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = vec![0_u8; step];
    loop {
        let n = futures_lite::AsyncReadExt::read(reader, &mut scratch).await?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&scratch[..n]);
    }
}

fn verify_multi_chunk_streaming(cfg: ExtoConfig, assets: &Path, expect_compressed: bool) {
    let exact_one_chunk = pseudo_random_bytes(64 * 1024, 1);
    let exact_two_chunks = pseudo_random_bytes(128 * 1024, 2);
    let multi_chunk_noise = pseudo_random_bytes(150 * 1024 + 17, 3);
    // 80 KiB noise + 80 KiB repetition: shrinks well below 160 KiB while compressed stream > 64 KiB.
    let mut multi_chunk_mixed = pseudo_random_bytes(80 * 1024, 4);
    multi_chunk_mixed.extend_from_slice(&b"EXTO_CHUNK_TEST_".repeat(5 * 1024));

    write_asset(assets, "empty.bin", b"");
    write_asset(assets, "exact_64k.bin", &exact_one_chunk);
    write_asset(assets, "exact_128k.bin", &exact_two_chunks);
    write_asset(assets, "noise_150k.bin", &multi_chunk_noise);
    write_asset(assets, "mixed_160k.bin", &multi_chunk_mixed);

    pack(assets, &cfg).unwrap();
    let reader = ExtoAssetReader::open(cfg).unwrap();

    assert_eq!(read_all_bytes(&reader, "exact_64k.bin"), exact_one_chunk);
    assert_eq!(read_all_bytes(&reader, "exact_128k.bin"), exact_two_chunks);
    assert_eq!(read_all_bytes(&reader, "noise_150k.bin"), multi_chunk_noise);
    assert_eq!(read_all_bytes(&reader, "mixed_160k.bin"), multi_chunk_mixed);

    block_on(async {
        // Incremental `AsyncRead::poll_read` reads crossing 64 KiB chunk boundaries and empty EOF.
        let mut empty_stream = reader.read(Path::new("empty.bin")).await.unwrap();
        assert_eq!(read_in_chunks(&mut empty_stream, 777).await.unwrap(), b"");

        let mut noise_stream = reader.read(Path::new("noise_150k.bin")).await.unwrap();
        assert_eq!(
            read_in_chunks(&mut noise_stream, 777).await.unwrap(),
            multi_chunk_noise
        );

        let mut mixed_stream = reader.read(Path::new("mixed_160k.bin")).await.unwrap();
        assert_eq!(
            read_in_chunks(&mut mixed_stream, 777).await.unwrap(),
            multi_chunk_mixed
        );

        // Cross-chunk random seeking on an uncompressed multi-chunk entry (plain or encrypted).
        let mut handle = reader.read(Path::new("noise_150k.bin")).await.unwrap();
        let seekable = handle.seekable().unwrap();

        // Jump straight into chunk 2 (past 128 KiB), then back into chunk 0, then SeekFrom::End.
        seekable.seek(SeekFrom::Start(135_000)).await.unwrap();
        let mut slice = Vec::new();
        seekable.read_to_end(&mut slice).await.unwrap();
        assert_eq!(slice, multi_chunk_noise[135_000..]);

        seekable.seek(SeekFrom::Start(65_530)).await.unwrap();
        let mut across_boundary = Vec::new();
        seekable.read_to_end(&mut across_boundary).await.unwrap();
        assert_eq!(across_boundary, multi_chunk_noise[65_530..]);

        seekable.seek(SeekFrom::Start(65_530)).await.unwrap();
        assert_eq!(
            read_in_chunks(seekable, 777).await.unwrap(),
            multi_chunk_noise[65_530..]
        );

        seekable.seek(SeekFrom::End(-32)).await.unwrap();
        let mut tail = Vec::new();
        seekable.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, multi_chunk_noise[multi_chunk_noise.len() - 32..]);

        // Seeking past EOF yields 0 bytes.
        seekable.seek(SeekFrom::Start(500_000)).await.unwrap();
        let mut past_eof = Vec::new();
        seekable.read_to_end(&mut past_eof).await.unwrap();
        assert_eq!(past_eof, b"");

        // Compressed streams are intentionally non-seekable; uncompressed remain seekable.
        let mut mixed = reader.read(Path::new("mixed_160k.bin")).await.unwrap();
        assert_eq!(mixed.seekable().is_ok(), !expect_compressed);
    });
}

#[test]
fn streaming_multi_chunk_roundtrip_and_cross_chunk_seek_across_modes() {
    let tmp_plain = TempDir::new("stream_plain");
    let cfg_plain = ExtoConfig::new(2, "gamedat", tmp_plain.path().join("out"))
        .unwrap()
        .with_compression(Compression::None)
        .unwrap();
    verify_multi_chunk_streaming(cfg_plain, &tmp_plain.path().join("assets"), false);

    #[cfg(feature = "compression")]
    {
        let tmp_zstd = TempDir::new("stream_zstd");
        let cfg_zstd = ExtoConfig::new(2, "gamedat", tmp_zstd.path().join("out"))
            .unwrap()
            .with_compression(Compression::Zstd(3))
            .unwrap();
        verify_multi_chunk_streaming(cfg_zstd, &tmp_zstd.path().join("assets"), true);
    }

    #[cfg(feature = "encryption")]
    {
        let tmp_enc = TempDir::new("stream_enc");
        let cfg_enc = ExtoConfig::new(2, "gamedat", tmp_enc.path().join("out"))
            .unwrap()
            .with_compression(Compression::None)
            .unwrap()
            .with_encryption(Encryption::AesGcmSiv(key_a()))
            .unwrap();
        verify_multi_chunk_streaming(cfg_enc, &tmp_enc.path().join("assets"), false);
    }

    #[cfg(all(feature = "compression", feature = "encryption"))]
    {
        let tmp_both = TempDir::new("stream_both");
        let cfg_both = ExtoConfig::new(2, "gamedat", tmp_both.path().join("out"))
            .unwrap()
            .with_compression(Compression::Zstd(3))
            .unwrap()
            .with_encryption(Encryption::AesGcmSiv(key_a()))
            .unwrap();
        verify_multi_chunk_streaming(cfg_both, &tmp_both.path().join("assets"), true);
    }
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_chunks_reject_mid_stream_tampering_swapping_and_empty_tampering() {
    const HEADER_LEN: usize = 72;
    const CHUNK_STORED: usize = 64 * 1024 + 16;

    // Single bucket makes payload offsets deterministic (`HEADER_LEN` for the sole asset).
    let tmp = TempDir::new("chunk_tamper");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("out");
    let data = pseudo_random_bytes(140 * 1024, 99);
    write_asset(&assets, "big.bin", &data);

    let cfg = ExtoConfig::new(1, "gamedat", &out)
        .unwrap()
        .with_compression(Compression::None)
        .unwrap()
        .with_encryption(Encryption::AesGcmSiv(key_a()))
        .unwrap();
    pack(&assets, &cfg).unwrap();

    let bucket_path = out.join("0.gamedat");
    let orig = fs::read(&bucket_path).unwrap();

    // 1. Flip a byte in chunk 1: reading past chunk 0 fails authentication.
    let mut mid_tampered = orig.clone();
    mid_tampered[HEADER_LEN + CHUNK_STORED + 5] ^= 0x01;
    fs::write(&bucket_path, &mid_tampered).unwrap();
    let reader = ExtoAssetReader::open(cfg.clone()).unwrap();
    block_on(async {
        let mut handle = reader.read(Path::new("big.bin")).await.unwrap();
        let mut out_buf = Vec::new();
        assert!(handle.read_to_end(&mut out_buf).await.is_err());
        // Chunk 0 authenticated cleanly; tampered chunk 1 must never be appended.
        assert_eq!(out_buf.len(), 64 * 1024);
    });
    drop(reader);

    // 2. Swap chunk 0 and chunk 1: fails chunk-index AAD authentication on the first chunk.
    let mut swapped = orig;
    let chunk0 = swapped[HEADER_LEN..HEADER_LEN + CHUNK_STORED].to_vec();
    let chunk1 = swapped[HEADER_LEN + CHUNK_STORED..HEADER_LEN + 2 * CHUNK_STORED].to_vec();
    swapped[HEADER_LEN..HEADER_LEN + CHUNK_STORED].copy_from_slice(&chunk1);
    swapped[HEADER_LEN + CHUNK_STORED..HEADER_LEN + 2 * CHUNK_STORED].copy_from_slice(&chunk0);
    fs::write(&bucket_path, &swapped).unwrap();
    let reader = ExtoAssetReader::open(cfg).unwrap();
    block_on(async {
        let mut handle = reader.read(Path::new("big.bin")).await.unwrap();
        let mut out_buf = Vec::new();
        assert!(handle.read_to_end(&mut out_buf).await.is_err());
        assert_eq!(out_buf, b"");
    });

    // 3. Flip a byte in an empty encrypted entry's 16-byte tag: fails authentication on read.
    let empty_assets = tmp.path().join("empty_assets");
    let empty_out = tmp.path().join("empty_out");
    write_asset(&empty_assets, "zero.bin", b"");
    let empty_cfg = ExtoConfig::new(1, "gamedat", &empty_out)
        .unwrap()
        .with_compression(Compression::None)
        .unwrap()
        .with_encryption(Encryption::AesGcmSiv(key_a()))
        .unwrap();
    pack(&empty_assets, &empty_cfg).unwrap();
    let empty_bucket = empty_out.join("0.gamedat");
    let mut empty_tampered = fs::read(&empty_bucket).unwrap();
    empty_tampered[HEADER_LEN] ^= 0x80;
    fs::write(&empty_bucket, &empty_tampered).unwrap();

    let empty_reader = ExtoAssetReader::open(empty_cfg).unwrap();
    block_on(async {
        let mut handle = empty_reader.read(Path::new("zero.bin")).await.unwrap();
        let mut out_buf = Vec::new();
        assert!(handle.read_to_end(&mut out_buf).await.is_err());

        let mut stream_handle = empty_reader.read(Path::new("zero.bin")).await.unwrap();
        assert!(read_in_chunks(&mut stream_handle, 777).await.is_err());
    });
}

fn verify_concurrent_shared_bucket_reads(cfg: &ExtoConfig, assets: &Path) {
    let entries = [
        ("first.bin", pseudo_random_bytes(140 * 1024 + 13, 11)),
        ("second.bin", pseudo_random_bytes(70 * 1024 + 7, 22)),
        ("third.bin", b"small-concurrent-payload".to_vec()),
    ];
    for (name, bytes) in &entries {
        write_asset(assets, name, bytes);
    }

    pack(assets, cfg).unwrap();
    let reader = ExtoAssetReader::open(cfg.clone()).unwrap();

    // Many simultaneously open reader handles share the single bucket file handle.
    block_on(async {
        let mut open_handles = Vec::with_capacity(300);
        for i in 0..300_usize {
            let (name, _) = &entries[i % entries.len()];
            open_handles.push((
                i % entries.len(),
                reader.read(Path::new(name)).await.unwrap(),
            ));
        }
        for (idx, mut handle) in open_handles {
            let mut buf = Vec::new();
            handle.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, entries[idx].1);
        }
    });

    // Multi-threaded interleaved positional reads and seeks on the same bucket.
    let worker_count = 8_usize;
    let barrier = std::sync::Barrier::new(worker_count);
    std::thread::scope(|scope| {
        let handles = (0..worker_count)
            .map(|worker| {
                let reader = &reader;
                let entries = &entries;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    block_on(async {
                        for round in 0..8_usize {
                            let (name, expected) = &entries[(worker + round) % entries.len()];
                            let mut h = reader.read(Path::new(name)).await.unwrap();
                            let seek_pos = (worker * 13_107 + round * 4_099) % expected.len();
                            let seekable = h.seekable().unwrap();
                            seekable
                                .seek(SeekFrom::Start(u64::try_from(seek_pos).unwrap()))
                                .await
                                .unwrap();
                            let mut tail = Vec::new();
                            seekable.read_to_end(&mut tail).await.unwrap();
                            assert_eq!(tail, expected[seek_pos..]);
                        }
                    });
                })
            })
            .collect::<Vec<_>>();

        for handle in handles {
            handle.join().unwrap();
        }
    });

    // On Unix, atomic bucket replacement leaves an already-indexed reader bound to its original
    // inode so cached TOC offsets stay valid.
    #[cfg(unix)]
    {
        write_asset(assets, "first.bin", b"short-replacement");
        write_asset(assets, "second.bin", b"also-replaced");
        pack(assets, cfg).unwrap();
        for (name, original) in &entries {
            assert_eq!(read_all_bytes(&reader, name), *original);
        }
    }
}

#[test]
fn concurrent_readers_share_bucket_handle_and_seek_independently() {
    let tmp_plain = TempDir::new("concurrent_plain");
    let cfg_plain = ExtoConfig::new(1, "gamedat", tmp_plain.path().join("out"))
        .unwrap()
        .with_compression(Compression::None)
        .unwrap();
    verify_concurrent_shared_bucket_reads(&cfg_plain, &tmp_plain.path().join("assets"));

    #[cfg(feature = "encryption")]
    {
        let tmp_enc = TempDir::new("concurrent_enc");
        let cfg_enc = ExtoConfig::new(1, "gamedat", tmp_enc.path().join("out"))
            .unwrap()
            .with_compression(Compression::None)
            .unwrap()
            .with_encryption(Encryption::AesGcmSiv(key_a()))
            .unwrap();
        verify_concurrent_shared_bucket_reads(&cfg_enc, &tmp_enc.path().join("assets"));
    }
}
