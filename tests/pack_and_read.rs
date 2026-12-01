//! Integration tests for deterministic packing, incremental rebuilds, and runtime reading.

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
    DEFAULT_BUCKETS, DEFAULT_EXTENSION, ExtoAssetPlugin, ExtoAssetReader, ExtoConfig,
    bucket_for_path, pack,
};
use bevy_reflect::TypePath;
use futures_lite::{StreamExt, future::block_on};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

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

#[test]
fn packing_is_bit_for_bit_deterministic() {
    let tmp = TempDir::new("deterministic");
    let assets_a = tmp.path().join("assets_a");
    let assets_b = tmp.path().join("assets_b");

    // Write files in opposite orders across two directories.
    let files = [
        ("alpha.txt", b"hello".as_slice()),
        ("subdir/beta.txt", b"world".as_slice()),
        ("açèt.txt", b"unicode".as_slice()),
        ("subdir/deep/gamma.bin", &[0, 1, 2, 3, 255]),
    ];
    for (rel, data) in files {
        write_asset(&assets_a, rel, data);
    }
    for (rel, data) in files.into_iter().rev() {
        write_asset(&assets_b, rel, data);
    }

    let out_a = tmp.path().join("out_a");
    let out_b = tmp.path().join("out_b");
    let cfg_a = ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, &out_a).unwrap();
    let cfg_b = ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, &out_b).unwrap();

    pack(&assets_a, &cfg_a).unwrap();
    pack(&assets_b, &cfg_b).unwrap();

    for idx in 0..DEFAULT_BUCKETS {
        let bytes_a = fs::read(out_a.join(format!("{idx}.{DEFAULT_EXTENSION}"))).unwrap();
        let bytes_b = fs::read(out_b.join(format!("{idx}.{DEFAULT_EXTENSION}"))).unwrap();
        assert_eq!(bytes_a, bytes_b, "bucket {idx} differed");
    }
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
            format!("payload-{i}").as_bytes(),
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

#[test]
fn reader_handles_read_meta_directories_and_seeking() {
    let tmp = TempDir::new("reader");
    let assets = tmp.path().join("assets");
    let out = tmp.path().join("out");

    write_asset(&assets, "example.test", b"hello world");
    write_asset(&assets, "example.test.meta", b"(meta: true)");
    write_asset(&assets, "README", b"no extension");
    write_asset(&assets, "README.meta", b"(readme_meta: true)");
    write_asset(&assets, ".hidden", b"secret");
    write_asset(&assets, "açèt.test", b"special");
    write_asset(&assets, "subdir/one.test", b"1");
    write_asset(&assets, "subdir/two.test", b"2");
    write_asset(&assets, "subdir/deep/three.test", b"3");

    let cfg = ExtoConfig::new(4, "gamedat", &out).unwrap();
    pack(&assets, &cfg).unwrap();
    let reader = ExtoAssetReader::open(cfg).unwrap();

    block_on(async {
        // Read + seek check.
        let mut handle = reader.read(Path::new("example.test")).await.unwrap();
        let seekable = handle.seekable().unwrap();
        seekable.seek(SeekFrom::Start(6)).await.unwrap();
        let mut tail = Vec::new();
        seekable.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"world");

        // Meta files for extensioned and extensionless paths.
        let meta = reader
            .read_meta_bytes(Path::new("example.test"))
            .await
            .unwrap();
        assert_eq!(meta, b"(meta: true)");
        let readme_meta = reader.read_meta_bytes(Path::new("README")).await.unwrap();
        assert_eq!(readme_meta, b"(readme_meta: true)");

        // Unicode and hidden files remain directly readable.
        let mut unicode_bytes = Vec::new();
        reader
            .read(Path::new("açèt.test"))
            .await
            .unwrap()
            .read_to_end(&mut unicode_bytes)
            .await
            .unwrap();
        assert_eq!(unicode_bytes, b"special");

        let mut hidden_bytes = Vec::new();
        reader
            .read(Path::new(".hidden"))
            .await
            .unwrap()
            .read_to_end(&mut hidden_bytes)
            .await
            .unwrap();
        assert_eq!(hidden_bytes, b"secret");

        // Directory queries match Bevy's FileAssetReader semantics.
        assert!(reader.is_directory(Path::new("")).await.unwrap());
        assert!(reader.is_directory(Path::new("subdir")).await.unwrap());
        assert!(reader.is_directory(Path::new("subdir/")).await.unwrap());
        assert!(reader.is_directory(Path::new("subdir/deep")).await.unwrap());
        assert!(!reader.is_directory(Path::new("example.test")).await.unwrap());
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
                PathBuf::from("example.test"),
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

    // Truncated bucket (payload cut off).
    let target_bucket = bucket_for_path("data.txt", NonZeroUsize::new(2).unwrap());
    fs::write(&b0, &original).unwrap();
    let target_path = out.join(format!("{target_bucket}.gamedat"));
    let target_bytes = fs::read(&target_path).unwrap();
    fs::write(&target_path, &target_bytes[..target_bytes.len() - 1]).unwrap();
    assert!(ExtoAssetReader::open(cfg).is_err());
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

    write_asset(&assets, "example.test", b"hello from bucket");
    write_asset(&assets, "açèt.test", b"with accents");
    write_asset(&assets, "subdir/other.test", b"nested asset");

    let cfg = ExtoConfig::new(5, "dat", &out).unwrap();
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

    for _ in 0..10 {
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
    assert_eq!(store.get(&h3).unwrap().0, "nested asset");
}
