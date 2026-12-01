//! Runtime [`AssetReader`] that indexes bucket TOCs on demand and decrypts/decompresses single
//! asset payloads as requested.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env,
    ffi::OsStr,
    fs::File,
    io::{self, BufReader, Cursor, Read, Seek, SeekFrom},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

use bevy_asset::io::{AssetReader, AssetReaderError, PathStream, Reader, VecReader};
use futures_lite::Stream;
use log::error;

use crate::{
    codec::{self, BucketCipher},
    format::{
        AEAD_TAG_SIZE, BucketHeader, ENTRY_FLAG_COMPRESSED, ENTRY_KNOWN_FLAGS, Encryption,
        ExtoConfig, HEADER_SIZE, bucket_for_path, normalize_asset_path,
    },
};

const MIN_TOC_ENTRY_BYTES: u64 = 4 + 1 + 8 + 8 + 8;

#[derive(Debug, Clone, Copy)]
struct EntryMeta {
    flags: u8,
    offset: u64,
    stored_len: u64,
    raw_len: u64,
}

#[derive(Debug)]
struct BucketIndex {
    bucket_paths: Vec<PathBuf>,
    bucket_digests: Vec<[u8; 32]>,
    buckets: Vec<HashMap<String, EntryMeta>>,
    dirs: HashMap<String, Vec<PathBuf>>,
    cipher: Option<BucketCipher>,
}

/// [`AssetReader`] that loads assets on demand from packed external bucket files.
#[derive(Debug, Clone)]
pub struct ExtoAssetReader {
    config: ExtoConfig,
    index: Arc<OnceLock<Result<BucketIndex, String>>>,
}

#[cfg(not(exto_external_key))]
impl Default for ExtoAssetReader {
    fn default() -> Self {
        Self::from_build()
    }
}

impl ExtoAssetReader {
    /// Creates a lazy [`ExtoAssetReader`] using `config`.
    ///
    /// Bucket headers and TOCs are read and validated on first access.
    #[must_use]
    pub fn new(config: ExtoConfig) -> Self {
        Self {
            config,
            index: Arc::new(OnceLock::new()),
        }
    }

    /// Creates a lazy [`ExtoAssetReader`] using the settings baked at build time.
    ///
    /// Disabled at compile time when `embed_key = false` is set in `Cargo.toml`.
    #[cfg(not(exto_external_key))]
    #[must_use]
    pub fn from_build() -> Self {
        Self::new(ExtoConfig::from_build())
    }

    /// Eagerly opens and validates all bucket headers and TOCs for `config`.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if the bucket directory cannot be resolved or any bucket file is
    /// missing, truncated, corrupt, fails authentication, or mismatches the configured encryption
    /// mode.
    pub fn open(config: ExtoConfig) -> io::Result<Self> {
        let index = load_index(&config)?;
        let cell = OnceLock::new();
        let _ = cell.set(Ok(index));
        Ok(Self {
            config,
            index: Arc::new(cell),
        })
    }

    /// Returns the configuration used by this reader.
    #[must_use]
    pub const fn config(&self) -> &ExtoConfig {
        &self.config
    }

    fn get_index(&self) -> Result<&BucketIndex, AssetReaderError> {
        let state = self.index.get_or_init(|| {
            load_index(&self.config).map_err(|err| {
                error!("failed to load bevy_exto_assets bucket index: {err}");
                err.to_string()
            })
        });

        match state {
            Ok(index) => Ok(index),
            Err(message) => Err(AssetReaderError::Io(Arc::new(io::Error::other(
                message.clone(),
            )))),
        }
    }

    fn read_entry(
        &self,
        normalized_path: &str,
        requested_path: &Path,
    ) -> Result<VecReader, AssetReaderError> {
        let index = self.get_index()?;
        let bucket_idx = bucket_for_path(normalized_path, self.config.buckets());
        let meta = index
            .buckets
            .get(bucket_idx)
            .and_then(|entries| entries.get(normalized_path))
            .copied()
            .ok_or_else(|| AssetReaderError::NotFound(requested_path.to_path_buf()))?;

        let bucket_path = index
            .bucket_paths
            .get(bucket_idx)
            .ok_or_else(|| AssetReaderError::NotFound(requested_path.to_path_buf()))?;
        let bucket_digest = index
            .bucket_digests
            .get(bucket_idx)
            .ok_or_else(|| AssetReaderError::NotFound(requested_path.to_path_buf()))?;

        let stored_len = usize::try_from(meta.stored_len).map_err(|_| {
            AssetReaderError::Io(Arc::new(io::Error::new(
                io::ErrorKind::InvalidData,
                "asset payload exceeds addressable memory",
            )))
        })?;

        // shortcut: synchronous std::fs reads on Bevy's IoTaskPool; switch to async-fs if non-blocking I/O is needed on single-threaded runtimes
        let mut file = File::open(bucket_path)?;
        file.seek(SeekFrom::Start(meta.offset))?;
        let mut stored = vec![0_u8; stored_len];
        file.read_exact(&mut stored)?;

        let decrypted = if let Some(cipher) = index.cipher.as_ref() {
            cipher.decrypt_entry(
                bucket_idx,
                bucket_digest,
                normalized_path,
                meta.flags,
                meta.raw_len,
                &stored,
            )?
        } else {
            stored
        };

        let bytes = if meta.flags & ENTRY_FLAG_COMPRESSED != 0 {
            codec::decompress_zstd(&decrypted, meta.raw_len)?
        } else {
            decrypted
        };

        Ok(VecReader::new(bytes))
    }

    fn read_sync(&self, path: &Path) -> Result<VecReader, AssetReaderError> {
        let norm = normalize_asset_path(path)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| AssetReaderError::NotFound(path.to_path_buf()))?;
        self.read_entry(&norm, path)
    }

    fn read_meta_sync(&self, path: &Path) -> Result<VecReader, AssetReaderError> {
        let norm = normalize_asset_path(path)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| AssetReaderError::NotFound(path.to_path_buf()))?;
        let meta_norm = format!("{norm}.meta");
        let meta_path = PathBuf::from(&meta_norm);
        self.read_entry(&meta_norm, &meta_path)
    }

    fn read_directory_sync(&self, path: &Path) -> Result<Box<PathStream>, AssetReaderError> {
        let index = self.get_index()?;
        let norm = normalize_asset_path(path)
            .ok_or_else(|| AssetReaderError::NotFound(path.to_path_buf()))?;
        let children = index
            .dirs
            .get(&norm)
            .ok_or_else(|| AssetReaderError::NotFound(path.to_path_buf()))?;
        Ok(Box::new(DirStream(children.clone().into_iter())))
    }

    fn is_directory_sync(&self, path: &Path) -> Result<bool, AssetReaderError> {
        let index = self.get_index()?;
        Ok(normalize_asset_path(path).is_some_and(|norm| index.dirs.contains_key(&norm)))
    }
}

impl AssetReader for ExtoAssetReader {
    fn read<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Future<Output = Result<impl Reader + 'a, AssetReaderError>> {
        std::future::ready(self.read_sync(path))
    }

    fn read_meta<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Future<Output = Result<impl Reader + 'a, AssetReaderError>> {
        std::future::ready(self.read_meta_sync(path))
    }

    fn read_directory<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Future<Output = Result<Box<PathStream>, AssetReaderError>> {
        std::future::ready(self.read_directory_sync(path))
    }

    fn is_directory<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Future<Output = Result<bool, AssetReaderError>> {
        std::future::ready(self.is_directory_sync(path))
    }
}

struct DirStream(std::vec::IntoIter<PathBuf>);

impl Stream for DirStream {
    type Item = PathBuf;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.get_mut().0.next())
    }
}

fn load_index(config: &ExtoConfig) -> io::Result<BucketIndex> {
    let cipher = match config.encryption() {
        Encryption::None => None,
        Encryption::AesGcmSiv(key) => Some(BucketCipher::new(key)?),
    };

    let dir = resolve_bucket_dir(config.output_dir())?;
    let count = config.buckets().get();
    let mut bucket_paths = Vec::with_capacity(count);
    let mut bucket_digests = Vec::with_capacity(count);
    let mut buckets = Vec::with_capacity(count);

    for idx in 0..count {
        let path = config.bucket_path_in(&dir, idx);
        let (digest, entries) = read_bucket_toc(&path, idx, config.buckets(), cipher.as_ref())?;
        bucket_paths.push(path);
        bucket_digests.push(digest);
        buckets.push(entries);
    }

    let dirs = build_directory_index(&buckets);
    Ok(BucketIndex {
        bucket_paths,
        bucket_digests,
        buckets,
        dirs,
        cipher,
    })
}

fn resolve_bucket_dir(configured: &Path) -> io::Result<PathBuf> {
    resolve_bucket_dir_with(
        configured,
        env::var_os("BEVY_ASSET_ROOT").as_deref(),
        || {
            let exe = env::current_exe()?;
            exe.parent().map(Path::to_path_buf).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "could not determine executable directory",
                )
            })
        },
    )
}

fn resolve_bucket_dir_with(
    configured: &Path,
    asset_root: Option<&OsStr>,
    exe_dir_fn: impl FnOnce() -> io::Result<PathBuf>,
) -> io::Result<PathBuf> {
    if configured.is_absolute() {
        return Ok(configured.to_path_buf());
    }

    if let Some(candidate) = asset_root
        .filter(|root| !root.is_empty())
        .map(|root| PathBuf::from(root).join(configured))
        && candidate.is_dir()
    {
        return Ok(candidate);
    }

    let exe_dir = exe_dir_fn()?;
    let direct = exe_dir.join(configured);
    if direct.is_dir() {
        return Ok(direct);
    }

    // Cargo places examples in `<profile>/examples/` and tests in `<profile>/deps/` or
    // `<profile>/build/<pkg>/<hash>/out/`.
    let cargo_profile_dir = if exe_dir
        .file_name()
        .is_some_and(|name| name == OsStr::new("deps") || name == OsStr::new("examples"))
    {
        exe_dir.parent()
    } else if exe_dir
        .file_name()
        .is_some_and(|name| name == OsStr::new("out"))
    {
        exe_dir
            .ancestors()
            .find(|ancestor| ancestor.file_name() == Some(OsStr::new("build")))
            .and_then(Path::parent)
    } else {
        None
    };

    if let Some(candidate) = cargo_profile_dir.map(|profile| profile.join(configured))
        && candidate.is_dir()
    {
        return Ok(candidate);
    }

    Ok(direct)
}

fn read_bucket_toc(
    path: &Path,
    expected_bucket: usize,
    total_buckets: NonZeroUsize,
    cipher: Option<&BucketCipher>,
) -> io::Result<([u8; 32], HashMap<String, EntryMeta>)> {
    let file = File::open(path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to open bucket {}: {err}", path.display()),
        )
    })?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::new(file);

    let (header, header_bytes) = BucketHeader::read_raw_from(&mut reader)?;
    validate_bucket_encryption_mode(path, header.is_encrypted(), cipher.is_some())?;

    if header.toc_offset.checked_add(header.toc_len) != Some(file_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "truncated or malformed bucket TOC bounds in {}",
                path.display()
            ),
        ));
    }

    let toc_plain = read_and_decode_toc_bytes(
        &mut reader,
        path,
        header,
        &header_bytes,
        expected_bucket,
        cipher,
    )?;
    let entries = parse_toc_entries(&toc_plain, path, header, expected_bucket, total_buckets)?;

    Ok((header.digest, entries))
}

fn validate_bucket_encryption_mode(
    path: &Path,
    bucket_encrypted: bool,
    config_encrypted: bool,
) -> io::Result<()> {
    match (bucket_encrypted, config_encrypted) {
        (true, false) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "bucket {} is encrypted, but no encryption key is configured (pass a key via ExtoAssetPlugin::with_encryption_key)",
                path.display()
            ),
        )),
        (false, true) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "bucket {} is unencrypted, but encryption is configured",
                path.display()
            ),
        )),
        (true, true) | (false, false) => Ok(()),
    }
}

fn read_and_decode_toc_bytes(
    reader: &mut (impl Read + Seek),
    path: &Path,
    header: BucketHeader,
    header_bytes: &[u8; HEADER_SIZE],
    expected_bucket: usize,
    cipher: Option<&BucketCipher>,
) -> io::Result<Vec<u8>> {
    let toc_len = usize::try_from(header.toc_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "bucket TOC exceeds addressable memory",
        )
    })?;
    reader.seek(SeekFrom::Start(header.toc_offset))?;
    let mut toc_stored = vec![0_u8; toc_len];
    reader.read_exact(&mut toc_stored)?;

    let toc_decrypted = if let Some(cipher) = cipher {
        cipher.decrypt_toc(expected_bucket, &header.digest, header_bytes, &toc_stored)?
    } else {
        toc_stored
    };

    if header.is_toc_compressed() {
        codec::decompress_zstd(&toc_decrypted, header.toc_raw_len)
    } else {
        if u64::try_from(toc_decrypted.len()).ok() != Some(header.toc_raw_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bucket TOC length mismatch in {}", path.display()),
            ));
        }
        Ok(toc_decrypted)
    }
}

fn parse_toc_entries(
    toc_plain: &[u8],
    path: &Path,
    header: BucketHeader,
    expected_bucket: usize,
    total_buckets: NonZeroUsize,
) -> io::Result<HashMap<String, EntryMeta>> {
    let toc_plain_len = u64::try_from(toc_plain.len()).unwrap_or(u64::MAX);
    let min_toc_bytes = u64::from(header.entry_count)
        .checked_mul(MIN_TOC_ENTRY_BYTES)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt entry count in bucket {}", path.display()),
            )
        })?;
    if min_toc_bytes > toc_plain_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("truncated bucket TOC in {}", path.display()),
        ));
    }

    let capacity = usize::try_from(header.entry_count).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "bucket entry count exceeds usize::MAX",
        )
    })?;
    let mut entries = HashMap::with_capacity(capacity);
    let mut cursor = Cursor::new(toc_plain);

    for _ in 0..header.entry_count {
        let (entry_path, meta) = read_toc_entry(
            &mut cursor,
            path,
            toc_plain_len,
            header.toc_offset,
            header.is_encrypted(),
            expected_bucket,
            total_buckets,
        )?;
        if entries.insert(entry_path.clone(), meta).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "duplicate entry {entry_path:?} in bucket {}",
                    path.display()
                ),
            ));
        }
    }

    if cursor.position() != toc_plain_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("trailing bytes in bucket TOC {}", path.display()),
        ));
    }

    Ok(entries)
}

fn read_toc_entry(
    reader: &mut impl Read,
    bucket_path: &Path,
    toc_len: u64,
    payload_end: u64,
    encrypted: bool,
    expected_bucket: usize,
    total_buckets: NonZeroUsize,
) -> io::Result<(String, EntryMeta)> {
    let entry_path =
        read_toc_entry_path(reader, bucket_path, toc_len, expected_bucket, total_buckets)?;

    let mut meta_buf = [0_u8; 25];
    reader.read_exact(&mut meta_buf)?;
    let flags = meta_buf[0];
    if flags & !ENTRY_KNOWN_FLAGS != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported entry flags {flags:#04x} for {entry_path:?} in bucket {}",
                bucket_path.display()
            ),
        ));
    }
    let offset = read_le_u64(&meta_buf[1..9]);
    let stored_len = read_le_u64(&meta_buf[9..17]);
    let raw_len = read_le_u64(&meta_buf[17..25]);

    let meta = EntryMeta {
        flags,
        offset,
        stored_len,
        raw_len,
    };
    validate_entry_meta(bucket_path, &entry_path, meta, payload_end, encrypted)?;

    Ok((entry_path, meta))
}

fn read_toc_entry_path(
    reader: &mut impl Read,
    bucket_path: &Path,
    toc_len: u64,
    expected_bucket: usize,
    total_buckets: NonZeroUsize,
) -> io::Result<String> {
    let mut len_buf = [0_u8; 4];
    reader.read_exact(&mut len_buf)?;
    let path_len = u32::from_le_bytes(len_buf);
    if u64::from(path_len) > toc_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt path length in bucket {}", bucket_path.display()),
        ));
    }

    let path_len_usize = usize::try_from(path_len).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "path length exceeds usize::MAX")
    })?;
    let mut path_bytes = vec![0_u8; path_len_usize];
    reader.read_exact(&mut path_bytes)?;
    let entry_path = String::from_utf8(path_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("non-UTF-8 entry path in bucket {}", bucket_path.display()),
        )
    })?;

    if normalize_asset_path(Path::new(&entry_path)).as_deref() != Some(entry_path.as_str())
        || entry_path.is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid entry path {entry_path:?} in bucket {}",
                bucket_path.display()
            ),
        ));
    }

    if bucket_for_path(&entry_path, total_buckets) != expected_bucket {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "entry {entry_path:?} does not belong in bucket {expected_bucket} ({})",
                bucket_path.display()
            ),
        ));
    }

    Ok(entry_path)
}

fn validate_entry_meta(
    bucket_path: &Path,
    entry_path: &str,
    meta: EntryMeta,
    payload_end: u64,
    encrypted: bool,
) -> io::Result<()> {
    let min_offset = u64::try_from(HEADER_SIZE).unwrap_or(u64::MAX);
    if meta.offset < min_offset
        || meta
            .offset
            .checked_add(meta.stored_len)
            .is_none_or(|end| end > payload_end)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "entry {entry_path:?} payload range is out of bounds in bucket {}",
                bucket_path.display()
            ),
        ));
    }

    if encrypted && meta.stored_len < AEAD_TAG_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "encrypted entry {entry_path:?} is shorter than AEAD tag in bucket {}",
                bucket_path.display()
            ),
        ));
    }

    if meta.flags & ENTRY_FLAG_COMPRESSED == 0 {
        let expected_stored = if encrypted {
            meta.raw_len.checked_add(AEAD_TAG_SIZE)
        } else {
            Some(meta.raw_len)
        };
        if expected_stored != Some(meta.stored_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "uncompressed entry {entry_path:?} length mismatch in bucket {}",
                    bucket_path.display()
                ),
            ));
        }
    }

    Ok(())
}

const fn read_le_u64(slice: &[u8]) -> u64 {
    let mut buf = [0_u8; 8];
    buf.copy_from_slice(slice);
    u64::from_le_bytes(buf)
}

fn build_directory_index(buckets: &[HashMap<String, EntryMeta>]) -> HashMap<String, Vec<PathBuf>> {
    let mut tree: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    tree.insert(String::new(), BTreeSet::new());

    for path in buckets.iter().flat_map(HashMap::keys) {
        if is_excluded_from_dir_listing(path) {
            continue;
        }

        let segments: Vec<&str> = path.split('/').collect();
        let mut parent = String::new();
        for (idx, segment) in segments.iter().enumerate() {
            let child = if parent.is_empty() {
                (*segment).to_owned()
            } else {
                format!("{parent}/{segment}")
            };
            tree.entry(parent).or_default().insert(child.clone());
            if idx + 1 < segments.len() {
                tree.entry(child.clone()).or_default();
            }
            parent = child;
        }
    }

    tree.into_iter()
        .map(|(dir, children)| (dir, children.into_iter().map(PathBuf::from).collect()))
        .collect()
}

fn is_excluded_from_dir_listing(norm_path: &str) -> bool {
    let is_meta = Path::new(norm_path)
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("meta"));
    let is_hidden = norm_path.split('/').any(|seg| seg.starts_with('.'));
    is_meta || is_hidden
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::OsStr,
        fs, io,
        num::NonZeroUsize,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::{parse_toc_entries, resolve_bucket_dir_with};
    use crate::format::{
        AEAD_TAG_SIZE, BucketHeader, ENTRY_FLAG_COMPRESSED, HEADER_FLAG_ENCRYPTED, HEADER_SIZE,
        bucket_for_path,
    };

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

    fn encode_toc_entry(
        path: &[u8],
        flags: u8,
        offset: u64,
        stored_len: u64,
        raw_len: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + path.len() + 25);
        buf.extend_from_slice(&u32::try_from(path.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(path);
        buf.push(flags);
        buf.extend_from_slice(&offset.to_le_bytes());
        buf.extend_from_slice(&stored_len.to_le_bytes());
        buf.extend_from_slice(&raw_len.to_le_bytes());
        buf
    }

    fn toc_header(flags: u8, entry_count: u32, toc_offset: u64, toc_len: usize) -> BucketHeader {
        let toc_len = u64::try_from(toc_len).unwrap();
        BucketHeader {
            flags,
            digest: [0; 32],
            entry_count,
            toc_offset,
            toc_len,
            toc_raw_len: toc_len,
        }
    }

    fn assert_toc_err(
        toc: &[u8],
        header: BucketHeader,
        expected_bucket: usize,
        total_buckets: usize,
        expected_msg: &str,
    ) {
        let err = parse_toc_entries(
            toc,
            Path::new("test.gamedat"),
            header,
            expected_bucket,
            NonZeroUsize::new(total_buckets).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains(expected_msg),
            "expected error containing {expected_msg:?}, got {err:?}"
        );
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "bevy_exto_assets_reader_{label}_{}_{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn asset_root_override_used_when_bucket_dir_exists() {
        let tmp = TestDir::new("override_exists");
        let asset_root = tmp.0.join("custom_root");
        let override_buckets = asset_root.join("exto");
        fs::create_dir_all(&override_buckets).unwrap();

        let resolved =
            resolve_bucket_dir_with(Path::new("exto"), Some(asset_root.as_os_str()), || {
                Err(io::Error::other("exe_dir should not be queried"))
            })
            .unwrap();

        assert_eq!(resolved, override_buckets);
    }

    #[test]
    fn missing_asset_root_bucket_dir_falls_through_to_exe_dir() {
        let tmp = TestDir::new("missing_override");
        let asset_root = tmp.0.join("crates").join("game");
        fs::create_dir_all(asset_root.join("assets")).unwrap();
        let exe_dir = tmp.0.join("target").join("debug");
        let exe_buckets = exe_dir.join("exto");
        fs::create_dir_all(&exe_buckets).unwrap();

        let resolved =
            resolve_bucket_dir_with(Path::new("exto"), Some(asset_root.as_os_str()), || {
                Ok(exe_dir.clone())
            })
            .unwrap();

        assert_eq!(resolved, exe_buckets);
    }

    #[test]
    fn empty_asset_root_is_ignored() {
        let tmp = TestDir::new("empty_root");
        let exe_dir = tmp.0.join("target").join("debug");
        // Use a relative name ("src") that exists in the workspace root so an unfiltered empty
        // BEVY_ASSET_ROOT would match `Path::new("src").is_dir()` instead of falling through.
        let exe_buckets = exe_dir.join("src");
        fs::create_dir_all(&exe_buckets).unwrap();

        let resolved = resolve_bucket_dir_with(Path::new("src"), Some(OsStr::new("")), || {
            Ok(exe_dir.clone())
        })
        .unwrap();

        assert_eq!(resolved, exe_buckets);
    }

    #[test]
    fn parse_toc_entries_validates_structure() {
        let header_size = u64::try_from(HEADER_SIZE).unwrap();
        let one_bucket = NonZeroUsize::new(1).unwrap();

        // Valid baselines: unencrypted uncompressed, encrypted uncompressed, encrypted compressed.
        let valid_plain = encode_toc_entry(b"a.txt", 0, header_size, 10, 10);
        let parsed = parse_toc_entries(
            &valid_plain,
            Path::new("test.gamedat"),
            toc_header(0, 1, header_size + 10, valid_plain.len()),
            0,
            one_bucket,
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);

        let valid_enc = encode_toc_entry(b"a.txt", 0, header_size, 10 + AEAD_TAG_SIZE, 10);
        assert_eq!(
            parse_toc_entries(
                &valid_enc,
                Path::new("test.gamedat"),
                toc_header(
                    HEADER_FLAG_ENCRYPTED,
                    1,
                    header_size + 10 + AEAD_TAG_SIZE,
                    valid_enc.len(),
                ),
                0,
                one_bucket,
            )
            .unwrap()
            .len(),
            1
        );

        let valid_comp = encode_toc_entry(
            b"a.txt",
            ENTRY_FLAG_COMPRESSED,
            header_size,
            AEAD_TAG_SIZE + 4,
            100,
        );
        assert_eq!(
            parse_toc_entries(
                &valid_comp,
                Path::new("test.gamedat"),
                toc_header(
                    HEADER_FLAG_ENCRYPTED,
                    1,
                    header_size + AEAD_TAG_SIZE + 4,
                    valid_comp.len(),
                ),
                0,
                one_bucket,
            )
            .unwrap()
            .len(),
            1
        );

        // Truncated TOC (declared entry count exceeds minimum bytes available).
        assert_toc_err(
            &valid_plain,
            toc_header(0, 2, header_size + 10, valid_plain.len()),
            0,
            1,
            "truncated bucket TOC",
        );

        // Duplicate entry path.
        let mut duplicate = valid_plain.clone();
        duplicate.extend_from_slice(&valid_plain);
        assert_toc_err(
            &duplicate,
            toc_header(0, 2, header_size + 10, duplicate.len()),
            0,
            1,
            "duplicate entry",
        );

        // Trailing bytes after reading all declared entries.
        let mut trailing = valid_plain;
        trailing.push(0x00);
        assert_toc_err(
            &trailing,
            toc_header(0, 1, header_size + 10, trailing.len()),
            0,
            1,
            "trailing bytes in bucket TOC",
        );

        // Unknown entry flags.
        let bad_flags = encode_toc_entry(b"a.txt", 0x80, header_size, 10, 10);
        assert_toc_err(
            &bad_flags,
            toc_header(0, 1, header_size + 10, bad_flags.len()),
            0,
            1,
            "unsupported entry flags",
        );
    }

    #[test]
    fn parse_toc_entries_validates_entry_paths() {
        let header_size = u64::try_from(HEADER_SIZE).unwrap();

        // Corrupt path length exceeding TOC length.
        let mut bad_path_len = encode_toc_entry(b"a.txt", 0, header_size, 10, 10);
        bad_path_len[0..4].copy_from_slice(&9999_u32.to_le_bytes());
        assert_toc_err(
            &bad_path_len,
            toc_header(0, 1, header_size + 10, bad_path_len.len()),
            0,
            1,
            "corrupt path length",
        );

        // Non-UTF-8 entry path.
        let non_utf8 = encode_toc_entry(&[0xff, 0xfe], 0, header_size, 10, 10);
        assert_toc_err(
            &non_utf8,
            toc_header(0, 1, header_size + 10, non_utf8.len()),
            0,
            1,
            "non-UTF-8 entry path",
        );

        // Traversal, empty, and non-canonical paths.
        for bad_path in [
            b"../secret.txt".as_slice(),
            b"".as_slice(),
            b"a\\b.txt".as_slice(),
        ] {
            let entry = encode_toc_entry(bad_path, 0, header_size, 10, 10);
            assert_toc_err(
                &entry,
                toc_header(0, 1, header_size + 10, entry.len()),
                0,
                1,
                "invalid entry path",
            );
        }

        // Entry belonging to a different bucket.
        let two_buckets = NonZeroUsize::new(2).unwrap();
        let wrong_bucket = 1 - bucket_for_path("a.txt", two_buckets);
        let wrong_entry = encode_toc_entry(b"a.txt", 0, header_size, 10, 10);
        assert_toc_err(
            &wrong_entry,
            toc_header(0, 1, header_size + 10, wrong_entry.len()),
            wrong_bucket,
            2,
            "does not belong in bucket",
        );
    }

    #[test]
    fn parse_toc_entries_validates_entry_metadata() {
        let header_size = u64::try_from(HEADER_SIZE).unwrap();

        // Payload offset inside the header.
        let inside_header = encode_toc_entry(b"a.txt", 0, header_size - 1, 10, 10);
        assert_toc_err(
            &inside_header,
            toc_header(0, 1, header_size + 20, inside_header.len()),
            0,
            1,
            "payload range is out of bounds",
        );

        // Payload extends past `toc_offset`.
        let past_toc = encode_toc_entry(b"a.txt", 0, header_size, 11, 11);
        assert_toc_err(
            &past_toc,
            toc_header(0, 1, header_size + 10, past_toc.len()),
            0,
            1,
            "payload range is out of bounds",
        );

        // `offset + stored_len` overflows `u64`.
        let offset_overflow = encode_toc_entry(b"a.txt", 0, u64::MAX - 4, 10, 10);
        assert_toc_err(
            &offset_overflow,
            toc_header(0, 1, u64::MAX, offset_overflow.len()),
            0,
            1,
            "payload range is out of bounds",
        );

        // Encrypted entry shorter than AEAD tag (compressed and uncompressed).
        for entry_flags in [0, ENTRY_FLAG_COMPRESSED] {
            let short_enc =
                encode_toc_entry(b"a.txt", entry_flags, header_size, AEAD_TAG_SIZE - 1, 0);
            assert_toc_err(
                &short_enc,
                toc_header(
                    HEADER_FLAG_ENCRYPTED,
                    1,
                    header_size + AEAD_TAG_SIZE,
                    short_enc.len(),
                ),
                0,
                1,
                "shorter than AEAD tag",
            );
        }

        // Uncompressed unencrypted length mismatch.
        let plain_mismatch = encode_toc_entry(b"a.txt", 0, header_size, 10, 9);
        assert_toc_err(
            &plain_mismatch,
            toc_header(0, 1, header_size + 10, plain_mismatch.len()),
            0,
            1,
            "length mismatch",
        );

        // Uncompressed encrypted length mismatch (`stored_len != raw_len + AEAD_TAG_SIZE`).
        let enc_mismatch = encode_toc_entry(b"a.txt", 0, header_size, AEAD_TAG_SIZE + 10, 9);
        assert_toc_err(
            &enc_mismatch,
            toc_header(
                HEADER_FLAG_ENCRYPTED,
                1,
                header_size + AEAD_TAG_SIZE + 10,
                enc_mismatch.len(),
            ),
            0,
            1,
            "length mismatch",
        );

        // Uncompressed encrypted `raw_len + AEAD_TAG_SIZE` overflow.
        let enc_raw_overflow = encode_toc_entry(b"a.txt", 0, header_size, AEAD_TAG_SIZE, u64::MAX);
        assert_toc_err(
            &enc_raw_overflow,
            toc_header(
                HEADER_FLAG_ENCRYPTED,
                1,
                header_size + AEAD_TAG_SIZE,
                enc_raw_overflow.len(),
            ),
            0,
            1,
            "length mismatch",
        );
    }
}
