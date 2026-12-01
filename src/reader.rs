//! Runtime [`AssetReader`] that indexes bucket headers on demand and reads asset byte ranges.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env,
    ffi::OsStr,
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

use bevy_asset::io::{AssetReader, AssetReaderError, PathStream, Reader, VecReader};
use futures_lite::Stream;
use log::error;

use crate::format::{
    BucketHeader, ExtoConfig, HEADER_SIZE, bucket_for_path, normalize_asset_path,
};

#[derive(Debug, Clone, Copy)]
struct EntryRange {
    offset: u64,
    len: u64,
}

#[derive(Debug)]
struct BucketIndex {
    bucket_paths: Vec<PathBuf>,
    buckets: Vec<HashMap<String, EntryRange>>,
    dirs: HashMap<String, Vec<PathBuf>>,
}

/// [`AssetReader`] that loads assets on demand from packed external bucket files.
#[derive(Debug, Clone)]
pub struct ExtoAssetReader {
    config: ExtoConfig,
    index: Arc<OnceLock<Result<BucketIndex, String>>>,
}

impl Default for ExtoAssetReader {
    fn default() -> Self {
        Self::from_build()
    }
}

impl ExtoAssetReader {
    /// Creates a lazy [`ExtoAssetReader`] using `config`.
    ///
    /// Bucket headers are read and validated on first access.
    #[must_use]
    pub fn new(config: ExtoConfig) -> Self {
        Self {
            config,
            index: Arc::new(OnceLock::new()),
        }
    }

    /// Creates a lazy [`ExtoAssetReader`] using the settings baked at build time.
    #[must_use]
    pub fn from_build() -> Self {
        Self::new(ExtoConfig::from_build())
    }

    /// Eagerly opens and validates all bucket headers for `config`.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if the bucket directory cannot be resolved or any bucket file is
    /// missing, truncated, or corrupt.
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
        let range = index
            .buckets
            .get(bucket_idx)
            .and_then(|entries| entries.get(normalized_path))
            .copied()
            .ok_or_else(|| AssetReaderError::NotFound(requested_path.to_path_buf()))?;

        let bucket_path = index
            .bucket_paths
            .get(bucket_idx)
            .ok_or_else(|| AssetReaderError::NotFound(requested_path.to_path_buf()))?;

        let byte_len = usize::try_from(range.len).map_err(|_| {
            AssetReaderError::Io(Arc::new(io::Error::new(
                io::ErrorKind::InvalidData,
                "asset payload exceeds addressable memory",
            )))
        })?;

        // shortcut: synchronous std::fs reads on Bevy's IoTaskPool; switch to async-fs if non-blocking I/O is needed on single-threaded runtimes
        let mut file = File::open(bucket_path)?;
        file.seek(SeekFrom::Start(range.offset))?;
        let mut bytes = vec![0_u8; byte_len];
        file.read_exact(&mut bytes)?;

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
    let dir = resolve_bucket_dir(config.output_dir())?;
    let count = config.buckets().get();
    let mut bucket_paths = Vec::with_capacity(count);
    let mut buckets = Vec::with_capacity(count);

    for idx in 0..count {
        let path = config.bucket_path_in(&dir, idx);
        let entries = read_bucket_toc(&path, idx, config.buckets())?;
        bucket_paths.push(path);
        buckets.push(entries);
    }

    let dirs = build_directory_index(&buckets);
    Ok(BucketIndex {
        bucket_paths,
        buckets,
        dirs,
    })
}

fn resolve_bucket_dir(configured: &Path) -> io::Result<PathBuf> {
    if configured.is_absolute() {
        return Ok(configured.to_path_buf());
    }

    if let Some(root) = env::var_os("BEVY_ASSET_ROOT") {
        return Ok(PathBuf::from(root).join(configured));
    }

    let exe = env::current_exe()?;
    let exe_dir = exe.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "could not determine executable directory",
        )
    })?;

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
) -> io::Result<HashMap<String, EntryRange>> {
    let file = File::open(path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to open bucket {}: {err}", path.display()),
        )
    })?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::new(file);

    let header = BucketHeader::read_from(&mut reader)?;
    let min_toc_bytes = u64::from(header.entry_count)
        .checked_mul(20)
        .and_then(|bytes| bytes.checked_add(u64::try_from(HEADER_SIZE).unwrap_or(u64::MAX)))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt entry count in bucket {}", path.display()),
            )
        })?;
    if min_toc_bytes > file_len {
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

    for _ in 0..header.entry_count {
        let (entry_path, range) =
            read_toc_entry(&mut reader, path, file_len, expected_bucket, total_buckets)?;
        if entries.insert(entry_path.clone(), range).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "duplicate entry {entry_path:?} in bucket {}",
                    path.display()
                ),
            ));
        }
    }

    let toc_end = reader.stream_position()?;
    if entries.values().any(|range| range.offset < toc_end) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "entry payload overlaps header/TOC in bucket {}",
                path.display()
            ),
        ));
    }

    Ok(entries)
}

fn read_toc_entry(
    reader: &mut impl Read,
    bucket_path: &Path,
    file_len: u64,
    expected_bucket: usize,
    total_buckets: NonZeroUsize,
) -> io::Result<(String, EntryRange)> {
    let mut len_buf = [0_u8; 4];
    reader.read_exact(&mut len_buf)?;
    let path_len = u32::from_le_bytes(len_buf);
    if u64::from(path_len) > file_len {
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

    let mut range_buf = [0_u8; 16];
    reader.read_exact(&mut range_buf)?;
    let offset = u64::from_le_bytes([
        range_buf[0],
        range_buf[1],
        range_buf[2],
        range_buf[3],
        range_buf[4],
        range_buf[5],
        range_buf[6],
        range_buf[7],
    ]);
    let len = u64::from_le_bytes([
        range_buf[8],
        range_buf[9],
        range_buf[10],
        range_buf[11],
        range_buf[12],
        range_buf[13],
        range_buf[14],
        range_buf[15],
    ]);

    if offset.checked_add(len).is_none_or(|end| end > file_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "entry {entry_path:?} extends past end of bucket {}",
                bucket_path.display()
            ),
        ));
    }

    Ok((entry_path, EntryRange { offset, len }))
}

fn build_directory_index(
    buckets: &[HashMap<String, EntryRange>],
) -> HashMap<String, Vec<PathBuf>> {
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
