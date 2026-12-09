//! Runtime [`AssetReader`] that indexes bucket TOCs on demand and decrypts/decompresses single
//! asset payloads as requested.

#[cfg(unix)]
use std::path::Component;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env,
    ffi::OsStr,
    fs::File,
    io::{self, Cursor, Read, Seek, SeekFrom},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

use bevy_asset::io::{
    AssetReader, AssetReaderError, PathStream, Reader, ReaderNotSeekableError, STACK_FUTURE_SIZE,
    SeekableReader, StackFuture,
};
use futures_lite::{AsyncRead, AsyncSeek, Stream};
use log::error;

use crate::{
    codec::{self, BucketCipher, EntryCipher},
    format::{
        AEAD_CHUNK_SIZE, AEAD_CHUNK_SIZE_U64, AEAD_CHUNK_STORED_SIZE, AEAD_TAG_SIZE, BucketHeader,
        ENTRY_FLAG_COMPRESSED, ENTRY_KNOWN_FLAGS, Encryption, ExtoConfig, HEADER_SIZE,
        bucket_for_path, encrypted_entry_layout, encrypted_entry_stored_len, normalize_asset_path,
    },
};

const MIN_TOC_ENTRY_BYTES: u64 = 4 + 1 + 8 + 8 + 8 + 32;
const AEAD_CHUNK_BUF_CAP: usize = AEAD_CHUNK_SIZE + 16;

#[derive(Debug, Clone, Copy)]
struct EntryMeta {
    flags: u8,
    offset: u64,
    stored_len: u64,
    raw_len: u64,
    content_hash: [u8; 32],
}

#[cfg(any(unix, windows))]
type BucketFile = Arc<File>;
#[cfg(not(any(unix, windows)))]
type BucketFile = Arc<std::sync::Mutex<File>>;

#[derive(Debug)]
struct BucketData {
    file: BucketFile,
    entries: HashMap<String, EntryMeta>,
}

#[derive(Debug)]
struct BucketIndex {
    buckets: Vec<BucketData>,
    dirs: HashMap<String, Vec<PathBuf>>,
    cipher: Option<BucketCipher>,
}

/// [`AssetReader`] that loads assets on demand from packed external bucket files.
#[derive(Debug, Clone)]
pub struct ExtoAssetReader {
    config: ExtoConfig,
    index: Arc<OnceLock<Result<BucketIndex, Arc<io::Error>>>>,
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
        self.index
            .get_or_init(|| {
                load_index(&self.config).map_err(|err| {
                    error!("failed to load bevy_exto_assets bucket index: {err}");
                    Arc::new(err)
                })
            })
            .as_ref()
            .map_err(|err| AssetReaderError::Io(Arc::clone(err)))
    }

    fn read_entry(
        &self,
        normalized_path: &str,
        requested_path: &Path,
    ) -> Result<ExtoReader, AssetReaderError> {
        let index = self.get_index()?;
        let bucket_idx = bucket_for_path(normalized_path, self.config.buckets());
        let bucket = index
            .buckets
            .get(bucket_idx)
            .ok_or_else(|| AssetReaderError::NotFound(requested_path.to_path_buf()))?;
        let meta = bucket
            .entries
            .get(normalized_path)
            .copied()
            .ok_or_else(|| AssetReaderError::NotFound(requested_path.to_path_buf()))?;

        let compressed = meta.flags & ENTRY_FLAG_COMPRESSED != 0;
        #[cfg(not(feature = "compression"))]
        if compressed {
            return Err(AssetReaderError::Io(Arc::new(
                codec::compression_disabled_err(),
            )));
        }

        // shortcut: synchronous positional reads on Bevy's IoTaskPool; switch to async-fs if non-blocking I/O is needed on single-threaded runtimes
        let file = Arc::clone(&bucket.file);

        if let Some(cipher) = index.cipher.as_ref() {
            let entry_cipher = cipher.entry_cipher(
                bucket_idx,
                &meta.content_hash,
                normalized_path,
                meta.flags,
                meta.raw_len,
            )?;
            let decrypted =
                ChunkedDecryptReader::new(file, entry_cipher, meta.offset, meta.stored_len)?;
            #[cfg(feature = "compression")]
            if compressed {
                return Ok(ExtoReader::CompressedEncrypted(Box::new(
                    codec::ZstdReader::new(decrypted, meta.raw_len),
                )));
            }
            Ok(ExtoReader::Encrypted(Box::new(decrypted)))
        } else {
            let plain = BoundedFileReader::new(file, meta.offset, meta.stored_len);
            #[cfg(feature = "compression")]
            if compressed {
                return Ok(ExtoReader::CompressedPlain(Box::new(
                    codec::ZstdReader::new(plain, meta.raw_len),
                )));
            }
            Ok(ExtoReader::Plain(plain))
        }
    }

    fn read_sync(&self, path: &Path) -> Result<ExtoReader, AssetReaderError> {
        let norm = normalize_asset_path(path)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| AssetReaderError::NotFound(path.to_path_buf()))?;
        self.read_entry(&norm, path)
    }

    fn read_meta_sync(&self, path: &Path) -> Result<ExtoReader, AssetReaderError> {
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

#[expect(
    clippy::unused_async_trait_impl,
    reason = "defer disk I/O and index loading until the returned Future is polled"
)]
impl AssetReader for ExtoAssetReader {
    async fn read<'a>(&'a self, path: &'a Path) -> Result<impl Reader + 'a, AssetReaderError> {
        self.read_sync(path)
    }

    async fn read_meta<'a>(&'a self, path: &'a Path) -> Result<impl Reader + 'a, AssetReaderError> {
        self.read_meta_sync(path)
    }

    async fn read_directory<'a>(
        &'a self,
        path: &'a Path,
    ) -> Result<Box<PathStream>, AssetReaderError> {
        self.read_directory_sync(path)
    }

    async fn is_directory<'a>(&'a self, path: &'a Path) -> Result<bool, AssetReaderError> {
        self.is_directory_sync(path)
    }
}

enum ExtoReader {
    Plain(BoundedFileReader),
    Encrypted(Box<ChunkedDecryptReader>),
    #[cfg(feature = "compression")]
    CompressedPlain(Box<codec::ZstdReader<BoundedFileReader>>),
    #[cfg(feature = "compression")]
    CompressedEncrypted(Box<codec::ZstdReader<ChunkedDecryptReader>>),
}

impl ExtoReader {
    fn read_to_end_sync(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        match self {
            Self::Plain(reader) => reader.read_to_end_sync(buf),
            Self::Encrypted(reader) => reader.read_to_end_sync(buf),
            #[cfg(feature = "compression")]
            Self::CompressedPlain(reader) => read_zstd_to_end(reader, buf),
            #[cfg(feature = "compression")]
            Self::CompressedEncrypted(reader) => read_zstd_to_end(reader, buf),
        }
    }
}

#[cfg(feature = "compression")]
fn read_zstd_to_end<R: Read>(
    reader: &mut codec::ZstdReader<R>,
    buf: &mut Vec<u8>,
) -> io::Result<usize> {
    let hint = reader.remaining_hint();
    if hint > 0 {
        // Leave 1 spare byte so `Read::read_to_end`'s trailing EOF probe avoids a 2x realloc.
        buf.reserve(hint.saturating_add(1));
    }
    reader.read_to_end(buf)
}

impl AsyncRead for ExtoReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(match self.get_mut() {
            Self::Plain(reader) => reader.read(buf),
            Self::Encrypted(reader) => reader.read(buf),
            #[cfg(feature = "compression")]
            Self::CompressedPlain(reader) => reader.read(buf),
            #[cfg(feature = "compression")]
            Self::CompressedEncrypted(reader) => reader.read(buf),
        })
    }
}

impl Reader for ExtoReader {
    fn read_to_end<'a>(
        &'a mut self,
        buf: &'a mut Vec<u8>,
    ) -> StackFuture<'a, io::Result<usize>, STACK_FUTURE_SIZE> {
        StackFuture::from(async move { self.read_to_end_sync(buf) })
    }

    fn seekable(&mut self) -> Result<&mut dyn SeekableReader, ReaderNotSeekableError> {
        match self {
            Self::Plain(reader) => Ok(reader),
            Self::Encrypted(reader) => Ok(reader.as_mut()),
            #[cfg(feature = "compression")]
            Self::CompressedPlain(_) | Self::CompressedEncrypted(_) => Err(ReaderNotSeekableError),
        }
    }
}

struct BoundedFileReader {
    file: BucketFile,
    start: u64,
    len: u64,
    pos: u64,
}

impl BoundedFileReader {
    const fn new(file: BucketFile, start: u64, len: u64) -> Self {
        Self {
            file,
            start,
            len,
            pos: 0,
        }
    }

    fn seek_pos(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = resolve_seek(self.pos, self.len, style)?;
        self.pos = next;
        Ok(next)
    }

    fn read_to_end_sync(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        let remaining_u64 = self.len.saturating_sub(self.pos);
        if remaining_u64 == 0 {
            return Ok(0);
        }
        let remaining = usize::try_from(remaining_u64).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "asset exceeds addressable memory",
            )
        })?;
        let abs = self
            .start
            .checked_add(self.pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read position overflow"))?;

        let start_len = buf.len();
        let new_len = start_len.checked_add(remaining).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "asset exceeds addressable memory",
            )
        })?;
        buf.reserve_exact(remaining);
        buf.resize(new_len, 0);
        let Some(dst) = buf.get_mut(start_len..) else {
            buf.truncate(start_len);
            return Ok(0);
        };
        if let Err(err) = read_exact_at(&self.file, dst, abs) {
            buf.truncate(start_len);
            return Err(err);
        }
        self.pos = self.len;
        Ok(remaining)
    }
}

impl Read for BoundedFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.len.saturating_sub(self.pos);
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max_read = usize::try_from(remaining).map_or(buf.len(), |rem| buf.len().min(rem));
        let Some(dst) = buf.get_mut(..max_read) else {
            return Ok(0);
        };
        let abs = self
            .start
            .checked_add(self.pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read position overflow"))?;
        let n = read_at(&self.file, dst, abs)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "bucket file truncated while reading asset",
            ));
        }
        self.pos = self
            .pos
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

impl AsyncRead for BoundedFileReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.get_mut().read(buf))
    }
}

impl AsyncSeek for BoundedFileReader {
    fn poll_seek(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        pos: SeekFrom,
    ) -> Poll<io::Result<u64>> {
        Poll::Ready(self.get_mut().seek_pos(pos))
    }
}

impl Reader for BoundedFileReader {
    fn read_to_end<'a>(
        &'a mut self,
        buf: &'a mut Vec<u8>,
    ) -> StackFuture<'a, io::Result<usize>, STACK_FUTURE_SIZE> {
        StackFuture::from(async move { self.read_to_end_sync(buf) })
    }

    fn seekable(&mut self) -> Result<&mut dyn SeekableReader, ReaderNotSeekableError> {
        Ok(self)
    }
}

struct ChunkedDecryptReader {
    file: BucketFile,
    cipher: EntryCipher,
    start: u64,
    stored_len: u64,
    plain_len: u64,
    chunk_count: u64,
    pos: u64,
    loaded_chunk: Option<u64>,
    chunk_buf: Vec<u8>,
}

impl ChunkedDecryptReader {
    fn new(file: BucketFile, cipher: EntryCipher, start: u64, stored_len: u64) -> io::Result<Self> {
        let (chunk_count, plain_len) = encrypted_entry_layout(stored_len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted entry has invalid chunk framing",
            )
        })?;
        let initial_cap = usize::try_from(stored_len)
            .unwrap_or(AEAD_CHUNK_BUF_CAP)
            .min(AEAD_CHUNK_BUF_CAP);
        Ok(Self {
            file,
            cipher,
            start,
            stored_len,
            plain_len,
            chunk_count,
            pos: 0,
            loaded_chunk: None,
            chunk_buf: Vec::with_capacity(initial_cap),
        })
    }

    fn load_chunk(&mut self, chunk_idx: u64) -> io::Result<()> {
        // Clear cached chunk state first so failed authentication can never leave stale bytes.
        self.loaded_chunk = None;
        self.chunk_buf.clear();

        let rel_offset = chunk_idx
            .checked_mul(AEAD_CHUNK_STORED_SIZE)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "encrypted chunk offset overflow",
                )
            })?;
        let abs_offset = self.start.checked_add(rel_offset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted chunk offset overflow",
            )
        })?;
        let is_final = chunk_idx.checked_add(1) == Some(self.chunk_count);
        let ct_len_u64 = if is_final {
            self.stored_len.checked_sub(rel_offset).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "encrypted chunk length underflow",
                )
            })?
        } else {
            AEAD_CHUNK_STORED_SIZE
        };
        let ct_len = usize::try_from(ct_len_u64).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted chunk exceeds addressable memory",
            )
        })?;

        self.chunk_buf.resize(ct_len, 0);
        read_exact_at(&self.file, &mut self.chunk_buf, abs_offset)?;
        self.cipher
            .decrypt_chunk_in_place(chunk_idx, is_final, &mut self.chunk_buf)?;
        self.loaded_chunk = Some(chunk_idx);
        Ok(())
    }

    fn seek_pos(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = resolve_seek(self.pos, self.plain_len, style)?;
        self.pos = next;
        Ok(next)
    }

    fn read_to_end_sync(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        // Always authenticate an empty entry's 16-byte tag before reporting EOF.
        if self.plain_len == 0 {
            if self.loaded_chunk != Some(0) {
                self.load_chunk(0)?;
            }
            return Ok(0);
        }
        if self.pos >= self.plain_len {
            return Ok(0);
        }

        let remaining = usize::try_from(self.plain_len - self.pos).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "asset exceeds addressable memory",
            )
        })?;
        buf.reserve_exact(remaining);

        let start_len = buf.len();
        while self.pos < self.plain_len {
            let chunk_idx = self.pos / AEAD_CHUNK_SIZE_U64;
            if self.loaded_chunk != Some(chunk_idx) {
                self.load_chunk(chunk_idx)?;
            }

            let chunk_offset =
                usize::try_from(self.pos % AEAD_CHUNK_SIZE_U64).unwrap_or(usize::MAX);
            let Some(available) = self
                .chunk_buf
                .get(chunk_offset..)
                .filter(|slice| !slice.is_empty())
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decrypted chunk shorter than expected",
                ));
            };
            buf.extend_from_slice(available);
            self.pos = self
                .pos
                .saturating_add(u64::try_from(available.len()).unwrap_or(u64::MAX));
        }
        Ok(buf.len() - start_len)
    }
}

impl Read for ChunkedDecryptReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // Always authenticate an empty entry's 16-byte tag before reporting EOF.
        if self.plain_len == 0 {
            if self.loaded_chunk != Some(0) {
                self.load_chunk(0)?;
            }
            return Ok(0);
        }
        if self.pos >= self.plain_len {
            return Ok(0);
        }

        let chunk_idx = self.pos / AEAD_CHUNK_SIZE_U64;
        if self.loaded_chunk != Some(chunk_idx) {
            self.load_chunk(chunk_idx)?;
        }

        let chunk_offset = usize::try_from(self.pos % AEAD_CHUNK_SIZE_U64).unwrap_or(usize::MAX);
        let Some(available) = self.chunk_buf.get(chunk_offset..) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decrypted chunk shorter than expected",
            ));
        };
        let n = buf.len().min(available.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), available.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.pos = self
            .pos
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

impl AsyncRead for ChunkedDecryptReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.get_mut().read(buf))
    }
}

impl AsyncSeek for ChunkedDecryptReader {
    fn poll_seek(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        pos: SeekFrom,
    ) -> Poll<io::Result<u64>> {
        Poll::Ready(self.get_mut().seek_pos(pos))
    }
}

impl Reader for ChunkedDecryptReader {
    fn read_to_end<'a>(
        &'a mut self,
        buf: &'a mut Vec<u8>,
    ) -> StackFuture<'a, io::Result<usize>, STACK_FUTURE_SIZE> {
        StackFuture::from(async move { self.read_to_end_sync(buf) })
    }

    fn seekable(&mut self) -> Result<&mut dyn SeekableReader, ReaderNotSeekableError> {
        Ok(self)
    }
}

fn into_bucket_file(file: File) -> BucketFile {
    #[cfg(any(unix, windows))]
    {
        Arc::new(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Arc::new(std::sync::Mutex::new(file))
    }
}

fn read_at(file: &BucketFile, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file.as_ref(), buf, offset)
    }
    #[cfg(windows)]
    {
        // Safe for concurrent reads on a synchronous handle: Windows serializes I/O on the handle
        // and honors OVERLAPPED's explicit offset; no relative read/seek runs after TOC loading.
        std::os::windows::fs::FileExt::seek_read(file.as_ref(), buf, offset)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut guard = file
            .lock()
            .map_err(|_| io::Error::other("bucket file lock poisoned"))?;
        guard.seek(SeekFrom::Start(offset))?;
        guard.read(buf)
    }
}

fn read_exact_at(file: &BucketFile, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match read_at(file, buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "bucket file truncated while reading asset",
                ));
            }
            Ok(n) => {
                buf = buf.get_mut(n..).unwrap_or_default();
                offset = offset
                    .checked_add(u64::try_from(n).unwrap_or(u64::MAX))
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "read position overflow")
                    })?;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn resolve_seek(pos: u64, len: u64, style: SeekFrom) -> io::Result<u64> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid seek to a negative or overflowing position",
        )
    };
    match style {
        SeekFrom::Start(offset) => Ok(offset),
        SeekFrom::End(delta) => len.checked_add_signed(delta).ok_or_else(invalid),
        SeekFrom::Current(delta) => pos.checked_add_signed(delta).ok_or_else(invalid),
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

    let dir = resolve_bucket_dir(config.output_dir(), config.app_name())?;
    let buckets = (0..config.buckets().get())
        .map(|idx| {
            let path = config.bucket_path_in(&dir, idx);
            read_bucket_toc(&path, idx, config.buckets(), cipher.as_ref())
        })
        .collect::<io::Result<Vec<_>>>()?;

    let dirs = build_directory_index(&buckets);
    Ok(BucketIndex {
        buckets,
        dirs,
        cipher,
    })
}

#[cfg(unix)]
const DEFAULT_XDG_DATA_DIRS: &str = "/usr/local/share:/usr/share";

fn resolve_bucket_dir(configured: &Path, app_name: Option<&Path>) -> io::Result<PathBuf> {
    #[cfg(unix)]
    let xdg_data_dirs = env::var_os("XDG_DATA_DIRS");
    #[cfg(not(unix))]
    let xdg_data_dirs: Option<std::ffi::OsString> = None;

    resolve_bucket_dir_with(
        configured,
        app_name,
        env::var_os("BEVY_ASSET_ROOT").as_deref(),
        xdg_data_dirs.as_deref(),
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
    app_name: Option<&Path>,
    asset_root: Option<&OsStr>,
    xdg_data_dirs: Option<&OsStr>,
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

    #[cfg(unix)]
    if let Some(app_name) = app_name.filter(|path| is_safe_relative_subpath(path)) {
        let dirs_raw = xdg_data_dirs
            .filter(|raw| !raw.is_empty())
            .unwrap_or_else(|| OsStr::new(DEFAULT_XDG_DATA_DIRS));
        for base in env::split_paths(dirs_raw) {
            if !base.is_absolute() {
                continue;
            }
            let candidate = base.join(app_name).join(configured);
            if candidate.is_dir() {
                return Ok(candidate);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (app_name, xdg_data_dirs);

    Ok(direct)
}

#[cfg(unix)]
fn is_safe_relative_subpath(path: &Path) -> bool {
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    has_normal
}

fn read_bucket_toc(
    path: &Path,
    expected_bucket: usize,
    total_buckets: NonZeroUsize,
    cipher: Option<&BucketCipher>,
) -> io::Result<BucketData> {
    let mut file = File::open(path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to open bucket {}: {err}", path.display()),
        )
    })?;
    let file_len = file.metadata()?.len();

    let (header, header_bytes) = BucketHeader::read_raw_from(&mut file)?;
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
        &mut file,
        path,
        header,
        &header_bytes,
        expected_bucket,
        cipher,
    )?;
    let entries = parse_toc_entries(&toc_plain, path, header, expected_bucket, total_buckets)?;

    Ok(BucketData {
        file: into_bucket_file(file),
        entries,
    })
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
    let mut toc_buf = vec![0_u8; toc_len];
    reader.read_exact(&mut toc_buf)?;

    if let Some(cipher) = cipher {
        cipher.decrypt_toc_in_place(expected_bucket, &header.digest, header_bytes, &mut toc_buf)?;
    }

    if header.is_toc_compressed() {
        codec::decompress_zstd(&toc_buf, header.toc_raw_len)
    } else {
        if u64::try_from(toc_buf.len()).ok() != Some(header.toc_raw_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bucket TOC length mismatch in {}", path.display()),
            ));
        }
        Ok(toc_buf)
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

    let mut meta_buf = [0_u8; 57];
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
    let mut content_hash = [0_u8; 32];
    content_hash.copy_from_slice(&meta_buf[25..57]);

    let meta = EntryMeta {
        flags,
        offset,
        stored_len,
        raw_len,
        content_hash,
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

    if encrypted {
        if meta.stored_len < AEAD_TAG_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "encrypted entry {entry_path:?} is shorter than AEAD tag in bucket {}",
                    bucket_path.display()
                ),
            ));
        }
        if encrypted_entry_layout(meta.stored_len).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "encrypted entry {entry_path:?} has invalid chunk framing in bucket {}",
                    bucket_path.display()
                ),
            ));
        }
    }

    if meta.flags & ENTRY_FLAG_COMPRESSED == 0 {
        let expected_stored = if encrypted {
            encrypted_entry_stored_len(meta.raw_len)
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

fn build_directory_index(buckets: &[BucketData]) -> HashMap<String, Vec<PathBuf>> {
    let mut tree: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    tree.insert(String::new(), BTreeSet::new());

    for path in buckets.iter().flat_map(|bucket| bucket.entries.keys()) {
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

    use super::{ExtoAssetReader, parse_toc_entries, resolve_bucket_dir_with, resolve_seek};
    use crate::format::{
        AEAD_CHUNK_SIZE_U64, AEAD_CHUNK_STORED_SIZE, AEAD_TAG_SIZE, BucketHeader,
        ENTRY_FLAG_COMPRESSED, ExtoConfig, HEADER_FLAG_ENCRYPTED, HEADER_SIZE, bucket_for_path,
        encrypted_entry_stored_len,
    };
    use bevy_asset::{
        AsyncSeekExt,
        io::{AssetReader, AssetReaderError, Reader},
    };
    use futures_lite::future::block_on;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

    fn encode_toc_entry(
        path: &[u8],
        flags: u8,
        offset: u64,
        stored_len: u64,
        raw_len: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + path.len() + 57);
        buf.extend_from_slice(&u32::try_from(path.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(path);
        buf.push(flags);
        buf.extend_from_slice(&offset.to_le_bytes());
        buf.extend_from_slice(&stored_len.to_le_bytes());
        buf.extend_from_slice(&raw_len.to_le_bytes());
        buf.extend_from_slice(&[0_u8; 32]);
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

        let resolved = resolve_bucket_dir_with(
            Path::new("exto"),
            None,
            Some(asset_root.as_os_str()),
            None,
            || Err(io::Error::other("exe_dir should not be queried")),
        )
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

        let resolved = resolve_bucket_dir_with(
            Path::new("exto"),
            None,
            Some(asset_root.as_os_str()),
            None,
            || Ok(exe_dir.clone()),
        )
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

        let resolved =
            resolve_bucket_dir_with(Path::new("src"), None, Some(OsStr::new("")), None, || {
                Ok(exe_dir.clone())
            })
            .unwrap();

        assert_eq!(resolved, exe_buckets);
    }

    #[test]
    fn cargo_deps_examples_and_out_fall_back_to_profile_dir() {
        let tmp = TestDir::new("cargo_layouts");
        let profile = tmp.0.join("target").join("debug");
        let profile_buckets = profile.join("exto");
        fs::create_dir_all(&profile_buckets).unwrap();

        for exe_dir in [
            profile.join("deps"),
            profile.join("examples"),
            profile.join("build/pkg/hash/out"),
            profile.join("build/pkg-hash/out"),
        ] {
            let resolved =
                resolve_bucket_dir_with(
                    Path::new("exto"),
                    None,
                    None,
                    None,
                    || Ok(exe_dir.clone()),
                )
                .unwrap();
            assert_eq!(
                resolved,
                profile_buckets,
                "failed for {}",
                exe_dir.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn xdg_data_dirs_fallback_used_when_app_name_is_set() {
        let tmp = TestDir::new("xdg_fallback");
        let exe_dir = tmp.0.join("app").join("bin");
        fs::create_dir_all(&exe_dir).unwrap();

        let first_share = tmp.0.join("first_share");
        let second_share = tmp.0.join("second_share");
        let third_share = tmp.0.join("third_share");
        let second_buckets = second_share.join("exofactory").join("exo_data");
        let third_buckets = third_share.join("exofactory").join("exo_data");
        fs::create_dir_all(&first_share).unwrap();
        fs::create_dir_all(&second_buckets).unwrap();
        fs::create_dir_all(&third_buckets).unwrap();

        let xdg_dirs = std::env::join_paths([
            Path::new("relative_ignored"),
            first_share.as_path(),
            second_share.as_path(),
            third_share.as_path(),
        ])
        .unwrap();

        let resolved = resolve_bucket_dir_with(
            Path::new("exo_data"),
            Some(Path::new("exofactory")),
            None,
            Some(xdg_dirs.as_os_str()),
            || Ok(exe_dir.clone()),
        )
        .unwrap();

        assert_eq!(resolved, second_buckets);
    }

    #[cfg(unix)]
    #[test]
    fn exe_dir_takes_precedence_over_xdg_data_dirs() {
        let tmp = TestDir::new("xdg_precedence");
        let exe_dir = tmp.0.join("app").join("bin");
        let exe_buckets = exe_dir.join("exo_data");
        let xdg_share = tmp.0.join("share");
        let xdg_buckets = xdg_share.join("exofactory").join("exo_data");
        fs::create_dir_all(&exe_buckets).unwrap();
        fs::create_dir_all(&xdg_buckets).unwrap();

        let resolved = resolve_bucket_dir_with(
            Path::new("exo_data"),
            Some(Path::new("exofactory")),
            None,
            Some(xdg_share.as_os_str()),
            || Ok(exe_dir.clone()),
        )
        .unwrap();

        assert_eq!(resolved, exe_buckets);
    }

    #[cfg(unix)]
    #[test]
    fn xdg_data_dirs_ignored_without_safe_app_name() {
        let tmp = TestDir::new("xdg_unsafe_app_name");
        let exe_dir = tmp.0.join("app").join("bin");
        fs::create_dir_all(&exe_dir).unwrap();

        let xdg_share = tmp.0.join("share");
        let escaped_buckets = tmp.0.join("exo_data");
        fs::create_dir_all(xdg_share.join("exo_data")).unwrap();
        fs::create_dir_all(&escaped_buckets).unwrap();

        let abs_dir = tmp.0.join("abs_app");
        fs::create_dir_all(abs_dir.join("exo_data")).unwrap();

        for app_name in [
            None,
            Some(Path::new("")),
            Some(Path::new(".")),
            Some(Path::new("..")),
            Some(Path::new("../..")),
            Some(abs_dir.as_path()),
        ] {
            let resolved = resolve_bucket_dir_with(
                Path::new("exo_data"),
                app_name,
                None,
                Some(xdg_share.as_os_str()),
                || Ok(exe_dir.clone()),
            )
            .unwrap();
            assert_eq!(
                resolved,
                exe_dir.join("exo_data"),
                "failed for {app_name:?}"
            );
        }
    }

    #[test]
    fn with_app_name_configures_plugin_and_ignores_empty() {
        let cfg = ExtoConfig::new(1, "exodat", "exo_data")
            .unwrap()
            .with_app_name("exofactory");
        assert_eq!(cfg.app_name(), Some(Path::new("exofactory")));

        let plugin = crate::ExtoAssetPlugin::new(cfg.clone()).with_app_name("");
        assert_eq!(plugin.config().app_name(), None);

        let plugin = crate::ExtoAssetPlugin::new(cfg).with_app_name(Path::new("my_game"));
        assert_eq!(plugin.config().app_name(), Some(Path::new("my_game")));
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

    #[test]
    fn parse_toc_entries_validates_encrypted_chunk_framing() {
        let header_size = u64::try_from(HEADER_SIZE).unwrap();

        // Encrypted entry with malformed trailing chunk framing (`1..=AEAD_TAG_SIZE`).
        for bad_stored in [
            AEAD_CHUNK_STORED_SIZE + 1,
            AEAD_CHUNK_STORED_SIZE + AEAD_TAG_SIZE,
        ] {
            let bad_chunk = encode_toc_entry(
                b"a.txt",
                ENTRY_FLAG_COMPRESSED,
                header_size,
                bad_stored,
                999,
            );
            assert_toc_err(
                &bad_chunk,
                toc_header(
                    HEADER_FLAG_ENCRYPTED,
                    1,
                    header_size + bad_stored,
                    bad_chunk.len(),
                ),
                0,
                1,
                "invalid chunk framing",
            );
        }

        // Valid multi-chunk encrypted uncompressed entry passes.
        let multi_raw = AEAD_CHUNK_SIZE_U64 + 42;
        let multi_stored = encrypted_entry_stored_len(multi_raw).unwrap();
        let valid_multi = encode_toc_entry(b"a.txt", 0, header_size, multi_stored, multi_raw);
        assert_eq!(
            parse_toc_entries(
                &valid_multi,
                Path::new("test.gamedat"),
                toc_header(
                    HEADER_FLAG_ENCRYPTED,
                    1,
                    header_size + multi_stored,
                    valid_multi.len(),
                ),
                0,
                NonZeroUsize::new(1).unwrap(),
            )
            .unwrap()
            .len(),
            1
        );
    }

    #[test]
    fn asset_reader_futures_are_lazy_until_polled() {
        let missing = TestDir::new("lazy_futures").0.join("does_not_exist");
        let cfg = ExtoConfig::new(2, "gamedat", missing).unwrap();
        let reader = ExtoAssetReader::new(cfg);

        {
            let _read_fut = reader.read(Path::new("a.txt"));
            let _meta_fut = reader.read_meta(Path::new("a.txt"));
            let _dir_fut = reader.read_directory(Path::new(""));
            let _is_dir_fut = reader.is_directory(Path::new(""));
            assert!(reader.index.get().is_none());
        }
        assert!(reader.index.get().is_none());

        // Polling triggers index loading and preserves `ErrorKind` across repeated calls.
        for _ in 0..2 {
            let err = block_on(reader.is_directory(Path::new(""))).unwrap_err();
            assert!(
                matches!(err, AssetReaderError::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound),
                "expected NotFound Io error, got {err:?}"
            );
        }
        assert!(reader.index.get().is_some());
    }

    #[test]
    fn read_to_end_preallocates_exact_capacity_and_handles_seek() {
        let tmp = TestDir::new("read_to_end_prealloc");
        let assets = tmp.0.join("assets");
        let out_plain = tmp.0.join("out_plain");
        fs::create_dir_all(&assets).unwrap();

        let payload = vec![0x5a_u8; 100 * 1024];
        fs::write(assets.join("blob.bin"), &payload).unwrap();

        let plain_cfg = ExtoConfig::new(1, "gamedat", &out_plain)
            .unwrap()
            .with_compression(crate::format::Compression::None)
            .unwrap();
        crate::pack(&assets, &plain_cfg).unwrap();
        let plain_reader = ExtoAssetReader::open(plain_cfg).unwrap();

        block_on(async {
            let mut handle = plain_reader.read(Path::new("blob.bin")).await.unwrap();
            let mut buf = Vec::new();
            let n = handle.read_to_end(&mut buf).await.unwrap();
            assert_eq!(n, payload.len());
            assert_eq!(buf.len(), payload.len());
            assert_eq!(buf.capacity(), payload.len());

            // Seekable `read_to_end` after seeking reserves only the remaining tail.
            let mut handle = plain_reader.read(Path::new("blob.bin")).await.unwrap();
            let seekable = handle.seekable().unwrap();
            seekable.seek(io::SeekFrom::Start(4096)).await.unwrap();
            let mut tail = Vec::new();
            let n = seekable.read_to_end(&mut tail).await.unwrap();
            assert_eq!(n, payload.len() - 4096);
            assert_eq!(tail.capacity(), payload.len() - 4096);
        });

        #[cfg(feature = "encryption")]
        {
            let out_enc = tmp.0.join("out_enc");
            let key = crate::format::EncryptionKey::from_bytes([0x33; 32]);
            let enc_cfg = ExtoConfig::new(1, "gamedat", &out_enc)
                .unwrap()
                .with_compression(crate::format::Compression::None)
                .unwrap()
                .with_encryption(crate::format::Encryption::AesGcmSiv(key))
                .unwrap();
            crate::pack(&assets, &enc_cfg).unwrap();
            let enc_reader = ExtoAssetReader::open(enc_cfg).unwrap();

            block_on(async {
                let mut handle = enc_reader.read(Path::new("blob.bin")).await.unwrap();
                let mut buf = Vec::new();
                let n = handle.read_to_end(&mut buf).await.unwrap();
                assert_eq!(n, payload.len());
                assert_eq!(buf, payload);
                assert_eq!(buf.capacity(), payload.len());
            });
        }

        #[cfg(feature = "compression")]
        {
            let out_comp = tmp.0.join("out_comp");
            let comp_cfg = ExtoConfig::new(1, "gamedat", &out_comp)
                .unwrap()
                .with_compression(crate::format::Compression::Zstd(3))
                .unwrap();
            crate::pack(&assets, &comp_cfg).unwrap();
            let comp_reader = ExtoAssetReader::open(comp_cfg).unwrap();

            block_on(async {
                let mut handle = comp_reader.read(Path::new("blob.bin")).await.unwrap();
                let mut buf = Vec::new();
                let n = handle.read_to_end(&mut buf).await.unwrap();
                assert_eq!(n, payload.len());
                assert_eq!(buf, payload);
                // Preallocation with +1 spare byte avoids the 2x realloc on std's EOF probe.
                assert_eq!(buf.capacity(), payload.len() + 1);
            });
        }
    }

    #[test]
    fn resolve_seek_handles_bounds_and_overflow() {
        assert_eq!(resolve_seek(4, 10, std::io::SeekFrom::Start(7)).unwrap(), 7);
        assert_eq!(resolve_seek(4, 10, std::io::SeekFrom::End(-3)).unwrap(), 7);
        assert_eq!(
            resolve_seek(4, 10, std::io::SeekFrom::Current(-4)).unwrap(),
            0
        );
        assert!(resolve_seek(4, 10, std::io::SeekFrom::End(-11)).is_err());
        assert!(resolve_seek(4, 10, std::io::SeekFrom::Current(-5)).is_err());
        assert!(resolve_seek(u64::MAX, 10, std::io::SeekFrom::Current(1)).is_err());
    }
}
