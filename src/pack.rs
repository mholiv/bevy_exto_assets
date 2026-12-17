//! Deterministic, incremental asset bucket packer with optional Zstandard compression and
//! AES-256-GCM-SIV encryption.

use std::{
    collections::HashSet,
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::{
    codec::{self, BucketCipher, BucketCompressor, ChunkEncryptWriter, StreamCompressOutcome},
    format::{
        AEAD_TAG_SIZE, BucketHeader, Compression, ENTRY_FLAG_COMPRESSED, Encryption, ExtoConfig,
        HEADER_FLAG_ENCRYPTED, HEADER_FLAG_TOC_COMPRESSED, HEADER_SIZE, MAGIC, bucket_filename,
        bucket_for_path, normalize_asset_path,
    },
};

/// Single source asset discovered under the asset root.
#[derive(Debug, Clone)]
pub struct SourceAsset {
    /// Forward-slash normalized relative path stored in the bucket TOC.
    pub norm_path: String,
    /// Absolute or filesystem path to the source file on disk.
    pub full_path: PathBuf,
}

/// Summary of an incremental packing run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackReport {
    /// Indices of buckets that were written because they were missing or changed.
    pub rebuilt_buckets: Vec<usize>,
    /// Indices of buckets that were already up-to-date and left untouched.
    pub skipped_buckets: Vec<usize>,
    /// Number of stale `EXTO` bucket files removed from the output directory.
    pub removed_stale: usize,
    /// Total number of source assets packed across all buckets.
    pub total_assets: usize,
}

struct WrittenEntry<'a> {
    norm_path: &'a str,
    flags: u8,
    offset: u64,
    stored_len: u64,
    raw_len: u64,
    content_hash: [u8; 32],
}

/// Recursively collects all asset files and visited directories under `assets_dir`.
///
/// Returns `(files, dirs)`, both sorted deterministically.
///
/// # Errors
///
/// Returns an [`io::Error`] if `assets_dir` is not a readable directory, contains a directory
/// symlink cycle, contains an invalid non-UTF-8 relative path, or contains two files that
/// normalize to the same asset path.
pub fn collect_assets(assets_dir: &Path) -> io::Result<(Vec<SourceAsset>, Vec<PathBuf>)> {
    collect_assets_filtered(assets_dir, |_| true)
}

/// Recursively collects asset files matching `is_included` and all visited directories under
/// `assets_dir`.
///
/// Excluded files are skipped before collision checks, and dangling symlinks whose normalized
/// relative path is not included are ignored. Returns `(files, dirs)`, both sorted
/// deterministically.
///
/// # Errors
///
/// Returns an [`io::Error`] if `assets_dir` is not a readable directory, contains a directory
/// symlink cycle, contains an included dangling symlink, contains an invalid non-UTF-8 relative
/// path, or contains two included files that normalize to the same asset path.
pub fn collect_assets_filtered(
    assets_dir: &Path,
    is_included: impl Fn(&str) -> bool,
) -> io::Result<(Vec<SourceAsset>, Vec<PathBuf>)> {
    if !assets_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("assets directory not found: {}", assets_dir.display()),
        ));
    }

    // Seed with root and all ancestors so symlinks to `.`, `..`, or `/` fail on the first hop.
    let mut ancestors: HashSet<PathBuf> = fs::canonicalize(assets_dir)?
        .ancestors()
        .map(Path::to_path_buf)
        .collect();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    visit_dir(
        assets_dir,
        assets_dir,
        &is_included,
        &mut ancestors,
        &mut dirs,
        &mut files,
    )?;
    dirs.sort();
    files.sort_by(|a, b| {
        a.norm_path
            .cmp(&b.norm_path)
            .then_with(|| a.full_path.cmp(&b.full_path))
    });

    if let Some((first, second)) = files.windows(2).find_map(|pair| match pair {
        [a, b] if a.norm_path == b.norm_path => Some((a, b)),
        _ => None,
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "colliding normalized asset path {:?}: {} and {}",
                first.norm_path,
                first.full_path.display(),
                second.full_path.display(),
            ),
        ));
    }

    Ok((files, dirs))
}

fn normalized_relative_path(root: &Path, path: &Path) -> io::Result<String> {
    let rel = path.strip_prefix(root).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to strip asset root prefix: {err}"),
        )
    })?;
    normalize_asset_path(rel).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid or non-UTF-8 asset path: {}", rel.display()),
        )
    })
}

fn visit_dir<F: Fn(&str) -> bool>(
    root: &Path,
    dir: &Path,
    is_included: &F,
    ancestors: &mut HashSet<PathBuf>,
    dirs: &mut Vec<PathBuf>,
    files: &mut Vec<SourceAsset>,
) -> io::Result<()> {
    dirs.push(dir.to_path_buf());
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        let is_dir = if file_type.is_symlink() {
            match fs::metadata(&path) {
                Ok(meta) => meta.is_dir(),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Skip dangling symlinks (e.g., editor lockfiles) excluded by the filter.
                    if normalized_relative_path(root, &path)
                        .is_ok_and(|norm_path| !is_included(&norm_path))
                    {
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        } else {
            file_type.is_dir()
        };
        if is_dir {
            let canonical = fs::canonicalize(&path)?;
            if !ancestors.insert(canonical.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "symlink cycle detected in assets directory: {}",
                        path.display()
                    ),
                ));
            }
            let result = visit_dir(root, &path, is_included, ancestors, dirs, files);
            ancestors.remove(&canonical);
            result?;
        } else {
            let norm_path = normalized_relative_path(root, &path)?;
            if is_included(&norm_path) {
                files.push(SourceAsset {
                    norm_path,
                    full_path: path,
                });
            }
        }
    }
    Ok(())
}

/// Minimum raw asset size eligible for per-asset compressed caching.
// shortcut: fixed 256 KiB threshold avoids remote RTT amplification on small files; make configurable if needed
pub const ASSET_CACHE_MIN_BYTES: u64 = 256 * 1024;

/// Build-time cache hook for deterministic buckets and large compressed asset payloads.
///
/// Cache operations are non-fatal: returning `Err` causes the packer to warn and fall back to
/// local packing.
pub trait PackCache {
    /// Streams a cached bucket for `digest` into `dest`, returning `Ok(true)` on hit.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if the backend fails to read or stream the bucket.
    fn fetch_bucket(&self, digest: &[u8; 32], dest: &mut File) -> io::Result<bool>;

    /// Uploads a built bucket file at `src` under `digest`.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if the backend fails to store the bucket.
    fn store_bucket(&self, digest: &[u8; 32], src: &Path) -> io::Result<()>;

    /// Fetches a cached compressed payload for `(level, asset_hash)` into `dest`.
    ///
    /// Returns `Ok(None)` on miss, `Ok(Some(0))` if cached as incompressible, or `Ok(Some(len))`
    /// when `len` compressed bytes were written to `dest`.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if the backend fails to read or stream the cached asset.
    fn fetch_asset(
        &self,
        level: i32,
        asset_hash: &[u8; 32],
        dest: &mut File,
    ) -> io::Result<Option<u64>>;

    /// Stores either a compressed asset file (`Some(path)`) or an incompressible sentinel (`None`).
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if the backend fails to store the cached asset.
    fn store_asset(
        &self,
        level: i32,
        asset_hash: &[u8; 32],
        compressed_src: Option<&Path>,
    ) -> io::Result<()>;

    /// Reports a non-fatal cache warning.
    fn warn(&self, message: &str);
}

struct EntryDigestInfo {
    size: u64,
    content_hash: [u8; 32],
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    const fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }

    fn persist_to(mut self, target: &Path) -> io::Result<()> {
        let Some(tmp_path) = self.0.take() else {
            return Ok(());
        };
        if let Err(err) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Packs all sorted `files` into `output_dir` using `config`, rebuilding only buckets whose
/// content digest or codec settings changed.
///
/// # Errors
///
/// Propagates filesystem I/O errors or returns [`io::ErrorKind::InvalidData`] if a file changes
/// size while being hashed/packed, exceeds format size limits, or fails compression/encryption.
pub fn pack_collected(
    files: &[SourceAsset],
    output_dir: &Path,
    config: &ExtoConfig,
) -> io::Result<PackReport> {
    pack_collected_with_cache(files, output_dir, config, None)
}

/// Packs all sorted `files` into `output_dir` using `config` and an optional build cache.
///
/// # Errors
///
/// Propagates local filesystem I/O errors or returns [`io::ErrorKind::InvalidData`] if a file
/// changes size while being hashed/packed, exceeds format size limits, or fails
/// compression/encryption. Cache errors are non-fatal and fall back to local packing.
pub fn pack_collected_with_cache(
    files: &[SourceAsset],
    output_dir: &Path,
    config: &ExtoConfig,
    cache: Option<&dyn PackCache>,
) -> io::Result<PackReport> {
    fs::create_dir_all(output_dir)?;
    let pack_lock = lock_output_dir(output_dir)?;

    let cipher = match config.encryption() {
        Encryption::None => None,
        Encryption::AesGcmSiv(key) => Some(BucketCipher::new(key)?),
    };

    let bucket_count = config.buckets().get();
    let mut grouped: Vec<Vec<&SourceAsset>> = vec![Vec::new(); bucket_count];
    for asset in files {
        let bucket = bucket_for_path(&asset.norm_path, config.buckets());
        if let Some(slot) = grouped.get_mut(bucket) {
            slot.push(asset);
        }
    }

    // `files` is already sorted by `norm_path`, so every bucket slice is sorted too.
    let mut compressor: Option<BucketCompressor> = None;
    let mut rebuilt_buckets = Vec::new();
    let mut skipped_buckets = Vec::new();
    for (index, entries) in grouped.iter().enumerate() {
        let rebuilt = sync_bucket(
            index,
            entries,
            output_dir,
            config,
            cipher.as_ref(),
            &mut compressor,
            cache,
        )?;
        if rebuilt {
            rebuilt_buckets.push(index);
        } else {
            skipped_buckets.push(index);
        }
    }

    let removed_stale = cleanup_stale_buckets(output_dir, config)?;
    drop(pack_lock);
    Ok(PackReport {
        rebuilt_buckets,
        skipped_buckets,
        removed_stale,
        total_assets: files.len(),
    })
}

fn lock_output_dir(output_dir: &Path) -> io::Result<Option<File>> {
    let canonical = fs::canonicalize(output_dir)?;
    let hash = blake3::hash(canonical.as_os_str().as_encoded_bytes());
    // shortcut: leaves a 0-byte lockfile per canonical output_dir in temp_dir (and may collide
    // across OS users on shared `/tmp` for the same world-writable path); keeps `output_dir` clean
    // and avoids Unix unlinked-inode / Windows DELETE_PENDING races.
    let lock_path = env::temp_dir().join(format!("bevy_exto_assets_{}.lock", hash.to_hex()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    loop {
        match file.lock() {
            Ok(()) => return Ok(Some(file)),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::Unsupported => return Ok(None),
            Err(err) => return Err(err),
        }
    }
}

fn sync_bucket(
    index: usize,
    entries: &[&SourceAsset],
    output_dir: &Path,
    config: &ExtoConfig,
    cipher: Option<&BucketCipher>,
    compressor: &mut Option<BucketCompressor>,
    cache: Option<&dyn PackCache>,
) -> io::Result<bool> {
    let entry_count = u32::try_from(entries.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bucket {index} exceeds u32::MAX entries"),
        )
    })?;

    // shortcut: hashes source bytes per bucket on asset change; add an OUT_DIR stat cache if asset sets grow to multi-GB
    let (digest, entry_infos) = compute_bucket_digest(index, entries, config)?;
    let target_path = config.bucket_path_in(output_dir, index);

    if is_bucket_up_to_date(&target_path, digest, entry_count, config.is_encrypted()) {
        return Ok(false);
    }

    if let Some(cache) = cache
        && try_restore_bucket_from_cache(
            cache,
            &target_path,
            digest,
            entry_count,
            config.is_encrypted(),
        )?
    {
        return Ok(true);
    }

    let bucket_compressor = match compressor {
        Some(existing) => existing,
        None => compressor.insert(BucketCompressor::new(config.compression())?),
    };

    write_bucket_atomic(
        index,
        &target_path,
        entries,
        &entry_infos,
        digest,
        entry_count,
        config,
        bucket_compressor,
        cipher,
        cache,
    )?;

    if let Some(cache) = cache
        && let Err(err) = cache.store_bucket(&digest, &target_path)
    {
        cache.warn(&format!("cache bucket store failed: {err}"));
    }

    Ok(true)
}

fn try_restore_bucket_from_cache(
    cache: &dyn PackCache,
    target_path: &Path,
    expected_digest: [u8; 32],
    expected_entries: u32,
    expected_encrypted: bool,
) -> io::Result<bool> {
    let (tmp_path, mut tmp_file) = create_temp_bucket_file(target_path, &NEXT_TEMP_ID)?;
    let tmp_guard = TempFileGuard::new(tmp_path);

    let hit = match cache.fetch_bucket(&expected_digest, &mut tmp_file) {
        Ok(hit) => hit,
        Err(err) => {
            cache.warn(&format!("cache bucket fetch failed: {err}"));
            return Ok(false);
        }
    };
    if !hit {
        return Ok(false);
    }

    if let Err(err) = tmp_file.flush() {
        cache.warn(&format!("cache bucket flush failed: {err}"));
        return Ok(false);
    }
    drop(tmp_file);

    if !is_bucket_up_to_date(
        tmp_guard.path(),
        expected_digest,
        expected_entries,
        expected_encrypted,
    ) {
        cache.warn("ignoring corrupt cached bucket; rebuilding locally");
        return Ok(false);
    }

    tmp_guard.persist_to(target_path)?;
    Ok(true)
}

fn compute_bucket_digest(
    index: usize,
    entries: &[&SourceAsset],
    config: &ExtoConfig,
) -> io::Result<([u8; 32], Vec<EntryDigestInfo>)> {
    let mut hasher = blake3::Hasher::new_derive_key("bevy_exto_assets v1 bucket digest");
    hasher.update(&u64::try_from(index).unwrap_or(u64::MAX).to_le_bytes());

    match config.compression() {
        Compression::None => {
            hasher.update(&[0_u8]);
            hasher.update(&0_i32.to_le_bytes());
        }
        Compression::Zstd(level) => {
            hasher.update(&[1_u8]);
            hasher.update(&level.to_le_bytes());
        }
    }

    match config.encryption() {
        Encryption::None => {
            hasher.update(&[0_u8]);
        }
        Encryption::AesGcmSiv(key) => {
            hasher.update(&[1_u8]);
            // Mixing a one-way key commitment detects key rotation and prevents offline guessing
            // against plaintext bucket digests without ever storing key bytes in the header.
            hasher.update(&codec::key_commitment(key));
        }
    }

    let mut entry_infos = Vec::with_capacity(entries.len());
    let mut buf = vec![0_u8; 64 * 1024];

    for entry in entries {
        let mut file = File::open(&entry.full_path)?;
        let expected_len = file.metadata()?.len();
        let path_bytes = entry.norm_path.as_bytes();
        let path_len = u32::try_from(path_bytes.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("asset path exceeds u32::MAX bytes: {}", entry.norm_path),
            )
        })?;

        let mut asset_hasher = blake3::Hasher::new();

        let mut total_read = 0_u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                asset_hasher.update(chunk);
            }
            total_read = total_read
                .checked_add(u64::try_from(n).unwrap_or(u64::MAX))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "file size overflow"))?;
        }

        if total_read != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("asset changed while hashing: {}", entry.full_path.display()),
            ));
        }
        let content_hash = *asset_hasher.finalize().as_bytes();
        hasher.update(&path_len.to_le_bytes());
        hasher.update(path_bytes);
        hasher.update(&expected_len.to_le_bytes());
        hasher.update(&content_hash);
        entry_infos.push(EntryDigestInfo {
            size: expected_len,
            content_hash,
        });
    }

    Ok((*hasher.finalize().as_bytes(), entry_infos))
}

fn is_bucket_up_to_date(
    path: &Path,
    expected_digest: [u8; 32],
    expected_entries: u32,
    expected_encrypted: bool,
) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let file_len = meta.len();
    if file_len < u64::try_from(HEADER_SIZE).unwrap_or(u64::MAX) {
        return false;
    }
    BucketHeader::read_raw_from(&mut file).is_ok_and(|(header, _raw)| {
        header.digest == expected_digest
            && header.entry_count == expected_entries
            && header.is_encrypted() == expected_encrypted
            && header.toc_offset.checked_add(header.toc_len) == Some(file_len)
    })
}

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(0);
const MAX_TEMP_CREATE_ATTEMPTS: usize = 64;

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper threading precomputed bucket state and reusable codec handles"
)]
fn write_bucket_atomic(
    index: usize,
    target_path: &Path,
    entries: &[&SourceAsset],
    entry_infos: &[EntryDigestInfo],
    digest: [u8; 32],
    entry_count: u32,
    config: &ExtoConfig,
    compressor: &mut BucketCompressor,
    cipher: Option<&BucketCipher>,
    cache: Option<&dyn PackCache>,
) -> io::Result<()> {
    let (tmp_path, file) = create_temp_bucket_file(target_path, &NEXT_TEMP_ID)?;
    let tmp_guard = TempFileGuard::new(tmp_path);
    write_bucket_file(
        index,
        target_path,
        file,
        entries,
        entry_infos,
        digest,
        entry_count,
        config,
        compressor,
        cipher,
        cache,
    )?;
    tmp_guard.persist_to(target_path)
}

fn create_temp_bucket_file(
    target_path: &Path,
    counter: &AtomicUsize,
) -> io::Result<(PathBuf, File)> {
    let pid = process::id();
    for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let seq = counter.fetch_add(1, Ordering::Relaxed);
        let tmp_path = temp_bucket_path(target_path, pid, seq);
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "failed to create unique temporary bucket file for {}",
            target_path.display()
        ),
    ))
}

fn temp_bucket_path(target_path: &Path, pid: u32, seq: usize) -> PathBuf {
    let file_name = target_path.file_name().map_or_else(
        || format!(".exto.{pid}.{seq}.tmp"),
        |name| format!(".{}.{pid}.{seq}.tmp", name.to_string_lossy()),
    );
    target_path.with_file_name(file_name)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal single-pass writer threading bucket metadata and reusable codec handles"
)]
fn write_bucket_file(
    index: usize,
    target_path: &Path,
    file: File,
    entries: &[&SourceAsset],
    entry_infos: &[EntryDigestInfo],
    digest: [u8; 32],
    entry_count: u32,
    config: &ExtoConfig,
    compressor: &mut BucketCompressor,
    cipher: Option<&BucketCipher>,
    cache: Option<&dyn PackCache>,
) -> io::Result<()> {
    let mut writer = BufWriter::new(file);

    // Reserve header bytes at offset 0; overwritten once final TOC offset/length are known.
    writer.write_all(&[0_u8; HEADER_SIZE])?;

    let mut current_offset = u64::try_from(HEADER_SIZE)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "header size overflow"))?;
    let mut written_entries = Vec::with_capacity(entries.len());

    for (entry, info) in entries.iter().zip(entry_infos) {
        let (entry_flags, stored_len) = write_entry_payload(
            index,
            target_path,
            entry,
            info,
            current_offset,
            config.compression(),
            compressor,
            cipher,
            cache,
            &mut writer,
        )?;

        written_entries.push(WrittenEntry {
            norm_path: &entry.norm_path,
            flags: entry_flags,
            offset: current_offset,
            stored_len,
            raw_len: info.size,
            content_hash: info.content_hash,
        });

        current_offset = current_offset
            .checked_add(stored_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bucket payload overflow"))?;
    }

    let toc_offset = current_offset;
    let toc_plain = encode_toc(&written_entries)?;
    let toc_raw_len = u64::try_from(toc_plain.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "bucket TOC byte length overflow",
        )
    })?;

    let (mut toc_payload, toc_compressed) = compressor.compress_vec_if_smaller(toc_plain);
    let toc_pre_len = u64::try_from(toc_payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "bucket TOC byte length overflow",
        )
    })?;
    let toc_len = if cipher.is_some() {
        toc_pre_len.checked_add(AEAD_TAG_SIZE).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "bucket TOC byte length overflow",
            )
        })?
    } else {
        toc_pre_len
    };

    let flags = if cipher.is_some() {
        HEADER_FLAG_ENCRYPTED
    } else {
        0
    } | if toc_compressed {
        HEADER_FLAG_TOC_COMPRESSED
    } else {
        0
    };

    let header = BucketHeader {
        flags,
        digest,
        entry_count,
        toc_offset,
        toc_len,
        toc_raw_len,
    };
    let header_bytes = header.encode();

    if let Some(cipher) = cipher {
        cipher.encrypt_toc_in_place(index, &digest, &header_bytes, &mut toc_payload)?;
        if u64::try_from(toc_payload.len()).ok() != Some(toc_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted bucket TOC length mismatch",
            ));
        }
    }
    writer.write_all(&toc_payload)?;

    writer.flush()?;
    let mut file = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    let final_len = toc_offset
        .checked_add(toc_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bucket size overflow"))?;
    file.set_len(final_len)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header_bytes)?;
    file.flush()?;
    Ok(())
}

#[cfg_attr(
    feature = "encryption",
    expect(
        clippy::large_enum_variant,
        reason = "short-lived stack wrapper for a single entry write; avoids boxing per entry"
    )
)]
enum EntrySink<'a, W> {
    Plain(&'a mut W),
    Encrypted(ChunkEncryptWriter<'a, W>),
}

impl<'a, W: Write> EntrySink<'a, W> {
    fn open(
        writer: &'a mut W,
        entry_cipher: Option<codec::EntryCipher>,
        expected_len: u64,
    ) -> Self {
        match entry_cipher {
            Some(cipher) => Self::Encrypted(ChunkEncryptWriter::new(cipher, writer, expected_len)),
            None => Self::Plain(writer),
        }
    }

    fn finish(self, plain_written: u64) -> io::Result<u64> {
        match self {
            Self::Plain(_) => Ok(plain_written),
            Self::Encrypted(chunk_writer) => chunk_writer.finish(),
        }
    }
}

impl<W: Write> Write for EntrySink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(writer) => writer.write(buf),
            Self::Encrypted(chunk_writer) => chunk_writer.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(writer) => writer.flush(),
            Self::Encrypted(chunk_writer) => chunk_writer.flush(),
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal per-entry writer threading bucket context and reusable codec handles"
)]
fn write_entry_payload(
    index: usize,
    target_path: &Path,
    entry: &SourceAsset,
    info: &EntryDigestInfo,
    start_offset: u64,
    compression: Compression,
    compressor: &mut BucketCompressor,
    cipher: Option<&BucketCipher>,
    cache: Option<&dyn PackCache>,
    writer: &mut (impl Write + Seek),
) -> io::Result<(u8, u64)> {
    let expected_len = info.size;
    let mut source = File::open(&entry.full_path)?;
    let make_cipher = |flags| {
        cipher
            .map(|c| {
                c.entry_cipher(
                    index,
                    &info.content_hash,
                    &entry.norm_path,
                    flags,
                    expected_len,
                )
            })
            .transpose()
    };

    if let Compression::Zstd(level) = compression
        && expected_len > 0
    {
        if let Some(cache) = cache
            && expected_len >= ASSET_CACHE_MIN_BYTES
        {
            if let Some(written) = write_cached_compressed_entry(
                target_path,
                entry,
                expected_len,
                start_offset,
                level,
                &info.content_hash,
                cache,
                &mut source,
                compressor,
                make_cipher,
                writer,
            )? {
                return Ok(written);
            }
        } else {
            let mut sink =
                EntrySink::open(writer, make_cipher(ENTRY_FLAG_COMPRESSED)?, expected_len);
            match compressor.compress_stream_if_smaller(&mut source, expected_len, &mut sink)? {
                StreamCompressOutcome::Compressed { written } => {
                    return Ok((ENTRY_FLAG_COMPRESSED, sink.finish(written)?));
                }
                StreamCompressOutcome::NotSmaller => {}
                StreamCompressOutcome::SourceLengthMismatch => {
                    return Err(asset_changed_err(&entry.full_path));
                }
            }
            drop(sink);
            // Rewind over any aborted compressed bytes before streaming the raw fallback.
            writer.seek(SeekFrom::Start(start_offset))?;
            source.seek(SeekFrom::Start(0))?;
        }
    }

    let mut reader = BufReader::new(source);
    let mut sink = EntrySink::open(writer, make_cipher(0)?, expected_len);
    let copied = io::copy(&mut reader, &mut sink)?;
    if copied != expected_len {
        return Err(asset_changed_err(&entry.full_path));
    }
    Ok((0_u8, sink.finish(copied)?))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal per-entry cache helper threading bucket context and reusable codec handles"
)]
fn write_cached_compressed_entry(
    target_path: &Path,
    entry: &SourceAsset,
    expected_len: u64,
    start_offset: u64,
    level: i32,
    asset_hash: &[u8; 32],
    cache: &dyn PackCache,
    source: &mut File,
    compressor: &mut BucketCompressor,
    make_cipher: impl Fn(u8) -> io::Result<Option<codec::EntryCipher>>,
    writer: &mut (impl Write + Seek),
) -> io::Result<Option<(u8, u64)>> {
    let (tmp_path, mut tmp_file) = create_temp_bucket_file(target_path, &NEXT_TEMP_ID)?;
    let tmp_guard = TempFileGuard::new(tmp_path);

    match cache.fetch_asset(level, asset_hash, &mut tmp_file) {
        Ok(Some(0)) => return Ok(None),
        Ok(Some(len)) if len < expected_len => {
            tmp_file.flush()?;
            tmp_file.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::new(&mut tmp_file);
            let mut sink =
                EntrySink::open(writer, make_cipher(ENTRY_FLAG_COMPRESSED)?, expected_len);
            let copied = io::copy(&mut reader, &mut sink)?;
            if copied == len {
                return Ok(Some((ENTRY_FLAG_COMPRESSED, sink.finish(copied)?)));
            }
            drop(sink);
            writer.seek(SeekFrom::Start(start_offset))?;
            cache.warn("cached compressed asset length mismatch; recompressing locally");
        }
        Ok(Some(_)) => {
            cache.warn("ignoring invalid cached compressed asset; recompressing locally");
        }
        Ok(None) => {}
        Err(err) => {
            cache.warn(&format!("cache asset fetch failed: {err}"));
        }
    }

    tmp_file.set_len(0)?;
    tmp_file.seek(SeekFrom::Start(0))?;
    let mut tmp_writer = BufWriter::new(tmp_file);
    match compressor.compress_stream_if_smaller(source, expected_len, &mut tmp_writer)? {
        StreamCompressOutcome::Compressed { written } => {
            tmp_writer.flush()?;
            let mut tmp_file = tmp_writer
                .into_inner()
                .map_err(io::IntoInnerError::into_error)?;
            if let Err(err) = cache.store_asset(level, asset_hash, Some(tmp_guard.path())) {
                cache.warn(&format!("cache asset store failed: {err}"));
            }
            tmp_file.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::new(tmp_file);
            let mut sink =
                EntrySink::open(writer, make_cipher(ENTRY_FLAG_COMPRESSED)?, expected_len);
            let copied = io::copy(&mut reader, &mut sink)?;
            if copied != written {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compressed temp file length mismatch",
                ));
            }
            Ok(Some((ENTRY_FLAG_COMPRESSED, sink.finish(copied)?)))
        }
        StreamCompressOutcome::NotSmaller => {
            drop(tmp_writer);
            if let Err(err) = cache.store_asset(level, asset_hash, None) {
                cache.warn(&format!("cache asset store failed: {err}"));
            }
            source.seek(SeekFrom::Start(0))?;
            Ok(None)
        }
        StreamCompressOutcome::SourceLengthMismatch => Err(asset_changed_err(&entry.full_path)),
    }
}

fn encode_toc(entries: &[WrittenEntry<'_>]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for entry in entries {
        let path_bytes = entry.norm_path.as_bytes();
        let path_len = u32::try_from(path_bytes.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("asset path exceeds u32::MAX bytes: {}", entry.norm_path),
            )
        })?;
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(path_bytes);
        out.push(entry.flags);
        out.extend_from_slice(&entry.offset.to_le_bytes());
        out.extend_from_slice(&entry.stored_len.to_le_bytes());
        out.extend_from_slice(&entry.raw_len.to_le_bytes());
        out.extend_from_slice(&entry.content_hash);
    }
    Ok(out)
}

fn asset_changed_err(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("asset changed while writing bucket: {}", path.display()),
    )
}

fn cleanup_stale_buckets(output_dir: &Path, config: &ExtoConfig) -> io::Result<usize> {
    let expected: HashSet<String> = (0..config.buckets().get())
        .map(|index| bucket_filename(index, config.buckets(), config.extension()))
        .collect();

    let mut removed = 0_usize;
    for entry in fs::read_dir(output_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if expected.contains(&name) || !has_numeric_bucket_stem(&name) {
            continue;
        }
        if has_exto_magic(&path) {
            match fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(removed)
}

fn has_numeric_bucket_stem(file_name: &str) -> bool {
    file_name.split_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty() && !ext.is_empty() && stem.bytes().all(|b| b.is_ascii_digit())
    })
}

fn has_exto_magic(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic).is_ok() && magic == MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_temp_bucket_file_skips_existing_collision() {
        let dir =
            std::env::temp_dir().join(format!("bevy_exto_assets_temp_collision_{}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("0.gamedat");
        let counter = AtomicUsize::new(0);
        let colliding = temp_bucket_path(&target, process::id(), 0);
        fs::write(&colliding, b"sentinel").unwrap();

        let (created_path, file) = create_temp_bucket_file(&target, &counter).unwrap();
        drop(file);

        assert_ne!(created_path, colliding);
        assert_eq!(created_path, temp_bucket_path(&target, process::id(), 1));
        assert_eq!(fs::read(&colliding).unwrap(), b"sentinel");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    mod symlink_tests {
        use std::os::unix::fs::symlink;

        use super::*;

        struct TempDir(PathBuf);

        impl TempDir {
            fn new(label: &str) -> io::Result<Self> {
                let path = std::env::temp_dir()
                    .join(format!("bevy_exto_assets_{label}_{}", process::id()));
                let _ = fs::remove_dir_all(&path);
                fs::create_dir_all(&path)?;
                Ok(Self(path))
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn collect_assets_rejects_self_and_parent_symlink_cycles() -> io::Result<()> {
            for (label, target) in [("self_loop", "."), ("parent_loop", "..")] {
                let base = TempDir::new(label)?;
                let assets = base.0.join("assets");
                fs::create_dir_all(&assets)?;
                fs::write(assets.join("hello.txt"), b"hi")?;
                symlink(target, assets.join("loop"))?;

                let Err(err) = collect_assets(&assets) else {
                    return Err(io::Error::other(format!(
                        "expected cycle error for {label}"
                    )));
                };
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            }
            Ok(())
        }

        #[test]
        fn collect_assets_rejects_mutual_symlink_cycle() -> io::Result<()> {
            let base = TempDir::new("mutual_loop")?;
            let assets = base.0.join("assets");
            let a = assets.join("a");
            let b = assets.join("b");
            fs::create_dir_all(&a)?;
            fs::create_dir_all(&b)?;
            symlink("../b", a.join("to_b"))?;
            symlink("../a", b.join("to_a"))?;

            let Err(err) = collect_assets(&assets) else {
                return Err(io::Error::other("expected mutual cycle error"));
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            Ok(())
        }

        #[test]
        fn collect_assets_allows_non_cyclic_shared_symlink_targets() -> io::Result<()> {
            let base = TempDir::new("shared_symlink")?;
            let shared = base.0.join("shared");
            let assets = base.0.join("assets");
            fs::create_dir_all(&shared)?;
            fs::create_dir_all(&assets)?;
            fs::write(shared.join("tex.bin"), b"pixels")?;
            symlink(&shared, assets.join("a"))?;
            symlink(&shared, assets.join("b"))?;

            let (files, _dirs) = collect_assets(&assets)?;
            let paths: Vec<&str> = files.iter().map(|f| f.norm_path.as_str()).collect();
            assert_eq!(paths, vec!["a/tex.bin", "b/tex.bin"]);
            Ok(())
        }

        #[test]
        fn collect_assets_rejects_colliding_normalized_paths() -> io::Result<()> {
            let base = TempDir::new("colliding_paths")?;
            let assets = base.0.join("assets");
            let sub = assets.join("sub");
            fs::create_dir_all(&sub)?;
            fs::write(sub.join("a.png"), b"slash")?;
            fs::write(assets.join(r"sub\a.png"), b"backslash")?;

            let Err(err) = collect_assets(&assets) else {
                return Err(io::Error::other("expected normalized path collision error"));
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("sub/a.png"));
            Ok(())
        }

        #[test]
        fn collect_assets_filtered_skips_excluded_dangling_symlinks_and_rejects_included()
        -> io::Result<()> {
            let base = TempDir::new("dangling_symlink_filter")?;
            let assets = base.0.join("assets");
            let wip = assets.join("wip");
            fs::create_dir_all(&wip)?;
            fs::write(assets.join("keep.png"), b"png")?;
            symlink("user@host.1234", assets.join(".#scene.blend"))?;
            symlink("missing_target", wip.join("stale.png"))?;

            let (files, _dirs) = collect_assets_filtered(&assets, |path| {
                !path.starts_with("wip/") && !path.starts_with(".#")
            })?;
            let paths: Vec<&str> = files.iter().map(|f| f.norm_path.as_str()).collect();
            assert_eq!(paths, vec!["keep.png"]);

            let Err(err) = collect_assets_filtered(&assets, |path| !path.starts_with(".#")) else {
                return Err(io::Error::other(
                    "expected NotFound for included dangling symlink",
                ));
            };
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
            Ok(())
        }

        #[test]
        fn collect_assets_filtered_ignores_excluded_path_collisions() -> io::Result<()> {
            let base = TempDir::new("excluded_colliding_paths")?;
            let assets = base.0.join("assets");
            let wip = assets.join("wip");
            fs::create_dir_all(&wip)?;
            fs::write(assets.join("keep.png"), b"ok")?;
            fs::write(wip.join("a.png"), b"slash")?;
            fs::write(assets.join(r"wip\a.png"), b"backslash")?;

            let (files, _dirs) =
                collect_assets_filtered(&assets, |path| !path.starts_with("wip/"))?;
            let paths: Vec<&str> = files.iter().map(|f| f.norm_path.as_str()).collect();
            assert_eq!(paths, vec!["keep.png"]);
            Ok(())
        }
    }
}
