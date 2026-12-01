//! Deterministic, incremental asset bucket packer.

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use crate::format::{
    BucketHeader, ExtoConfig, HEADER_SIZE, MAGIC, bucket_filename, bucket_for_path,
    normalize_asset_path,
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

/// Recursively collects all asset files and visited directories under `assets_dir`.
///
/// Returns `(files, dirs)`, both sorted deterministically.
///
/// # Errors
///
/// Returns an [`io::Error`] if `assets_dir` is not a readable directory or contains an invalid
/// non-UTF-8 relative path.
pub fn collect_assets(assets_dir: &Path) -> io::Result<(Vec<SourceAsset>, Vec<PathBuf>)> {
    if !assets_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("assets directory not found: {}", assets_dir.display()),
        ));
    }

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    visit_dir(assets_dir, assets_dir, &mut dirs, &mut files)?;
    dirs.sort();
    files.sort_by(|a, b| a.norm_path.cmp(&b.norm_path));

    Ok((files, dirs))
}

fn visit_dir(
    root: &Path,
    dir: &Path,
    dirs: &mut Vec<PathBuf>,
    files: &mut Vec<SourceAsset>,
) -> io::Result<()> {
    dirs.push(dir.to_path_buf());
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            visit_dir(root, &path, dirs, files)?;
        } else {
            let rel = path.strip_prefix(root).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to strip asset root prefix: {err}"),
                )
            })?;
            let norm_path = normalize_asset_path(rel).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid or non-UTF-8 asset path: {}", rel.display()),
                )
            })?;
            files.push(SourceAsset {
                norm_path,
                full_path: path,
            });
        }
    }
    Ok(())
}

/// Packs all sorted `files` into `output_dir` using `config`, rebuilding only buckets whose
/// content digest changed.
///
/// # Errors
///
/// Propagates filesystem I/O errors or returns [`io::ErrorKind::InvalidData`] if a file changes
/// size while being hashed/packed or exceeds format size limits.
pub fn pack_collected(
    files: &[SourceAsset],
    output_dir: &Path,
    config: &ExtoConfig,
) -> io::Result<PackReport> {
    fs::create_dir_all(output_dir)?;

    let bucket_count = config.buckets().get();
    let mut grouped: Vec<Vec<&SourceAsset>> = vec![Vec::new(); bucket_count];
    for asset in files {
        let bucket = bucket_for_path(&asset.norm_path, config.buckets());
        if let Some(slot) = grouped.get_mut(bucket) {
            slot.push(asset);
        }
    }

    // `files` is already sorted by `norm_path`, so every bucket slice is sorted too.
    let mut rebuilt_buckets = Vec::new();
    let mut skipped_buckets = Vec::new();
    for (index, entries) in grouped.iter().enumerate() {
        let rebuilt = sync_bucket(index, entries, output_dir, config)?;
        if rebuilt {
            rebuilt_buckets.push(index);
        } else {
            skipped_buckets.push(index);
        }
    }

    let removed_stale = cleanup_stale_buckets(output_dir, config)?;
    Ok(PackReport {
        rebuilt_buckets,
        skipped_buckets,
        removed_stale,
        total_assets: files.len(),
    })
}

fn sync_bucket(
    index: usize,
    entries: &[&SourceAsset],
    output_dir: &Path,
    config: &ExtoConfig,
) -> io::Result<bool> {
    let entry_count = u32::try_from(entries.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bucket {index} exceeds u32::MAX entries"),
        )
    })?;

    // shortcut: hashes source bytes per bucket on asset change; add an OUT_DIR stat cache if asset sets grow to multi-GB
    let (digest, sizes) = compute_bucket_digest(entries)?;
    let target_path = config.bucket_path_in(output_dir, index);

    if is_bucket_up_to_date(&target_path, digest, entry_count) {
        return Ok(false);
    }

    write_bucket_atomic(&target_path, entries, &sizes, digest, entry_count)?;
    Ok(true)
}

fn compute_bucket_digest(entries: &[&SourceAsset]) -> io::Result<([u8; 32], Vec<u64>)> {
    let mut hasher = blake3::Hasher::new();
    let mut sizes = Vec::with_capacity(entries.len());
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

        hasher.update(&path_len.to_le_bytes());
        hasher.update(path_bytes);
        hasher.update(&expected_len.to_le_bytes());

        let mut total_read = 0_u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                hasher.update(chunk);
            }
            total_read = total_read
                .checked_add(u64::try_from(n).unwrap_or(u64::MAX))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "file size overflow"))?;
        }

        if total_read != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "asset changed while hashing: {}",
                    entry.full_path.display()
                ),
            ));
        }
        sizes.push(expected_len);
    }

    Ok((*hasher.finalize().as_bytes(), sizes))
}

fn is_bucket_up_to_date(path: &Path, expected_digest: [u8; 32], expected_entries: u32) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() < u64::try_from(HEADER_SIZE).unwrap_or(u64::MAX) {
        return false;
    }
    BucketHeader::read_from(&mut file).is_ok_and(|header| {
        header.digest == expected_digest && header.entry_count == expected_entries
    })
}

fn write_bucket_atomic(
    target_path: &Path,
    entries: &[&SourceAsset],
    sizes: &[u64],
    digest: [u8; 32],
    entry_count: u32,
) -> io::Result<()> {
    let toc_len = entries.iter().try_fold(0_u64, |acc, entry| {
        let entry_toc_len = 4_u64
            .checked_add(u64::try_from(entry.norm_path.len()).ok()?)?
            .checked_add(16)?;
        acc.checked_add(entry_toc_len)
    });
    let toc_len = toc_len.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "bucket TOC byte length overflow")
    })?;

    let mut next_offset = u64::try_from(HEADER_SIZE)
        .ok()
        .and_then(|header| header.checked_add(toc_len))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bucket offset overflow"))?;

    let mut offsets = Vec::with_capacity(entries.len());
    for &size in sizes {
        offsets.push(next_offset);
        next_offset = next_offset
            .checked_add(size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bucket payload overflow"))?;
    }

    let tmp_path = temp_bucket_path(target_path);
    let write_result = write_bucket_file(&tmp_path, entries, sizes, &offsets, digest, entry_count);
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn temp_bucket_path(target_path: &Path) -> PathBuf {
    let file_name = target_path.file_name().map_or_else(
        || ".exto.tmp".to_owned(),
        |name| format!(".{}.tmp", name.to_string_lossy()),
    );
    target_path.with_file_name(file_name)
}

fn write_bucket_file(
    tmp_path: &Path,
    entries: &[&SourceAsset],
    sizes: &[u64],
    offsets: &[u64],
    digest: [u8; 32],
    entry_count: u32,
) -> io::Result<()> {
    let file = File::create(tmp_path)?;
    let mut writer = BufWriter::new(file);

    let header = BucketHeader {
        digest,
        entry_count,
    };
    writer.write_all(&header.encode())?;

    for ((entry, &offset), &size) in entries.iter().zip(offsets).zip(sizes) {
        let path_bytes = entry.norm_path.as_bytes();
        let path_len = u32::try_from(path_bytes.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("asset path exceeds u32::MAX bytes: {}", entry.norm_path),
            )
        })?;
        writer.write_all(&path_len.to_le_bytes())?;
        writer.write_all(path_bytes)?;
        writer.write_all(&offset.to_le_bytes())?;
        writer.write_all(&size.to_le_bytes())?;
    }

    for (entry, &expected_len) in entries.iter().zip(sizes) {
        let mut reader = BufReader::new(File::open(&entry.full_path)?);
        let copied = io::copy(&mut reader, &mut writer)?;
        if copied != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "asset changed while writing bucket: {}",
                    entry.full_path.display()
                ),
            ));
        }
    }

    writer.flush()?;
    Ok(())
}

fn cleanup_stale_buckets(output_dir: &Path, config: &ExtoConfig) -> io::Result<usize> {
    let expected: HashSet<String> = (0..config.buckets().get())
        .map(|index| bucket_filename(index, config.extension()))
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
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn has_numeric_bucket_stem(file_name: &str) -> bool {
    file_name
        .split_once('.')
        .is_some_and(|(stem, ext)| {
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
