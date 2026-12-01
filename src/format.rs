//! Shared bucket configuration, path normalization, hashing, and binary header format.

use std::{
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
};

/// Default number of asset buckets.
pub const DEFAULT_BUCKETS: usize = 8;

/// Default file extension for packed bucket files (without leading dot).
pub const DEFAULT_EXTENSION: &str = "gamedat";

/// Default directory name where packed buckets are written and loaded from.
pub const DEFAULT_OUTPUT_DIR: &str = "exto";

/// Magic bytes identifying a packed `bevy_exto_assets` bucket file.
pub const MAGIC: [u8; 4] = *b"EXTO";

/// Current binary format version for packed bucket files.
pub const FORMAT_VERSION: u32 = 1;

/// Fixed byte length of a serialized [`BucketHeader`] (`magic + version + digest + entry_count`).
pub const HEADER_SIZE: usize = 44;

/// Shared configuration controlling how assets are bucketed at build time and read at runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtoConfig {
    buckets: NonZeroUsize,
    extension: String,
    output_dir: PathBuf,
}

impl ExtoConfig {
    /// Creates a validated configuration.
    ///
    /// An optional single leading `.` on `extension` is trimmed.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] with [`io::ErrorKind::InvalidInput`] if `buckets` is `0`,
    /// `extension` is empty or contains path separators, `..`, leading/trailing dots, whitespace,
    /// or control characters, or `output_dir` is empty.
    pub fn new(
        buckets: usize,
        extension: impl AsRef<str>,
        output_dir: impl Into<PathBuf>,
    ) -> io::Result<Self> {
        let buckets = NonZeroUsize::new(buckets)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "buckets must be >= 1"))?;
        let extension = normalize_extension(extension.as_ref())?;
        let output_dir = output_dir.into();
        let output_dir_str = output_dir.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "output_dir must be valid UTF-8",
            )
        })?;
        if output_dir_str.is_empty() || output_dir_str.contains(['\0', '\n', '\r']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output_dir must not be empty or contain control characters",
            ));
        }

        Ok(Self {
            buckets,
            extension,
            output_dir,
        })
    }

    /// Number of buckets assets are distributed across.
    #[must_use]
    pub const fn buckets(&self) -> NonZeroUsize {
        self.buckets
    }

    /// Bucket file extension (without leading dot).
    #[must_use]
    pub fn extension(&self) -> &str {
        &self.extension
    }

    /// Directory where bucket files are stored.
    #[must_use]
    pub fn output_dir(&self) -> &Path {
        &self.output_dir
    }

    /// Returns the path of bucket `index` inside `dir`.
    #[must_use]
    pub fn bucket_path_in(&self, dir: &Path, index: usize) -> PathBuf {
        dir.join(bucket_filename(index, &self.extension))
    }
}

/// Validates and normalizes a bucket file extension (stripping an optional single leading `.`).
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if the normalized extension is empty or unsafe as a
/// filename suffix.
pub fn normalize_extension(raw: &str) -> io::Result<String> {
    let ext = raw.strip_prefix('.').unwrap_or(raw);
    let valid = !ext.is_empty()
        && !ext.starts_with('.')
        && !ext.ends_with('.')
        && !ext.contains("..")
        && !ext.contains(['/', '\\', '\0'])
        && ext
            .bytes()
            .all(|byte| !byte.is_ascii_control() && !byte.is_ascii_whitespace());

    if valid {
        Ok(ext.to_owned())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid bucket extension: {raw:?}"),
        ))
    }
}

/// Formats the file name for bucket `index` with `extension`.
#[must_use]
pub fn bucket_filename(index: usize, extension: &str) -> String {
    format!("{index}.{extension}")
}

/// Normalizes a relative asset path into a `/`-separated UTF-8 string.
///
/// Returns `None` for non-UTF-8 paths, absolute paths, Windows drive-prefixed paths, or any path
/// containing `..` traversal components.
#[must_use]
pub fn normalize_asset_path(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    if raw.starts_with('/') || raw.starts_with('\\') || raw.as_bytes().get(1) == Some(&b':') {
        return None;
    }

    let parts: Option<Vec<&str>> = raw
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .map(|segment| (segment != "..").then_some(segment))
        .collect();

    Some(parts?.join("/"))
}

/// Deterministically maps a normalized relative asset path to a bucket index in `0..buckets`.
#[must_use]
pub fn bucket_for_path(normalized_path: &str, buckets: NonZeroUsize) -> usize {
    let hash = blake3::hash(normalized_path.as_bytes());
    let bytes = hash.as_bytes();
    let value = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let count = u64::try_from(buckets.get()).unwrap_or(u64::MAX);
    // `value % count` is strictly less than `buckets.get()`, so it always fits in `usize`.
    usize::try_from(value % count).unwrap_or(0)
}

/// Fixed-size header stored at the start of every bucket file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketHeader {
    /// BLAKE3 digest over the bucket's sorted entries and payload bytes.
    pub digest: [u8; 32],
    /// Number of entries in this bucket's table of contents.
    pub entry_count: u32,
}

impl BucketHeader {
    /// Encodes the header into its fixed 44-byte little-endian representation.
    #[must_use]
    pub fn encode(self) -> [u8; HEADER_SIZE] {
        let mut out = [0_u8; HEADER_SIZE];
        out[0..4].copy_from_slice(&MAGIC);
        out[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[8..40].copy_from_slice(&self.digest);
        out[40..44].copy_from_slice(&self.entry_count.to_le_bytes());
        out
    }

    /// Decodes and validates a 44-byte header slice.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if the magic bytes or format version do not match.
    pub fn decode(bytes: &[u8; HEADER_SIZE]) -> io::Result<Self> {
        if bytes[0..4] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid bucket magic bytes",
            ));
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != FORMAT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported bucket format version {version} (expected {FORMAT_VERSION})"),
            ));
        }

        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&bytes[8..40]);
        let entry_count = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
        Ok(Self {
            digest,
            entry_count,
        })
    }

    /// Reads and validates a [`BucketHeader`] from `reader`.
    ///
    /// # Errors
    ///
    /// Propagates read errors or returns [`io::ErrorKind::InvalidData`] on invalid header bytes.
    pub fn read_from(reader: &mut impl Read) -> io::Result<Self> {
        let mut buf = [0_u8; HEADER_SIZE];
        reader.read_exact(&mut buf)?;
        Self::decode(&buf)
    }
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, path::Path};

    use super::*;

    #[test]
    fn normalize_paths_handles_separators_and_rejects_traversal() {
        assert_eq!(normalize_asset_path(Path::new("")).as_deref(), Some(""));
        assert_eq!(normalize_asset_path(Path::new("./")).as_deref(), Some(""));
        assert_eq!(
            normalize_asset_path(Path::new("subdir\\nested/./açèt.png")).as_deref(),
            Some("subdir/nested/açèt.png")
        );
        assert_eq!(
            normalize_asset_path(Path::new("subdir/")).as_deref(),
            Some("subdir")
        );
        assert!(normalize_asset_path(Path::new("../secret.txt")).is_none());
        assert!(normalize_asset_path(Path::new("a/../b")).is_none());
        assert!(normalize_asset_path(Path::new("/etc/passwd")).is_none());
        assert!(normalize_asset_path(Path::new("C:\\game\\a.png")).is_none());
    }

    #[test]
    fn extension_validation() {
        assert_eq!(normalize_extension("gamedat").unwrap(), "gamedat");
        assert_eq!(normalize_extension(".pak").unwrap(), "pak");
        assert_eq!(normalize_extension("game.dat").unwrap(), "game.dat");

        for invalid in ["", ".", "..", ".a/b", "a\\b", "a..b", "a b", "bad."] {
            assert!(
                normalize_extension(invalid).is_err(),
                "expected {invalid:?} to fail"
            );
        }
    }

    #[test]
    fn bucket_assignment_is_deterministic_and_spreads_evenly() {
        let buckets = NonZeroUsize::new(8).unwrap();
        let mut counts = [0_usize; 8];

        for i in 0..800 {
            let path = format!("sprites/tile_{i:03}.png");
            let first = bucket_for_path(&path, buckets);
            let second = bucket_for_path(&path, buckets);
            assert_eq!(first, second);
            counts[first] += 1;
        }

        // Mean is 100 per bucket (stddev ~9.4); every bucket should stay well within [60, 140].
        for (idx, count) in counts.iter().enumerate() {
            assert!(
                (60..=140).contains(count),
                "bucket {idx} count {count} out of balanced range: {counts:?}"
            );
        }
    }
}
