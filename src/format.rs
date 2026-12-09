//! Shared bucket configuration, compression/encryption types, path normalization, hashing, and
//! binary header format.

use std::{
    fmt,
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

/// Default Zstandard compression level (`3`).
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;

/// Minimum supported Zstandard compression level (`-131072`).
pub const MIN_COMPRESSION_LEVEL: i32 = -131_072;

/// Maximum supported Zstandard compression level (`22`).
pub const MAX_COMPRESSION_LEVEL: i32 = 22;

/// Default environment variable name read at build time when encryption is enabled without an
/// explicit key source.
pub const DEFAULT_ENCRYPTION_KEY_ENV: &str = "EXTO_ENCRYPTION_KEY";

/// Default compression mode (`Compression::Zstd(3)` when the `compression` feature is enabled,
/// otherwise `Compression::None`).
#[cfg(feature = "compression")]
pub const DEFAULT_COMPRESSION: Compression = Compression::Zstd(DEFAULT_COMPRESSION_LEVEL);

/// Default compression mode (`Compression::Zstd(3)` when the `compression` feature is enabled,
/// otherwise `Compression::None`).
#[cfg(not(feature = "compression"))]
pub const DEFAULT_COMPRESSION: Compression = Compression::None;

/// Magic bytes identifying a packed `bevy_exto_assets` bucket file.
pub const MAGIC: [u8; 4] = *b"EXTO";

/// Current binary format version for packed bucket files.
pub const FORMAT_VERSION: u32 = 1;

/// Header flag indicating AES-256-GCM-SIV encryption is active for the TOC and all entries.
pub const HEADER_FLAG_ENCRYPTED: u8 = 0x01;

/// Header flag indicating the serialized TOC blob is Zstandard-compressed.
pub const HEADER_FLAG_TOC_COMPRESSED: u8 = 0x02;

const HEADER_KNOWN_FLAGS: u8 = HEADER_FLAG_ENCRYPTED | HEADER_FLAG_TOC_COMPRESSED;

/// Entry flag indicating the entry payload is Zstandard-compressed.
pub const ENTRY_FLAG_COMPRESSED: u8 = 0x01;

/// Mask of valid entry flag bits.
pub const ENTRY_KNOWN_FLAGS: u8 = ENTRY_FLAG_COMPRESSED;

/// Byte length of the AES-256-GCM-SIV authentication tag appended to each ciphertext.
pub const AEAD_TAG_SIZE: u64 = 16;

/// Maximum plaintext byte length of a single encrypted entry chunk (`64 KiB`).
pub const AEAD_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum plaintext byte length of a single encrypted entry chunk as `u64`.
pub const AEAD_CHUNK_SIZE_U64: u64 = 64 * 1024;

/// Stored ciphertext byte length of a full encrypted entry chunk (plaintext + tag).
pub const AEAD_CHUNK_STORED_SIZE: u64 = AEAD_CHUNK_SIZE_U64 + AEAD_TAG_SIZE;

/// Returns the stored ciphertext byte length for a chunked encrypted entry of `plain_len` bytes,
/// or `None` on `u64` overflow.
#[must_use]
pub const fn encrypted_entry_stored_len(plain_len: u64) -> Option<u64> {
    let chunks = if plain_len == 0 {
        1
    } else {
        plain_len.div_ceil(AEAD_CHUNK_SIZE_U64)
    };
    let Some(tags) = chunks.checked_mul(AEAD_TAG_SIZE) else {
        return None;
    };
    plain_len.checked_add(tags)
}

/// Validates a chunked encrypted entry's `stored_len` and returns `(chunk_count, plain_len)`.
///
/// Empty entries occupy one 0-byte final chunk (`stored_len == AEAD_TAG_SIZE`). Non-empty entries
/// never emit a trailing empty chunk, so a final remainder in `1..=AEAD_TAG_SIZE` is invalid.
#[must_use]
pub const fn encrypted_entry_layout(stored_len: u64) -> Option<(u64, u64)> {
    if stored_len < AEAD_TAG_SIZE {
        return None;
    }
    if stored_len == AEAD_TAG_SIZE {
        return Some((1, 0));
    }
    let full_chunks = stored_len / AEAD_CHUNK_STORED_SIZE;
    let rem = stored_len % AEAD_CHUNK_STORED_SIZE;
    if rem == 0 {
        Some((full_chunks, full_chunks * AEAD_CHUNK_SIZE_U64))
    } else if rem > AEAD_TAG_SIZE {
        Some((
            full_chunks + 1,
            full_chunks * AEAD_CHUNK_SIZE_U64 + (rem - AEAD_TAG_SIZE),
        ))
    } else {
        None
    }
}

/// Fixed byte length of a serialized [`BucketHeader`]
/// (`magic + version + flags + reserved + digest + entry_count + toc_offset + toc_len + toc_raw_len`).
pub const HEADER_SIZE: usize = 72;

/// Compression mode applied to bucket tables of contents and asset payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Store payloads without compression.
    None,
    /// Compress payloads with Zstandard (`structured-zstd`) at the given numeric level.
    ///
    /// Valid levels are [`MIN_COMPRESSION_LEVEL`]..=[`MAX_COMPRESSION_LEVEL`]. Level `0` is
    /// normalized to [`DEFAULT_COMPRESSION_LEVEL`] (`3`).
    Zstd(i32),
}

impl Default for Compression {
    fn default() -> Self {
        DEFAULT_COMPRESSION
    }
}

impl Compression {
    /// Validates and canonicalizes this compression setting against crate bounds and enabled
    /// Cargo features.
    pub(crate) fn validate(self) -> io::Result<Self> {
        match self {
            Self::None => Ok(Self::None),
            Self::Zstd(level) => {
                #[cfg(not(feature = "compression"))]
                {
                    let _ = level;
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "zstd compression requires the `compression` Cargo feature on bevy_exto_assets",
                    ))
                }
                #[cfg(feature = "compression")]
                {
                    if !(MIN_COMPRESSION_LEVEL..=MAX_COMPRESSION_LEVEL).contains(&level) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "compression_level must be in {MIN_COMPRESSION_LEVEL}..={MAX_COMPRESSION_LEVEL}, got {level}"
                            ),
                        ));
                    }
                    let normalized = if level == 0 {
                        DEFAULT_COMPRESSION_LEVEL
                    } else {
                        level
                    };
                    Ok(Self::Zstd(normalized))
                }
            }
        }
    }
}

/// 256-bit symmetric key used with AES-256-GCM-SIV bucket encryption.
///
/// Its [`fmt::Debug`] implementation redacts key bytes to avoid leaking secrets in logs or errors.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionKey([u8; 32]);

impl EncryptionKey {
    /// Creates an [`EncryptionKey`] from raw 32-byte key material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a standard Base64-encoded 256-bit key (44 characters with `=` padding, or 43
    /// unpadded characters) into an [`EncryptionKey`].
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `encoded` is not valid canonical Base64 encoding
    /// exactly 32 bytes. Error messages never echo the input string.
    pub fn from_base64(encoded: &str) -> io::Result<Self> {
        parse_base64_key_bytes(encoded.as_bytes())
            .map(Self)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "encryption key must be valid standard Base64 encoding exactly 32 bytes",
                )
            })
    }

    /// Returns the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncryptionKey([REDACTED])")
    }
}

const fn parse_base64_key_bytes(raw: &[u8]) -> Option<[u8; 32]> {
    match raw.len() {
        44 if raw[43] == b'=' => {}
        43 => {}
        _ => return None,
    }

    let mut out = [0_u8; 32];
    let mut in_idx = 0;
    let mut out_idx = 0;
    while in_idx < 40 {
        let Some(v0) = decode_base64_sextet(raw[in_idx]) else {
            return None;
        };
        let Some(v1) = decode_base64_sextet(raw[in_idx + 1]) else {
            return None;
        };
        let Some(v2) = decode_base64_sextet(raw[in_idx + 2]) else {
            return None;
        };
        let Some(v3) = decode_base64_sextet(raw[in_idx + 3]) else {
            return None;
        };
        out[out_idx] = (v0 << 2) | (v1 >> 4);
        out[out_idx + 1] = (v1 << 4) | (v2 >> 2);
        out[out_idx + 2] = (v2 << 6) | v3;
        in_idx += 4;
        out_idx += 3;
    }

    let Some(v0) = decode_base64_sextet(raw[40]) else {
        return None;
    };
    let Some(v1) = decode_base64_sextet(raw[41]) else {
        return None;
    };
    let Some(v2) = decode_base64_sextet(raw[42]) else {
        return None;
    };
    // Reject non-canonical trailing bits in the final 6-bit symbol.
    if v2 & 0x03 != 0 {
        return None;
    }
    out[30] = (v0 << 2) | (v1 >> 4);
    out[31] = (v1 << 4) | (v2 >> 2);
    Some(out)
}

const fn decode_base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encryption mode applied to bucket tables of contents and asset payloads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Encryption {
    /// Store bucket files unencrypted.
    #[default]
    None,
    /// Authenticated encryption using AES-256-GCM-SIV.
    AesGcmSiv(EncryptionKey),
}

impl Encryption {
    /// Validates this encryption mode against enabled Cargo features.
    #[cfg_attr(
        feature = "encryption",
        expect(
            clippy::missing_const_for_fn,
            clippy::unnecessary_wraps,
            reason = "returns Err when the `encryption` feature is disabled"
        )
    )]
    pub(crate) fn validate(&self) -> io::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::AesGcmSiv(_) => {
                #[cfg(not(feature = "encryption"))]
                {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "AES-GCM-SIV encryption requires the `encryption` Cargo feature on bevy_exto_assets",
                    ))
                }
                #[cfg(feature = "encryption")]
                {
                    Ok(())
                }
            }
        }
    }

    /// Returns the active [`EncryptionKey`], if encryption is enabled.
    #[must_use]
    pub const fn key(&self) -> Option<&EncryptionKey> {
        match self {
            Self::None => None,
            Self::AesGcmSiv(key) => Some(key),
        }
    }
}

/// Shared configuration controlling how assets are bucketed at build time and read at runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtoConfig {
    buckets: NonZeroUsize,
    extension: String,
    output_dir: PathBuf,
    app_name: Option<PathBuf>,
    compression: Compression,
    encryption: Encryption,
}

impl ExtoConfig {
    /// Creates a validated configuration using [`DEFAULT_COMPRESSION`] and no encryption.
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
            app_name: None,
            compression: DEFAULT_COMPRESSION,
            encryption: Encryption::None,
        })
    }

    /// Sets an application subdirectory name used when searching `$XDG_DATA_DIRS` on Unix
    /// (`<data_dir>/<app_name>/<output_dir>`) if buckets are not found next to the executable.
    ///
    /// Empty, absolute, or parent-traversing (`..`) paths are ignored during XDG lookup.
    #[must_use]
    pub fn with_app_name(mut self, app_name: impl Into<PathBuf>) -> Self {
        let app_name = app_name.into();
        self.app_name = (!app_name.as_os_str().is_empty()).then_some(app_name);
        self
    }

    /// Sets the compression mode for packed buckets.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if the compression level is out of range or the
    /// `compression` Cargo feature is disabled.
    pub fn with_compression(mut self, compression: Compression) -> io::Result<Self> {
        self.compression = compression.validate()?;
        Ok(self)
    }

    /// Sets the encryption mode for packed buckets.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if encryption is requested while the `encryption`
    /// Cargo feature is disabled.
    pub fn with_encryption(mut self, encryption: Encryption) -> io::Result<Self> {
        encryption.validate()?;
        self.encryption = encryption;
        Ok(self)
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

    /// Optional application subdirectory name used for `$XDG_DATA_DIRS` lookup on Unix.
    #[must_use]
    pub fn app_name(&self) -> Option<&Path> {
        self.app_name.as_deref()
    }

    /// Compression mode applied when packing buckets.
    #[must_use]
    pub const fn compression(&self) -> Compression {
        self.compression
    }

    /// Encryption mode applied when packing and reading buckets.
    #[must_use]
    pub const fn encryption(&self) -> &Encryption {
        &self.encryption
    }

    /// Returns `true` if bucket encryption is enabled.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.encryption.key().is_some()
    }

    /// Returns the path of bucket `index` inside `dir`.
    #[must_use]
    pub fn bucket_path_in(&self, dir: &Path, index: usize) -> PathBuf {
        dir.join(bucket_filename(index, self.buckets, &self.extension))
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

/// Formats the zero-padded file name for bucket `index` within `buckets` using `extension`.
#[must_use]
pub fn bucket_filename(index: usize, buckets: NonZeroUsize, extension: &str) -> String {
    let width = decimal_digits(buckets.get());
    format!("{index:0width$}.{extension}")
}

const fn decimal_digits(mut n: usize) -> usize {
    let mut digits = 1;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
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

/// Fixed-size plaintext header stored at byte `0` of every bucket file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketHeader {
    /// Bitfield combining [`HEADER_FLAG_ENCRYPTED`] and [`HEADER_FLAG_TOC_COMPRESSED`].
    pub flags: u8,
    /// BLAKE3 digest over bucket index, active codec settings, optional key commitment, and
    /// sorted source entries.
    pub digest: [u8; 32],
    /// Number of entries in this bucket's table of contents.
    pub entry_count: u32,
    /// Byte offset where the stored TOC blob starts.
    pub toc_offset: u64,
    /// Stored byte length of the TOC blob on disk.
    pub toc_len: u64,
    /// Uncompressed, unencrypted byte length of the serialized TOC.
    pub toc_raw_len: u64,
}

impl BucketHeader {
    /// Returns `true` if this bucket uses AES-256-GCM-SIV encryption.
    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        self.flags & HEADER_FLAG_ENCRYPTED != 0
    }

    /// Returns `true` if this bucket's TOC blob is Zstandard-compressed.
    #[must_use]
    pub const fn is_toc_compressed(self) -> bool {
        self.flags & HEADER_FLAG_TOC_COMPRESSED != 0
    }

    /// Encodes the header into its fixed 72-byte little-endian representation.
    #[must_use]
    pub fn encode(self) -> [u8; HEADER_SIZE] {
        let mut out = [0_u8; HEADER_SIZE];
        out[0..4].copy_from_slice(&MAGIC);
        out[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[8] = self.flags;
        // Bytes 9..12 remain zeroed (reserved).
        out[12..44].copy_from_slice(&self.digest);
        out[44..48].copy_from_slice(&self.entry_count.to_le_bytes());
        out[48..56].copy_from_slice(&self.toc_offset.to_le_bytes());
        out[56..64].copy_from_slice(&self.toc_len.to_le_bytes());
        out[64..72].copy_from_slice(&self.toc_raw_len.to_le_bytes());
        out
    }

    /// Decodes and validates a 72-byte header slice.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if magic bytes, format version, flags, reserved
    /// bytes, or TOC bounds are invalid.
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
        let flags = bytes[8];
        if flags & !HEADER_KNOWN_FLAGS != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported bucket header flags: {flags:#04x}"),
            ));
        }
        if bytes[9..12] != [0, 0, 0] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-zero reserved bytes in bucket header",
            ));
        }

        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&bytes[12..44]);
        let entry_count = u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]);
        let toc_offset = u64::from_le_bytes([
            bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54], bytes[55],
        ]);
        let toc_len = u64::from_le_bytes([
            bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62], bytes[63],
        ]);
        let toc_raw_len = u64::from_le_bytes([
            bytes[64], bytes[65], bytes[66], bytes[67], bytes[68], bytes[69], bytes[70], bytes[71],
        ]);

        let header = Self {
            flags,
            digest,
            entry_count,
            toc_offset,
            toc_len,
            toc_raw_len,
        };
        header.validate()?;
        Ok(header)
    }

    /// Reads and validates a [`BucketHeader`] along with its exact raw bytes from `reader`.
    ///
    /// # Errors
    ///
    /// Propagates read errors or returns [`io::ErrorKind::InvalidData`] on invalid header bytes.
    pub fn read_raw_from(reader: &mut impl Read) -> io::Result<(Self, [u8; HEADER_SIZE])> {
        let mut buf = [0_u8; HEADER_SIZE];
        reader.read_exact(&mut buf)?;
        let header = Self::decode(&buf)?;
        Ok((header, buf))
    }

    fn validate(self) -> io::Result<()> {
        let min_offset = u64::try_from(HEADER_SIZE).unwrap_or(u64::MAX);
        if self.toc_offset < min_offset || self.toc_offset.checked_add(self.toc_len).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid bucket TOC offset or length",
            ));
        }
        if self.entry_count == 0 && self.toc_raw_len != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty bucket has non-zero TOC raw length",
            ));
        }
        if self.is_encrypted() && self.toc_len < AEAD_TAG_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted bucket TOC is shorter than AEAD authentication tag",
            ));
        }
        if !self.is_toc_compressed() {
            let expected_len = if self.is_encrypted() {
                self.toc_raw_len.checked_add(AEAD_TAG_SIZE)
            } else {
                Some(self.toc_raw_len)
            };
            if expected_len != Some(self.toc_len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "uncompressed bucket TOC length does not match raw length",
                ));
            }
        }
        Ok(())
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

    #[test]
    fn encryption_key_base64_decoding_and_redacted_debug() {
        let expected_bytes: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let key = EncryptionKey::from_base64(b64).unwrap();
        assert_eq!(key.as_bytes(), &expected_bytes);
        assert_eq!(format!("{key:?}"), "EncryptionKey([REDACTED])");

        // Unpadded 43-character standard Base64 is also accepted.
        let unpadded = b64.trim_end_matches('=');
        assert_eq!(EncryptionKey::from_base64(unpadded).unwrap(), key);

        // Edge bytes (0x00 and 0xff) decode accurately.
        let all_ff = EncryptionKey::from_bytes([0xff; 32]);
        assert_eq!(
            EncryptionKey::from_base64("//////////////////////////////////////////8=").unwrap(),
            all_ff
        );

        // Wrong lengths, invalid alphabet, bad padding, and non-canonical trailing bits fail.
        assert!(EncryptionKey::from_base64("short").is_err());
        assert!(EncryptionKey::from_base64(&format!("{b64}A")).is_err());
        assert!(EncryptionKey::from_base64(&format!("{unpadded}A")).is_err());
        assert!(
            EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=").is_err()
        );
        assert!(
            EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh!=").is_err()
        );
    }

    #[test]
    fn header_encode_decode_roundtrip_and_validation() {
        let header = BucketHeader {
            flags: HEADER_FLAG_ENCRYPTED | HEADER_FLAG_TOC_COMPRESSED,
            digest: [0xAB; 32],
            entry_count: 3,
            toc_offset: 128,
            toc_len: 48,
            toc_raw_len: 90,
        };
        let encoded = header.encode();
        assert_eq!(BucketHeader::decode(&encoded).unwrap(), header);

        // Unknown flag bit rejected.
        let mut bad_flags = encoded;
        bad_flags[8] = 0x80;
        assert!(BucketHeader::decode(&bad_flags).is_err());

        // Non-zero reserved byte rejected.
        let mut bad_reserved = encoded;
        bad_reserved[10] = 1;
        assert!(BucketHeader::decode(&bad_reserved).is_err());

        // TOC offset inside header rejected.
        let mut bad_offset = encoded;
        bad_offset[48..56].copy_from_slice(&16_u64.to_le_bytes());
        assert!(BucketHeader::decode(&bad_offset).is_err());
    }

    #[cfg(feature = "compression")]
    #[test]
    fn compression_validation_normalizes_zero_and_checks_bounds() {
        assert_eq!(
            Compression::Zstd(0).validate().unwrap(),
            Compression::Zstd(DEFAULT_COMPRESSION_LEVEL)
        );
        assert_eq!(
            Compression::Zstd(MIN_COMPRESSION_LEVEL).validate().unwrap(),
            Compression::Zstd(MIN_COMPRESSION_LEVEL)
        );
        assert_eq!(
            Compression::Zstd(MAX_COMPRESSION_LEVEL).validate().unwrap(),
            Compression::Zstd(MAX_COMPRESSION_LEVEL)
        );
        assert!(
            Compression::Zstd(MAX_COMPRESSION_LEVEL + 1)
                .validate()
                .is_err()
        );
        assert!(
            Compression::Zstd(MIN_COMPRESSION_LEVEL - 1)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn encrypted_chunk_layout_is_bijective_and_rejects_malformed_lengths() {
        for (plain, expected_chunks) in [
            (0, 1),
            (1, 1),
            (AEAD_CHUNK_SIZE_U64 - 1, 1),
            (AEAD_CHUNK_SIZE_U64, 1),
            (AEAD_CHUNK_SIZE_U64 + 1, 2),
            (AEAD_CHUNK_SIZE_U64 * 2, 2),
            (AEAD_CHUNK_SIZE_U64 * 2 + 17, 3),
        ] {
            let stored = encrypted_entry_stored_len(plain).unwrap();
            assert_eq!(stored, plain + expected_chunks * AEAD_TAG_SIZE);
            assert_eq!(
                encrypted_entry_layout(stored),
                Some((expected_chunks, plain))
            );
        }

        assert_eq!(encrypted_entry_stored_len(u64::MAX), None);
        assert_eq!(encrypted_entry_layout(0), None);
        assert_eq!(encrypted_entry_layout(AEAD_TAG_SIZE - 1), None);
        assert_eq!(encrypted_entry_layout(AEAD_CHUNK_STORED_SIZE + 1), None);
        assert_eq!(
            encrypted_entry_layout(AEAD_CHUNK_STORED_SIZE + AEAD_TAG_SIZE),
            None
        );
    }

    #[test]
    fn bucket_filename_zero_pads_to_bucket_count_width() {
        let cases = [
            (1, 0, "0.gamedat"),
            (9, 0, "0.gamedat"),
            (9, 8, "8.gamedat"),
            (10, 0, "00.gamedat"),
            (10, 1, "01.gamedat"),
            (10, 9, "09.gamedat"),
            (16, 0, "00.gamedat"),
            (16, 15, "15.gamedat"),
            (99, 1, "01.gamedat"),
            (100, 0, "000.gamedat"),
            (100, 1, "001.gamedat"),
            (100, 99, "099.gamedat"),
            (1000, 0, "0000.gamedat"),
            (1000, 1, "0001.gamedat"),
            (1000, 999, "0999.gamedat"),
            (10_000, 0, "00000.gamedat"),
            (10_000, 1, "00001.gamedat"),
            (10_000, 9999, "09999.gamedat"),
        ];
        for (buckets, index, expected) in cases {
            let count = NonZeroUsize::new(buckets).unwrap();
            assert_eq!(bucket_filename(index, count, "gamedat"), expected);
            let cfg = ExtoConfig::new(buckets, "gamedat", "exto").unwrap();
            assert_eq!(
                cfg.bucket_path_in(Path::new("out"), index),
                Path::new("out").join(expected)
            );
        }
    }
}
