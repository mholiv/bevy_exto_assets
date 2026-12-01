//! Pure compression (`structured-zstd`) and authenticated encryption (`aes-gcm-siv`) helpers
//! shared by the build-time packer and runtime reader.

use std::{borrow::Cow, fmt, io};

#[cfg(feature = "encryption")]
use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{Aead, Key, KeyInit, Payload},
};
#[cfg(feature = "compression")]
use std::io::Read;
#[cfg(feature = "compression")]
use structured_zstd::{
    decoding::StreamingDecoder,
    encoding::{CompressionLevel, FrameCompressor},
};

use crate::format::{Compression, EncryptionKey, HEADER_SIZE};

const KEY_COMMITMENT_CONTEXT: &str = "bevy_exto_assets v1 key commitment";
#[cfg(feature = "encryption")]
const TOC_NONCE_CONTEXT: &str = "bevy_exto_assets v1 toc nonce";
#[cfg(feature = "encryption")]
const ENTRY_NONCE_CONTEXT: &str = "bevy_exto_assets v1 entry nonce";
#[cfg(feature = "compression")]
const MAX_PREALLOC_CAPACITY: usize = 1024 * 1024;

/// Derives a one-way BLAKE3 commitment to `key` for mixing into bucket digests without revealing
/// key material in plaintext headers.
#[must_use]
pub fn key_commitment(key: &EncryptionKey) -> [u8; 32] {
    blake3::derive_key(KEY_COMMITMENT_CONTEXT, key.as_bytes())
}

/// Reusable per-bucket Zstandard compressor that amortizes match-finder allocations across assets.
pub struct BucketCompressor {
    #[cfg(feature = "compression")]
    inner: Option<FrameCompressor>,
}

impl BucketCompressor {
    /// Creates a compressor for `compression`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `compression` is invalid or requires a disabled
    /// Cargo feature.
    pub fn new(compression: Compression) -> io::Result<Self> {
        let normalized = compression.validate()?;
        #[cfg(feature = "compression")]
        {
            let inner = match normalized {
                Compression::None => None,
                Compression::Zstd(level) => {
                    Some(FrameCompressor::new(CompressionLevel::from_level(level)))
                }
            };
            Ok(Self { inner })
        }
        #[cfg(not(feature = "compression"))]
        {
            let _ = normalized;
            Ok(Self {})
        }
    }

    /// Compresses `raw` when compression is enabled and produces strictly smaller output.
    ///
    /// Returns `(bytes, is_compressed)`. Incompressible or empty inputs are returned borrowed with
    /// `is_compressed = false` to avoid size bloat and runtime decompression overhead.
    #[cfg_attr(
        not(feature = "compression"),
        expect(
            clippy::missing_const_for_fn,
            clippy::needless_pass_by_ref_mut,
            clippy::unused_self,
            reason = "no-op stub when the `compression` feature is disabled"
        )
    )]
    pub fn compress_if_smaller<'a>(&mut self, raw: &'a [u8]) -> (Cow<'a, [u8]>, bool) {
        #[cfg(feature = "compression")]
        {
            let Some(compressor) = self.inner.as_mut() else {
                return (Cow::Borrowed(raw), false);
            };
            if raw.is_empty() {
                return (Cow::Borrowed(raw), false);
            }
            let compressed = compressor.compress_independent_frame(raw);
            if compressed.len() < raw.len() {
                (Cow::Owned(compressed), true)
            } else {
                (Cow::Borrowed(raw), false)
            }
        }
        #[cfg(not(feature = "compression"))]
        {
            (Cow::Borrowed(raw), false)
        }
    }
}

/// Decompresses a Zstandard frame and verifies its decoded length equals `expected_len`.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] if the `compression` feature is disabled, the frame is
/// corrupt, or the decompressed output size does not match `expected_len`.
pub fn decompress_zstd(compressed: &[u8], expected_len: u64) -> io::Result<Vec<u8>> {
    #[cfg(not(feature = "compression"))]
    {
        let _ = (compressed, expected_len);
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bucket data is zstd-compressed, which requires the `compression` Cargo feature on bevy_exto_assets",
        ))
    }
    #[cfg(feature = "compression")]
    {
        let expected_usize = usize::try_from(expected_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "declared uncompressed payload exceeds addressable memory",
            )
        })?;

        let decoder = StreamingDecoder::new(compressed);
        // Reading up to `expected_len + 1` catches decompression bombs and forces trailing bytes to
        // be checked at the frame boundary.
        let mut limited = decoder.take(expected_len.saturating_add(1));
        let mut out = Vec::with_capacity(expected_usize.min(MAX_PREALLOC_CAPACITY));
        limited.read_to_end(&mut out).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("failed to decompress zstd payload: {err}"),
            )
        })?;

        if out.len() != expected_usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decompressed size mismatch (expected {expected_usize} bytes, got {})",
                    out.len()
                ),
            ));
        }

        Ok(out)
    }
}

/// Reusable AES-256-GCM-SIV cipher with deterministic BLAKE3 nonces and header/entry AAD binding.
#[derive(Clone)]
pub struct BucketCipher {
    #[cfg(feature = "encryption")]
    cipher: Aes256GcmSiv,
}

impl fmt::Debug for BucketCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BucketCipher([REDACTED])")
    }
}

impl BucketCipher {
    /// Initializes an AES-256-GCM-SIV cipher from `key`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if the `encryption` Cargo feature is disabled.
    #[cfg_attr(
        feature = "encryption",
        expect(
            clippy::unnecessary_wraps,
            reason = "returns Err when the `encryption` feature is disabled"
        )
    )]
    pub fn new(key: &EncryptionKey) -> io::Result<Self> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = key;
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AES-GCM-SIV encryption requires the `encryption` Cargo feature on bevy_exto_assets",
            ))
        }
        #[cfg(feature = "encryption")]
        {
            let aead_key = Key::<Aes256GcmSiv>::from(*key.as_bytes());
            Ok(Self {
                cipher: Aes256GcmSiv::new(&aead_key),
            })
        }
    }

    /// Encrypts a bucket TOC blob, authenticating `bucket_index` and the exact 72-byte header.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if encryption fails or the feature is disabled.
    #[cfg_attr(
        not(feature = "encryption"),
        expect(
            clippy::unused_self,
            reason = "stub method when the `encryption` feature is disabled"
        )
    )]
    pub fn encrypt_toc(
        &self,
        bucket_index: usize,
        digest: &[u8; 32],
        header_bytes: &[u8; HEADER_SIZE],
        plaintext: &[u8],
    ) -> io::Result<Vec<u8>> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (bucket_index, digest, header_bytes, plaintext);
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            let nonce = Nonce::from(derive_toc_nonce(bucket_index, digest));
            let aad = build_toc_aad(bucket_index, header_bytes);
            self.cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "failed to encrypt bucket TOC")
                })
        }
    }

    /// Decrypts and authenticates a bucket TOC blob against `bucket_index` and `header_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] on authentication failure (wrong key, wrong bucket,
    /// or tampered header/TOC).
    #[cfg_attr(
        not(feature = "encryption"),
        expect(
            clippy::unused_self,
            reason = "stub method when the `encryption` feature is disabled"
        )
    )]
    pub fn decrypt_toc(
        &self,
        bucket_index: usize,
        digest: &[u8; 32],
        header_bytes: &[u8; HEADER_SIZE],
        ciphertext: &[u8],
    ) -> io::Result<Vec<u8>> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (bucket_index, digest, header_bytes, ciphertext);
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            let nonce = Nonce::from(derive_toc_nonce(bucket_index, digest));
            let aad = build_toc_aad(bucket_index, header_bytes);
            self.cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "failed to decrypt bucket TOC (wrong encryption key or corrupted bucket)",
                    )
                })
        }
    }

    /// Encrypts a single asset payload, binding it to its bucket, digest, path, flags, and raw
    /// size.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if encryption fails or the feature is disabled.
    #[cfg_attr(
        not(feature = "encryption"),
        expect(
            clippy::unused_self,
            reason = "stub method when the `encryption` feature is disabled"
        )
    )]
    pub fn encrypt_entry(
        &self,
        bucket_index: usize,
        digest: &[u8; 32],
        norm_path: &str,
        entry_flags: u8,
        raw_len: u64,
        plaintext: &[u8],
    ) -> io::Result<Vec<u8>> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (
                bucket_index,
                digest,
                norm_path,
                entry_flags,
                raw_len,
                plaintext,
            );
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            let nonce = Nonce::from(derive_entry_nonce(bucket_index, digest, norm_path));
            let aad = build_entry_aad(bucket_index, digest, norm_path, entry_flags, raw_len)?;
            self.cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plaintext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("failed to encrypt asset entry {norm_path:?}"),
                    )
                })
        }
    }

    /// Decrypts and authenticates a single asset payload.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] on authentication failure (wrong key, swapped entry,
    /// or tampered ciphertext/metadata).
    #[cfg_attr(
        not(feature = "encryption"),
        expect(
            clippy::unused_self,
            reason = "stub method when the `encryption` feature is disabled"
        )
    )]
    pub fn decrypt_entry(
        &self,
        bucket_index: usize,
        digest: &[u8; 32],
        norm_path: &str,
        entry_flags: u8,
        raw_len: u64,
        ciphertext: &[u8],
    ) -> io::Result<Vec<u8>> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (
                bucket_index,
                digest,
                norm_path,
                entry_flags,
                raw_len,
                ciphertext,
            );
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            let nonce = Nonce::from(derive_entry_nonce(bucket_index, digest, norm_path));
            let aad = build_entry_aad(bucket_index, digest, norm_path, entry_flags, raw_len)?;
            self.cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "failed to decrypt asset entry {norm_path:?} (wrong key or tampered data)"
                        ),
                    )
                })
        }
    }
}

#[cfg(not(feature = "encryption"))]
fn encryption_disabled_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "bucket is encrypted, which requires the `encryption` Cargo feature on bevy_exto_assets",
    )
}

#[cfg(feature = "encryption")]
fn bucket_index_le(bucket_index: usize) -> [u8; 8] {
    u64::try_from(bucket_index)
        .unwrap_or(u64::MAX)
        .to_le_bytes()
}

#[cfg(feature = "encryption")]
fn derive_toc_nonce(bucket_index: usize, digest: &[u8; 32]) -> [u8; 12] {
    let mut hasher = blake3::Hasher::new_derive_key(TOC_NONCE_CONTEXT);
    hasher.update(&bucket_index_le(bucket_index));
    hasher.update(digest);
    first_12_bytes(hasher.finalize().as_bytes())
}

#[cfg(feature = "encryption")]
fn derive_entry_nonce(bucket_index: usize, digest: &[u8; 32], norm_path: &str) -> [u8; 12] {
    let mut hasher = blake3::Hasher::new_derive_key(ENTRY_NONCE_CONTEXT);
    hasher.update(&bucket_index_le(bucket_index));
    hasher.update(digest);
    hasher.update(norm_path.as_bytes());
    first_12_bytes(hasher.finalize().as_bytes())
}

#[cfg(feature = "encryption")]
const fn first_12_bytes(hash: &[u8; 32]) -> [u8; 12] {
    [
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7], hash[8], hash[9],
        hash[10], hash[11],
    ]
}

#[cfg(feature = "encryption")]
fn build_toc_aad(bucket_index: usize, header_bytes: &[u8; HEADER_SIZE]) -> [u8; 8 + HEADER_SIZE] {
    let mut aad = [0_u8; 8 + HEADER_SIZE];
    aad[0..8].copy_from_slice(&bucket_index_le(bucket_index));
    aad[8..].copy_from_slice(header_bytes);
    aad
}

#[cfg(feature = "encryption")]
fn build_entry_aad(
    bucket_index: usize,
    digest: &[u8; 32],
    norm_path: &str,
    entry_flags: u8,
    raw_len: u64,
) -> io::Result<Vec<u8>> {
    let path_bytes = norm_path.as_bytes();
    let path_len = u32::try_from(path_bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("asset path exceeds u32::MAX bytes: {norm_path}"),
        )
    })?;

    let mut aad = Vec::with_capacity(8 + 32 + 1 + 8 + 4 + path_bytes.len());
    aad.extend_from_slice(&bucket_index_le(bucket_index));
    aad.extend_from_slice(digest);
    aad.push(entry_flags);
    aad.extend_from_slice(&raw_len.to_le_bytes());
    aad.extend_from_slice(&path_len.to_le_bytes());
    aad.extend_from_slice(path_bytes);
    Ok(aad)
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "compression", feature = "encryption"))]
    use super::*;

    #[cfg(feature = "compression")]
    #[test]
    fn zstd_roundtrip_passthrough_and_size_check() {
        let mut compressor = BucketCompressor::new(Compression::Zstd(3)).unwrap();

        // Compressible payload shrinks and round-trips.
        let compressible = b"bevy_exto_assets ".repeat(64);
        let (stored, is_compressed) = compressor.compress_if_smaller(&compressible);
        assert!(is_compressed);
        assert!(stored.len() < compressible.len());
        let restored =
            decompress_zstd(&stored, u64::try_from(compressible.len()).unwrap()).unwrap();
        assert_eq!(restored, compressible);

        // Wrong expected length fails (guards against decompression bombs / truncation).
        assert!(decompress_zstd(&stored, 10).is_err());
        assert!(
            decompress_zstd(&stored, u64::try_from(compressible.len() + 1).unwrap()).is_err()
        );

        // Empty and tiny incompressible payloads pass through uncompressed.
        let (empty, empty_compressed) = compressor.compress_if_smaller(b"");
        assert!(!empty_compressed);
        assert!(empty.is_empty());

        let (tiny, tiny_compressed) = compressor.compress_if_smaller(b"hi");
        assert!(!tiny_compressed);
        assert_eq!(tiny.as_ref(), b"hi");
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn aes_gcm_siv_roundtrip_determinism_and_aad_binding() {
        let key_a = EncryptionKey::from_bytes([0x11; 32]);
        let key_b = EncryptionKey::from_bytes([0x22; 32]);
        let cipher_a = BucketCipher::new(&key_a).unwrap();
        let cipher_b = BucketCipher::new(&key_b).unwrap();
        let digest = [0xAA; 32];
        let header_bytes = [0x55; HEADER_SIZE];

        // TOC encrypt/decrypt is deterministic and binds bucket_index + header.
        let toc_ct_1 = cipher_a
            .encrypt_toc(0, &digest, &header_bytes, b"toc-data")
            .unwrap();
        let toc_ct_2 = cipher_a
            .encrypt_toc(0, &digest, &header_bytes, b"toc-data")
            .unwrap();
        assert_eq!(toc_ct_1, toc_ct_2);
        assert_eq!(
            cipher_a
                .decrypt_toc(0, &digest, &header_bytes, &toc_ct_1)
                .unwrap(),
            b"toc-data"
        );
        // Wrong key, wrong bucket index, or modified header all fail authentication.
        assert!(
            cipher_b
                .decrypt_toc(0, &digest, &header_bytes, &toc_ct_1)
                .is_err()
        );
        assert!(
            cipher_a
                .decrypt_toc(1, &digest, &header_bytes, &toc_ct_1)
                .is_err()
        );
        let mut altered_header = header_bytes;
        altered_header[12] ^= 0x01;
        assert!(
            cipher_a
                .decrypt_toc(0, &digest, &altered_header, &toc_ct_1)
                .is_err()
        );

        // Entry encrypt/decrypt binds path, flags, and raw_len.
        let ct = cipher_a
            .encrypt_entry(2, &digest, "sprites/hero.png", 1, 1024, b"payload")
            .unwrap();
        assert_eq!(
            cipher_a
                .decrypt_entry(2, &digest, "sprites/hero.png", 1, 1024, &ct)
                .unwrap(),
            b"payload"
        );
        assert!(
            cipher_a
                .decrypt_entry(2, &digest, "sprites/other.png", 1, 1024, &ct)
                .is_err()
        );
        assert!(
            cipher_a
                .decrypt_entry(2, &digest, "sprites/hero.png", 0, 1024, &ct)
                .is_err()
        );
        assert!(
            cipher_a
                .decrypt_entry(2, &digest, "sprites/hero.png", 1, 2048, &ct)
                .is_err()
        );
    }
}
