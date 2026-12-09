//! Pure streaming compression (`structured-zstd`) and chunked authenticated encryption
//! (`aes-gcm-siv`) helpers shared by the build-time packer and runtime reader.

use std::{
    fmt,
    io::{self, Read, Write},
};

#[cfg(feature = "encryption")]
use aes_gcm_siv::{
    Aes256GcmSiv, Nonce,
    aead::{AeadInOut, Key, KeyInit},
};
#[cfg(feature = "compression")]
use structured_zstd::{
    decoding::{FrameDecoder, StreamingDecoder},
    encoding::{CompressionContext, CompressionLevel},
};

use crate::format::{AEAD_CHUNK_SIZE, Compression, EncryptionKey, HEADER_SIZE};

const KEY_COMMITMENT_CONTEXT: &str = "bevy_exto_assets v1 key commitment";
#[cfg(feature = "encryption")]
const TOC_NONCE_CONTEXT: &str = "bevy_exto_assets v1 toc nonce";
#[cfg(feature = "encryption")]
const ENTRY_NONCE_CONTEXT: &str = "bevy_exto_assets v1 entry nonce";
#[cfg(feature = "encryption")]
const ENTRY_CHUNK_NONCE_CONTEXT: &str = "bevy_exto_assets v1 entry chunk nonce";
#[cfg(feature = "encryption")]
const ENTRY_CHUNK_AAD_SUFFIX_LEN: usize = 9;
#[cfg(feature = "compression")]
const STREAM_READ_BUF_SIZE: usize = 64 * 1024;
#[cfg(feature = "compression")]
const MAX_PREALLOC_CAPACITY: usize = 1024 * 1024;
const AEAD_TAG_BYTES: usize = 16;

/// Derives a one-way BLAKE3 commitment to `key` for mixing into bucket digests without revealing
/// key material in plaintext headers.
#[must_use]
pub fn key_commitment(key: &EncryptionKey) -> [u8; 32] {
    blake3::derive_key(KEY_COMMITMENT_CONTEXT, key.as_bytes())
}

/// Result of attempting to stream-compress an entry payload only if it shrinks.
#[cfg_attr(
    not(feature = "compression"),
    expect(
        dead_code,
        reason = "only `NotSmaller` is constructed when the `compression` feature is disabled"
    )
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCompressOutcome {
    /// Compression produced a valid frame strictly smaller than the raw input.
    Compressed {
        /// Number of compressed bytes written to the sink.
        written: u64,
    },
    /// Compression was disabled, input was empty, or output would not shrink the input.
    NotSmaller,
    /// Source stream did not match its expected byte length while compressing.
    SourceLengthMismatch,
}

/// Reusable per-bucket Zstandard compressor that amortizes match-finder allocations across assets.
pub struct BucketCompressor {
    #[cfg(feature = "compression")]
    ctx: Option<CompressionContext>,
    #[cfg(feature = "compression")]
    level: i32,
    #[cfg(feature = "compression")]
    read_buf: Vec<u8>,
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
            let (ctx, level) = match normalized {
                Compression::None => (None, 0),
                Compression::Zstd(level) => (
                    Some(CompressionContext::new(CompressionLevel::from_level(level))),
                    level,
                ),
            };
            Ok(Self {
                ctx,
                level,
                read_buf: Vec::new(),
            })
        }
        #[cfg(not(feature = "compression"))]
        {
            let _ = normalized;
            Ok(Self {})
        }
    }

    /// Compresses `raw` when compression is enabled and produces strictly smaller output.
    ///
    /// Takes ownership of `raw` so the uncompressed buffer is dropped before returning when
    /// compression succeeds.
    #[cfg_attr(
        not(feature = "compression"),
        expect(
            clippy::missing_const_for_fn,
            clippy::needless_pass_by_ref_mut,
            clippy::unused_self,
            reason = "no-op stub when the `compression` feature is disabled"
        )
    )]
    pub fn compress_vec_if_smaller(&mut self, raw: Vec<u8>) -> (Vec<u8>, bool) {
        #[cfg(feature = "compression")]
        {
            let Ok(expected_len) = u64::try_from(raw.len()) else {
                return (raw, false);
            };
            if self.ctx.is_none() || expected_len == 0 {
                return (raw, false);
            }
            let mut out = Vec::new();
            let mut cursor = raw.as_slice();
            match self.compress_stream_if_smaller(&mut cursor, expected_len, &mut out) {
                Ok(StreamCompressOutcome::Compressed { .. }) => (out, true),
                Ok(
                    StreamCompressOutcome::NotSmaller | StreamCompressOutcome::SourceLengthMismatch,
                )
                | Err(_) => (raw, false),
            }
        }
        #[cfg(not(feature = "compression"))]
        {
            (raw, false)
        }
    }

    /// Streams `source` (of `expected_len` bytes) into `sink` as one continuous Zstandard frame,
    /// aborting early if compressed output would not be strictly smaller than `expected_len`.
    ///
    /// On [`StreamCompressOutcome::NotSmaller`], fewer than `expected_len` bytes have been written
    /// to `sink` and the compressor context is reset for reuse.
    ///
    /// # Errors
    ///
    /// Propagates read errors from `source` and non-limit write errors from `sink`.
    #[cfg_attr(
        not(feature = "compression"),
        expect(
            clippy::missing_const_for_fn,
            clippy::needless_pass_by_ref_mut,
            clippy::unnecessary_wraps,
            clippy::unused_self,
            reason = "no-op stub when the `compression` feature is disabled"
        )
    )]
    pub fn compress_stream_if_smaller(
        &mut self,
        source: &mut impl Read,
        expected_len: u64,
        sink: &mut impl Write,
    ) -> io::Result<StreamCompressOutcome> {
        #[cfg(feature = "compression")]
        {
            let Some(ctx) = self.ctx.as_mut() else {
                return Ok(StreamCompressOutcome::NotSmaller);
            };
            if expected_len == 0 {
                return Ok(StreamCompressOutcome::NotSmaller);
            }
            if self.read_buf.len() < STREAM_READ_BUF_SIZE {
                self.read_buf.resize(STREAM_READ_BUF_SIZE, 0);
            }

            ctx.set_pledged_content_size(expected_len)
                .map_err(zstd_encode_err)?;
            let mut bounded = BoundedSink::new(sink, expected_len);
            let mut total_read = 0_u64;

            loop {
                let n = match source.read(&mut self.read_buf) {
                    Ok(n) => n,
                    Err(err) => {
                        ctx.abandon_frame();
                        return Err(err);
                    }
                };
                if n == 0 {
                    break;
                }

                let Some(next_total) = u64::try_from(n)
                    .ok()
                    .and_then(|delta| total_read.checked_add(delta))
                else {
                    ctx.abandon_frame();
                    return Ok(StreamCompressOutcome::SourceLengthMismatch);
                };
                if next_total > expected_len {
                    ctx.abandon_frame();
                    return Ok(StreamCompressOutcome::SourceLengthMismatch);
                }
                total_read = next_total;

                let mut remaining = self.read_buf.get(..n).unwrap_or_default();
                while !remaining.is_empty() {
                    match ctx.write(&mut bounded, remaining) {
                        Ok(0) => {
                            ctx.abandon_frame();
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "zstd compressor made no progress",
                            ));
                        }
                        Ok(consumed) => {
                            if bounded.exceeded {
                                ctx.abandon_frame();
                                return Ok(StreamCompressOutcome::NotSmaller);
                            }
                            remaining = remaining.get(consumed..).unwrap_or_default();
                        }
                        Err(err) => {
                            // `CompressionContext` stays sticky-errored after a drain error, so
                            // recreate it to keep the compressor reusable if the caller recovers.
                            self.ctx = Some(CompressionContext::new(CompressionLevel::from_level(
                                self.level,
                            )));
                            return Err(err);
                        }
                    }
                }
            }

            if total_read != expected_len {
                ctx.abandon_frame();
                return Ok(StreamCompressOutcome::SourceLengthMismatch);
            }

            match ctx.finish_frame(&mut bounded) {
                Ok(()) if bounded.exceeded => Ok(StreamCompressOutcome::NotSmaller),
                Ok(()) => Ok(StreamCompressOutcome::Compressed {
                    written: bounded.written,
                }),
                Err(err) => {
                    self.ctx = Some(CompressionContext::new(CompressionLevel::from_level(
                        self.level,
                    )));
                    Err(err)
                }
            }
        }
        #[cfg(not(feature = "compression"))]
        {
            let _ = (source, expected_len, sink);
            Ok(StreamCompressOutcome::NotSmaller)
        }
    }
}

#[cfg(feature = "compression")]
struct BoundedSink<'a, W> {
    inner: &'a mut W,
    limit: u64,
    written: u64,
    exceeded: bool,
}

#[cfg(feature = "compression")]
impl<'a, W> BoundedSink<'a, W> {
    const fn new(inner: &'a mut W, limit: u64) -> Self {
        Self {
            inner,
            limit,
            written: 0,
            exceeded: false,
        }
    }
}

#[cfg(feature = "compression")]
impl<W: Write> Write for BoundedSink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.exceeded {
            return Ok(buf.len());
        }
        let len_u64 = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.written.saturating_add(len_u64) >= self.limit {
            // Swallow overflowing bytes instead of returning Err so `CompressionContext` is not
            // permanently poisoned and can be cleanly reset via `abandon_frame`.
            self.exceeded = true;
            return Ok(buf.len());
        }
        let n = self.inner.write(buf)?;
        self.written = self
            .written
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.exceeded {
            return Ok(());
        }
        self.inner.flush()
    }
}

#[cfg(feature = "compression")]
fn zstd_encode_err(err: impl fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("failed to compress zstd payload: {err}"),
    )
}

#[cfg(feature = "compression")]
fn zstd_decode_err(err: impl fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("failed to decompress zstd payload: {err}"),
    )
}

/// Streaming Zstandard reader that enforces an exact decoded byte length to prevent truncation
/// and decompression bombs.
#[cfg(feature = "compression")]
pub struct ZstdReader<R: Read> {
    decoder: StreamingDecoder<R, FrameDecoder>,
    expected_len: u64,
    emitted: u64,
    finished: bool,
}

#[cfg(feature = "compression")]
impl<R: Read> ZstdReader<R> {
    /// Wraps `source` in a streaming Zstandard decoder that verifies decoded output equals
    /// `expected_len`.
    #[must_use]
    pub fn new(source: R, expected_len: u64) -> Self {
        Self {
            decoder: StreamingDecoder::new(source),
            expected_len,
            emitted: 0,
            finished: false,
        }
    }

    /// Returns a bounded estimate of remaining uncompressed bytes for buffer preallocation.
    #[must_use]
    pub fn remaining_hint(&self) -> usize {
        if self.finished {
            return 0;
        }
        usize::try_from(self.expected_len.saturating_sub(self.emitted))
            .unwrap_or(MAX_PREALLOC_CAPACITY)
            .min(MAX_PREALLOC_CAPACITY)
    }

    fn verify_eof(&mut self) -> io::Result<()> {
        let mut probe = [0_u8; 1];
        let extra = self.decoder.read(&mut probe).map_err(zstd_decode_err)?;
        if extra != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decompressed size mismatch (exceeds expected {} bytes)",
                    self.expected_len
                ),
            ));
        }
        self.finished = true;
        Ok(())
    }
}

#[cfg(feature = "compression")]
impl<R: Read> Read for ZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished || buf.is_empty() {
            return Ok(0);
        }
        if self.emitted == self.expected_len {
            self.verify_eof()?;
            return Ok(0);
        }

        let remaining = self.expected_len - self.emitted;
        let max_out = usize::try_from(remaining).map_or(buf.len(), |rem| buf.len().min(rem));
        let Some(dst) = buf.get_mut(..max_out) else {
            return Ok(0);
        };
        let n = self.decoder.read(dst).map_err(zstd_decode_err)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decompressed size mismatch (expected {} bytes, got {})",
                    self.expected_len, self.emitted
                ),
            ));
        }

        self.emitted = self
            .emitted
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if self.emitted == self.expected_len {
            self.verify_eof()?;
        }
        Ok(n)
    }
}

/// Returns the error emitted when reading Zstandard-compressed data with the `compression`
/// Cargo feature disabled.
#[cfg(not(feature = "compression"))]
#[must_use]
pub fn compression_disabled_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "bucket data is zstd-compressed, which requires the `compression` Cargo feature on bevy_exto_assets",
    )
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
        Err(compression_disabled_err())
    }
    #[cfg(feature = "compression")]
    {
        let expected_usize = usize::try_from(expected_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "declared uncompressed payload exceeds addressable memory",
            )
        })?;

        let mut reader = ZstdReader::new(compressed, expected_len);
        let mut out = Vec::with_capacity(expected_usize.min(MAX_PREALLOC_CAPACITY));
        reader.read_to_end(&mut out)?;
        // Handle `expected_len == 0` where `read_to_end` may stop after a single `Ok(0)` once
        // verified; double-check final length as defense in depth.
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

    /// Encrypts a bucket TOC blob in-place, authenticating `bucket_index` and the exact 72-byte
    /// header.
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
    pub fn encrypt_toc_in_place(
        &self,
        bucket_index: usize,
        digest: &[u8; 32],
        header_bytes: &[u8; HEADER_SIZE],
        buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (bucket_index, digest, header_bytes, buf);
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            let nonce = Nonce::from(derive_toc_nonce(bucket_index, digest));
            let aad = build_toc_aad(bucket_index, header_bytes);
            buf.reserve(AEAD_TAG_BYTES);
            self.cipher
                .encrypt_in_place(&nonce, &aad, buf)
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "failed to encrypt bucket TOC")
                })
        }
    }

    /// Decrypts and authenticates a bucket TOC blob in-place against `bucket_index` and
    /// `header_bytes`.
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
    pub fn decrypt_toc_in_place(
        &self,
        bucket_index: usize,
        digest: &[u8; 32],
        header_bytes: &[u8; HEADER_SIZE],
        buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (bucket_index, digest, header_bytes, buf);
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            let nonce = Nonce::from(derive_toc_nonce(bucket_index, digest));
            let aad = build_toc_aad(bucket_index, header_bytes);
            self.cipher
                .decrypt_in_place(&nonce, &aad, buf)
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "failed to decrypt bucket TOC (wrong encryption key or corrupted bucket)",
                    )
                })
        }
    }

    /// Creates a per-entry chunk cipher bound to `bucket_index`, `content_hash`, `norm_path`,
    /// `entry_flags`, and `raw_len`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if `norm_path` exceeds `u32::MAX` bytes or the
    /// `encryption` feature is disabled.
    #[cfg_attr(
        not(feature = "encryption"),
        expect(
            clippy::unused_self,
            reason = "stub method when the `encryption` feature is disabled"
        )
    )]
    pub fn entry_cipher(
        &self,
        bucket_index: usize,
        content_hash: &[u8; 32],
        norm_path: &str,
        entry_flags: u8,
        raw_len: u64,
    ) -> io::Result<EntryCipher> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (bucket_index, content_hash, norm_path, entry_flags, raw_len);
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            let nonce_seed = derive_entry_nonce_seed(bucket_index, content_hash, norm_path);
            let aad =
                build_entry_chunk_aad(bucket_index, content_hash, norm_path, entry_flags, raw_len)?;
            Ok(EntryCipher {
                cipher: self.cipher.clone(),
                nonce_seed,
                aad,
                norm_path: norm_path.to_owned(),
            })
        }
    }
}

/// Per-entry AES-256-GCM-SIV chunk cipher precomputing AAD prefix and nonce seed once per entry.
pub struct EntryCipher {
    #[cfg(feature = "encryption")]
    cipher: Aes256GcmSiv,
    #[cfg(feature = "encryption")]
    nonce_seed: [u8; 32],
    #[cfg(feature = "encryption")]
    aad: Vec<u8>,
    #[cfg(feature = "encryption")]
    norm_path: String,
}

impl EntryCipher {
    /// Encrypts a single chunk in-place, appending its 16-byte authentication tag to `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if encryption fails or the feature is disabled.
    #[cfg_attr(
        not(feature = "encryption"),
        expect(
            clippy::needless_pass_by_ref_mut,
            clippy::unused_self,
            reason = "stub method when the `encryption` feature is disabled"
        )
    )]
    pub fn encrypt_chunk_in_place(
        &mut self,
        chunk_index: u64,
        is_final: bool,
        buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (chunk_index, is_final, buf);
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            self.write_aad_chunk_suffix(chunk_index, is_final);
            let nonce = Nonce::from(derive_chunk_nonce(&self.nonce_seed, chunk_index));
            buf.reserve(AEAD_TAG_BYTES);
            self.cipher
                .encrypt_in_place(&nonce, &self.aad, buf)
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("failed to encrypt asset entry {:?}", self.norm_path),
                    )
                })
        }
    }

    /// Decrypts and authenticates a single chunk in-place, stripping its 16-byte tag from `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] on authentication failure (wrong key, tampered,
    /// reordered, or truncated chunk).
    #[cfg_attr(
        not(feature = "encryption"),
        expect(
            clippy::needless_pass_by_ref_mut,
            clippy::unused_self,
            reason = "stub method when the `encryption` feature is disabled"
        )
    )]
    pub fn decrypt_chunk_in_place(
        &mut self,
        chunk_index: u64,
        is_final: bool,
        buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        #[cfg(not(feature = "encryption"))]
        {
            let _ = (chunk_index, is_final, buf);
            Err(encryption_disabled_err())
        }
        #[cfg(feature = "encryption")]
        {
            self.write_aad_chunk_suffix(chunk_index, is_final);
            let nonce = Nonce::from(derive_chunk_nonce(&self.nonce_seed, chunk_index));
            self.cipher
                .decrypt_in_place(&nonce, &self.aad, buf)
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "failed to decrypt asset entry {:?} (wrong key or tampered data)",
                            self.norm_path
                        ),
                    )
                })
        }
    }

    #[cfg(feature = "encryption")]
    fn write_aad_chunk_suffix(&mut self, chunk_index: u64, is_final: bool) {
        let tail_start = self.aad.len().saturating_sub(ENTRY_CHUNK_AAD_SUFFIX_LEN);
        if let Some(tail) = self.aad.get_mut(tail_start..)
            && tail.len() == ENTRY_CHUNK_AAD_SUFFIX_LEN
        {
            tail[0..8].copy_from_slice(&chunk_index.to_le_bytes());
            tail[8] = u8::from(is_final);
        }
    }
}

/// Streaming chunked AEAD writer that buffers up to [`AEAD_CHUNK_SIZE`] plaintext bytes at a time,
/// encrypting each chunk in-place straight into the underlying sink.
pub struct ChunkEncryptWriter<'a, W> {
    cipher: EntryCipher,
    inner: &'a mut W,
    buf: Vec<u8>,
    chunk_index: u64,
    stored_written: u64,
}

impl<'a, W: Write> ChunkEncryptWriter<'a, W> {
    /// Creates a chunked writer around `inner` using `plain_size_hint` to avoid over-allocating
    /// for small entries.
    #[must_use]
    pub fn new(cipher: EntryCipher, inner: &'a mut W, plain_size_hint: u64) -> Self {
        let cap = usize::try_from(plain_size_hint)
            .unwrap_or(AEAD_CHUNK_SIZE)
            .min(AEAD_CHUNK_SIZE)
            .saturating_add(AEAD_TAG_BYTES);
        Self {
            cipher,
            inner,
            buf: Vec::with_capacity(cap),
            chunk_index: 0,
            stored_written: 0,
        }
    }

    /// Encrypts and writes the final authenticated chunk, returning total ciphertext bytes written.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if encryption or writing to the underlying sink fails.
    pub fn finish(mut self) -> io::Result<u64> {
        self.flush_chunk(true)?;
        Ok(self.stored_written)
    }

    fn flush_chunk(&mut self, is_final: bool) -> io::Result<()> {
        self.cipher
            .encrypt_chunk_in_place(self.chunk_index, is_final, &mut self.buf)?;
        self.inner.write_all(&self.buf)?;
        let written_u64 = u64::try_from(self.buf.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted chunk length overflow",
            )
        })?;
        self.stored_written = self
            .stored_written
            .checked_add(written_u64)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "encrypted payload length overflow",
                )
            })?;
        self.chunk_index = self.chunk_index.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "encrypted chunk count overflow")
        })?;
        self.buf.clear();
        Ok(())
    }
}

impl<W: Write> Write for ChunkEncryptWriter<'_, W> {
    fn write(&mut self, mut input: &[u8]) -> io::Result<usize> {
        let total = input.len();
        while !input.is_empty() {
            // Defer flushing a full chunk until another byte arrives so exact chunk multiples end
            // cleanly on `finish` with `is_final = true` and no trailing empty chunk.
            if self.buf.len() == AEAD_CHUNK_SIZE {
                self.flush_chunk(false)?;
            }
            let space = AEAD_CHUNK_SIZE - self.buf.len();
            let take = input.len().min(space);
            if let Some(chunk) = input.get(..take) {
                self.buf.extend_from_slice(chunk);
            }
            input = input.get(take..).unwrap_or_default();
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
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
fn derive_entry_nonce_seed(
    bucket_index: usize,
    content_hash: &[u8; 32],
    norm_path: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(ENTRY_NONCE_CONTEXT);
    hasher.update(&bucket_index_le(bucket_index));
    hasher.update(content_hash);
    hasher.update(norm_path.as_bytes());
    *hasher.finalize().as_bytes()
}

#[cfg(feature = "encryption")]
fn derive_chunk_nonce(nonce_seed: &[u8; 32], chunk_index: u64) -> [u8; 12] {
    let mut hasher = blake3::Hasher::new_derive_key(ENTRY_CHUNK_NONCE_CONTEXT);
    hasher.update(nonce_seed);
    hasher.update(&chunk_index.to_le_bytes());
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
fn build_entry_chunk_aad(
    bucket_index: usize,
    content_hash: &[u8; 32],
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

    let mut aad =
        Vec::with_capacity(8 + 32 + 1 + 8 + 4 + path_bytes.len() + ENTRY_CHUNK_AAD_SUFFIX_LEN);
    aad.extend_from_slice(&bucket_index_le(bucket_index));
    aad.extend_from_slice(content_hash);
    aad.push(entry_flags);
    aad.extend_from_slice(&raw_len.to_le_bytes());
    aad.extend_from_slice(&path_len.to_le_bytes());
    aad.extend_from_slice(path_bytes);
    aad.extend_from_slice(&[0_u8; ENTRY_CHUNK_AAD_SUFFIX_LEN]);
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
        let (stored, is_compressed) = compressor.compress_vec_if_smaller(compressible.clone());
        assert!(is_compressed);
        assert!(stored.len() < compressible.len());
        let restored =
            decompress_zstd(&stored, u64::try_from(compressible.len()).unwrap()).unwrap();
        assert_eq!(restored, compressible);

        // Wrong expected length fails (guards against decompression bombs / truncation).
        assert!(decompress_zstd(&stored, 10).is_err());
        assert!(decompress_zstd(&stored, u64::try_from(compressible.len() + 1).unwrap()).is_err());

        // Exact-size `read_exact` without a trailing EOF read still catches excess output.
        let mut exact_buf = [0_u8; 10];
        let mut bomb_reader = ZstdReader::new(stored.as_slice(), 10);
        assert!(bomb_reader.read_exact(&mut exact_buf).is_err());

        // Small incremental reads through `ZstdReader` reconstruct the full payload.
        let mut stream_reader = ZstdReader::new(
            stored.as_slice(),
            u64::try_from(compressible.len()).unwrap(),
        );
        let mut streamed = Vec::new();
        let mut scratch = [0_u8; 7];
        loop {
            let n = stream_reader.read(&mut scratch).unwrap();
            if n == 0 {
                break;
            }
            streamed.extend_from_slice(&scratch[..n]);
        }
        assert_eq!(streamed, compressible);

        // Empty and tiny incompressible payloads pass through uncompressed, and reusing the
        // compressor afterwards still produces valid frames.
        let (empty, empty_compressed) = compressor.compress_vec_if_smaller(Vec::new());
        assert!(!empty_compressed);
        assert_eq!(empty, b"");

        let (tiny, tiny_compressed) = compressor.compress_vec_if_smaller(b"hi".to_vec());
        assert!(!tiny_compressed);
        assert_eq!(tiny, b"hi");

        let (reused, reused_compressed) = compressor.compress_vec_if_smaller(compressible.clone());
        assert!(reused_compressed);
        assert_eq!(reused, stored);
        assert_eq!(
            decompress_zstd(&reused, u64::try_from(compressible.len()).unwrap()).unwrap(),
            compressible
        );
    }

    #[cfg(feature = "compression")]
    #[test]
    fn zstd_stream_compressor_aborts_on_length_mismatch_and_incompressible() {
        let mut compressor = BucketCompressor::new(Compression::Zstd(3)).unwrap();
        let data = b"compressible stream payload ".repeat(128);
        let data_len = u64::try_from(data.len()).unwrap();

        let mut baseline = Vec::new();
        let mut baseline_src = data.as_slice();
        let baseline_outcome = compressor
            .compress_stream_if_smaller(&mut baseline_src, data_len, &mut baseline)
            .unwrap();
        assert!(matches!(
            baseline_outcome,
            StreamCompressOutcome::Compressed { .. }
        ));

        let mut out = Vec::new();
        let mut short_src = &data[..data.len() - 1];
        assert_eq!(
            compressor
                .compress_stream_if_smaller(&mut short_src, data_len, &mut out)
                .unwrap(),
            StreamCompressOutcome::SourceLengthMismatch
        );

        let mut long_src = data.as_slice();
        assert_eq!(
            compressor
                .compress_stream_if_smaller(
                    &mut long_src,
                    u64::try_from(data.len() - 1).unwrap(),
                    &mut out
                )
                .unwrap(),
            StreamCompressOutcome::SourceLengthMismatch
        );

        // Incompressible >128 KiB payload overflows `BoundedSink` mid-stream, hitting
        // `abandon_frame()` before EOF.
        let mut incompressible = vec![0_u8; 128 * 1024 + 1];
        blake3::Hasher::new()
            .finalize_xof()
            .fill(&mut incompressible);
        out.clear();
        let mut incompressible_src = incompressible.as_slice();
        assert_eq!(
            compressor
                .compress_stream_if_smaller(
                    &mut incompressible_src,
                    u64::try_from(incompressible.len()).unwrap(),
                    &mut out
                )
                .unwrap(),
            StreamCompressOutcome::NotSmaller
        );
        assert!(
            !incompressible_src.is_empty(),
            "incompressible stream should abort via `abandon_frame()` before EOF"
        );

        // Context remains healthy and produces byte-identical frames after aborts.
        out.clear();
        let mut full_src = data.as_slice();
        let outcome = compressor
            .compress_stream_if_smaller(&mut full_src, data_len, &mut out)
            .unwrap();
        assert!(matches!(outcome, StreamCompressOutcome::Compressed { .. }));
        assert_eq!(out, baseline);
        assert_eq!(decompress_zstd(&out, data_len).unwrap(), data);
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn aes_gcm_siv_toc_and_chunked_entry_roundtrip_and_aad_binding() {
        let key_a = EncryptionKey::from_bytes([0x11; 32]);
        let key_b = EncryptionKey::from_bytes([0x22; 32]);
        let cipher_a = BucketCipher::new(&key_a).unwrap();
        let cipher_b = BucketCipher::new(&key_b).unwrap();
        let digest = [0xAA; 32];
        let header_bytes = [0x55; HEADER_SIZE];

        // TOC encrypt/decrypt is deterministic and binds bucket_index + header.
        let mut toc_ct_1 = b"toc-data".to_vec();
        cipher_a
            .encrypt_toc_in_place(0, &digest, &header_bytes, &mut toc_ct_1)
            .unwrap();
        let mut toc_ct_2 = b"toc-data".to_vec();
        cipher_a
            .encrypt_toc_in_place(0, &digest, &header_bytes, &mut toc_ct_2)
            .unwrap();
        assert_eq!(toc_ct_1, toc_ct_2);

        let mut toc_pt = toc_ct_1.clone();
        cipher_a
            .decrypt_toc_in_place(0, &digest, &header_bytes, &mut toc_pt)
            .unwrap();
        assert_eq!(toc_pt, b"toc-data");

        // Wrong key, wrong bucket index, or modified header all fail authentication.
        assert!(
            cipher_b
                .decrypt_toc_in_place(0, &digest, &header_bytes, &mut toc_ct_1.clone())
                .is_err()
        );
        assert!(
            cipher_a
                .decrypt_toc_in_place(1, &digest, &header_bytes, &mut toc_ct_1.clone())
                .is_err()
        );
        let mut altered_header = header_bytes;
        altered_header[12] ^= 0x01;
        assert!(
            cipher_a
                .decrypt_toc_in_place(0, &digest, &altered_header, &mut toc_ct_1.clone())
                .is_err()
        );

        // Multi-chunk entry encrypt/decrypt binds path, flags, raw_len, chunk_index, and is_final.
        let payload: Vec<u8> = (0..(AEAD_CHUNK_SIZE + 123))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let raw_len = u64::try_from(payload.len()).unwrap();
        let mut encrypted = Vec::new();
        {
            let ec = cipher_a
                .entry_cipher(2, &digest, "sprites/hero.png", 0, raw_len)
                .unwrap();
            let mut writer = ChunkEncryptWriter::new(ec, &mut encrypted, raw_len);
            writer.write_all(&payload).unwrap();
            let written = writer.finish().unwrap();
            assert_eq!(written, u64::try_from(encrypted.len()).unwrap());
        }

        let chunk_stored = AEAD_CHUNK_SIZE + AEAD_TAG_BYTES;
        let mut chunk0 = encrypted[..chunk_stored].to_vec();
        let mut chunk1 = encrypted[chunk_stored..].to_vec();

        let mut dec = cipher_a
            .entry_cipher(2, &digest, "sprites/hero.png", 0, raw_len)
            .unwrap();
        // Wrong chunk_index or wrong is_final flag fails authentication.
        assert!(
            dec.decrypt_chunk_in_place(1, false, &mut chunk0.clone())
                .is_err()
        );
        assert!(
            dec.decrypt_chunk_in_place(0, true, &mut chunk0.clone())
                .is_err()
        );
        assert!(
            dec.decrypt_chunk_in_place(1, false, &mut chunk1.clone())
                .is_err()
        );

        // Wrong content_hash, path, flags, or raw_len fails authentication.
        for (bad_hash, bad_path, bad_flags, bad_len) in [
            ([0xBB; 32], "sprites/hero.png", 0, raw_len),
            (digest, "sprites/other.png", 0, raw_len),
            (digest, "sprites/hero.png", 1, raw_len),
            (digest, "sprites/hero.png", 0, raw_len + 1),
        ] {
            assert!(
                cipher_a
                    .entry_cipher(2, &bad_hash, bad_path, bad_flags, bad_len)
                    .unwrap()
                    .decrypt_chunk_in_place(0, false, &mut chunk0.clone())
                    .is_err()
            );
        }

        // Valid chunks round-trip to original payload.
        dec.decrypt_chunk_in_place(0, false, &mut chunk0).unwrap();
        dec.decrypt_chunk_in_place(1, true, &mut chunk1).unwrap();
        chunk0.extend_from_slice(&chunk1);
        assert_eq!(chunk0, payload);
    }
}
