//! Build-time `object_store` cache supporting `localfs` and pure-Rust AWS S3 backends.
//!
//! Caches deterministic bucket archives (`v1/buckets/<digest>`) and large compressed asset
//! payloads (`v1/assets/zstd-<level>/<asset_hash>`). All cache failures are non-fatal and fall
//! back to local packing.

use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use futures_util::StreamExt;
use graviola::hashing::{Hash, HashContext, Sha256, hmac};
use object_store::{
    ClientOptions, Error as StoreError, ObjectStore, ObjectStoreExt, PutPayload, RetryConfig,
    aws::AmazonS3Builder,
    client::{
        CryptoProvider, DigestAlgorithm, DigestContext, HmacContext, Signer, SigningAlgorithm,
    },
    local::LocalFileSystem,
    path::Path as ObjectPath,
};

use crate::{format::FORMAT_VERSION, manifest::CacheManifestConfig, pack::PackCache};

const DEFAULT_AWS_BUCKET_ENV: &str = "AWS_BUCKET";
const DEFAULT_AWS_BUCKET_FALLBACK_ENV: &str = "AWS_BUCKET_NAME";
const DEFAULT_AWS_REGION_ENV: &str = "AWS_REGION";
const DEFAULT_AWS_REGION_FALLBACK_ENV: &str = "AWS_DEFAULT_REGION";
const DEFAULT_AWS_ACCESS_KEY_ID_ENV: &str = "AWS_ACCESS_KEY_ID";
const DEFAULT_AWS_SECRET_ACCESS_KEY_ENV: &str = "AWS_SECRET_ACCESS_KEY";
const DEFAULT_AWS_SESSION_TOKEN_ENV: &str = "AWS_SESSION_TOKEN";
const DEFAULT_AWS_ENDPOINT_ENV: &str = "AWS_ENDPOINT_URL_S3";
const DEFAULT_AWS_ENDPOINT_FALLBACK_ENVS: &[&str] = &["AWS_ENDPOINT_URL", "AWS_ENDPOINT"];
const DEFAULT_AWS_ALLOW_HTTP_ENV: &str = "AWS_ALLOW_HTTP";

const ASSET_TAG_INCOMPRESSIBLE: u8 = 0x00;
const ASSET_TAG_COMPRESSED: u8 = 0x01;
// AWS S3 requires multipart parts (except the last) to be >= 5 MiB; 8 MiB keeps memory bounded.
const MULTIPART_CHUNK_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedBackend {
    LocalFs { dir: PathBuf },
    Aws(ResolvedAwsConfig),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedAwsConfig {
    bucket: String,
    region: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    session_token: Option<String>,
    endpoint: Option<String>,
    allow_http: bool,
    max_retries: usize,
    retry_timeout: Duration,
    connect_timeout: Duration,
    read_timeout: Duration,
}

/// Build-time object-store cache implementing [`PackCache`].
pub struct ObjectStoreCache {
    store: Arc<dyn ObjectStore>,
    runtime: tokio::runtime::Runtime,
    prefix: Option<String>,
    warn_fn: fn(&str),
    disabled: AtomicBool,
}

impl ObjectStoreCache {
    /// Creates a cache wrapping an explicit [`ObjectStore`] implementation.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if initializing the single-threaded Tokio runtime fails.
    pub fn from_store(
        store: Arc<dyn ObjectStore>,
        prefix: Option<String>,
        warn_fn: fn(&str),
    ) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Self {
            store,
            runtime,
            prefix,
            warn_fn,
            disabled: AtomicBool::new(false),
        })
    }

    fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    fn handle_store_err(&self, err: StoreError) -> io::Error {
        if should_trip_circuit(&err) && !self.disabled.swap(true, Ordering::Relaxed) {
            return io::Error::other(format!("{err}; disabling cache for remainder of build"));
        }
        store_err(err)
    }

    /// Resolves cache settings from `config` using `env_var` for environment variable lookups.
    ///
    /// Automatically selects AWS S3 when the configured bucket env var is set, otherwise `localfs`
    /// when `dir_env` is set, and returns `Ok(None)` silently when neither is set.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if backend initialization fails (for example, invalid S3 settings
    /// or inability to create the `localfs` directory).
    pub fn open_with_env(
        project_root: &Path,
        config: &CacheManifestConfig,
        env_var: impl Fn(&str) -> Option<String>,
        warn_fn: fn(&str),
    ) -> io::Result<Option<Self>> {
        let Some(resolved) = resolve_backend(project_root, config, &env_var)? else {
            return Ok(None);
        };

        let store = build_store(&resolved)?;
        Self::from_store(store, config.prefix.clone(), warn_fn).map(Some)
    }

    fn upload_file_stream(
        &self,
        path: &ObjectPath,
        leading_byte: Option<u8>,
        src: &Path,
    ) -> io::Result<()> {
        self.upload_file_stream_with_chunk_size(path, leading_byte, src, MULTIPART_CHUNK_BYTES)
    }

    fn upload_file_stream_with_chunk_size(
        &self,
        path: &ObjectPath,
        leading_byte: Option<u8>,
        src: &Path,
        chunk_size: usize,
    ) -> io::Result<()> {
        let mut file = File::open(src)?;
        let file_len = file.metadata()?.len();
        let total_len = file_len
            .checked_add(u64::from(leading_byte.is_some()))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "cache object size overflow")
            })?;
        let chunk_size_u64 = u64::try_from(chunk_size).unwrap_or(u64::MAX);

        if total_len <= chunk_size_u64 {
            let cap = usize::try_from(total_len).unwrap_or(chunk_size);
            let mut buf = Vec::with_capacity(cap);
            if let Some(tag) = leading_byte {
                buf.push(tag);
            }
            file.read_to_end(&mut buf)?;
            self.runtime
                .block_on(self.store.put(path, PutPayload::from(buf)))
                .map_err(|err| self.handle_store_err(err))?;
            return Ok(());
        }

        self.runtime.block_on(async {
            let mut upload = self
                .store
                .put_multipart(path)
                .await
                .map_err(|err| self.handle_store_err(err))?;
            let mut pending_tag = leading_byte;

            loop {
                let mut chunk = vec![0_u8; chunk_size];
                let mut filled = pending_tag.take().map_or(0_usize, |tag| {
                    chunk[0] = tag;
                    1
                });
                while filled < chunk_size {
                    let Some(dst) = chunk.get_mut(filled..) else {
                        break;
                    };
                    match file.read(dst) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(err) => {
                            let _ = upload.abort().await;
                            return Err(err);
                        }
                    }
                }
                if filled == 0 {
                    break;
                }
                chunk.truncate(filled);
                if let Err(err) = upload.put_part(PutPayload::from(chunk)).await {
                    let _ = upload.abort().await;
                    return Err(self.handle_store_err(err));
                }
                if filled < chunk_size {
                    break;
                }
            }

            upload
                .complete()
                .await
                .map_err(|err| self.handle_store_err(err))?;
            Ok(())
        })
    }
}

impl PackCache for ObjectStoreCache {
    fn fetch_bucket(&self, digest: &[u8; 32], dest: &mut File) -> io::Result<bool> {
        if self.is_disabled() {
            return Ok(false);
        }
        let path = bucket_object_path(self.prefix.as_deref(), digest);
        self.runtime.block_on(async {
            let result = match self.store.get(&path).await {
                Ok(result) => result,
                Err(StoreError::NotFound { .. }) => return Ok(false),
                Err(err) => return Err(self.handle_store_err(err)),
            };

            let mut writer = BufWriter::new(dest);
            let mut stream = result.into_stream();
            while let Some(chunk) = stream.next().await {
                let bytes = chunk.map_err(|err| self.handle_store_err(err))?;
                writer.write_all(&bytes)?;
            }
            writer.flush()?;
            Ok(true)
        })
    }

    fn store_bucket(&self, digest: &[u8; 32], src: &Path) -> io::Result<()> {
        if self.is_disabled() {
            return Ok(());
        }
        let path = bucket_object_path(self.prefix.as_deref(), digest);
        self.upload_file_stream(&path, None, src)
    }

    fn fetch_asset(
        &self,
        level: i32,
        asset_hash: &[u8; 32],
        dest: &mut File,
    ) -> io::Result<Option<u64>> {
        if self.is_disabled() {
            return Ok(None);
        }
        let path = asset_object_path(self.prefix.as_deref(), level, asset_hash);
        self.runtime.block_on(async {
            let result = match self.store.get(&path).await {
                Ok(result) => result,
                Err(StoreError::NotFound { .. }) => return Ok(None),
                Err(err) => return Err(self.handle_store_err(err)),
            };

            let mut writer = BufWriter::new(dest);
            let mut stream = result.into_stream();
            let mut tag: Option<u8> = None;
            let mut written = 0_u64;

            while let Some(chunk) = stream.next().await {
                let bytes = chunk.map_err(|err| self.handle_store_err(err))?;
                if bytes.is_empty() {
                    continue;
                }
                let payload = if let Some(active_tag) = tag {
                    if active_tag == ASSET_TAG_INCOMPRESSIBLE {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "cached incompressible asset sentinel had trailing bytes",
                        ));
                    }
                    bytes.as_ref()
                } else {
                    let Some((&first, rest)) = bytes.split_first() else {
                        continue;
                    };
                    match first {
                        ASSET_TAG_INCOMPRESSIBLE => {
                            if !rest.is_empty() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "cached incompressible asset sentinel had trailing bytes",
                                ));
                            }
                            tag = Some(first);
                            continue;
                        }
                        ASSET_TAG_COMPRESSED => {
                            tag = Some(first);
                            rest
                        }
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unknown cached asset tag byte: {other:#04x}"),
                            ));
                        }
                    }
                };

                writer.write_all(payload)?;
                let delta = u64::try_from(payload.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "cached asset length overflow")
                })?;
                written = written.checked_add(delta).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "cached asset length overflow")
                })?;
            }

            writer.flush()?;
            match tag {
                Some(ASSET_TAG_INCOMPRESSIBLE) => Ok(Some(0)),
                Some(ASSET_TAG_COMPRESSED) if written > 0 => Ok(Some(written)),
                Some(ASSET_TAG_COMPRESSED) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cached compressed asset payload was empty",
                )),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cached asset object was empty",
                )),
            }
        })
    }

    fn store_asset(
        &self,
        level: i32,
        asset_hash: &[u8; 32],
        compressed_src: Option<&Path>,
    ) -> io::Result<()> {
        if self.is_disabled() {
            return Ok(());
        }
        let path = asset_object_path(self.prefix.as_deref(), level, asset_hash);
        compressed_src.map_or_else(
            || {
                self.runtime
                    .block_on(
                        self.store
                            .put(&path, PutPayload::from_static(&[ASSET_TAG_INCOMPRESSIBLE])),
                    )
                    .map(|_| ())
                    .map_err(|err| self.handle_store_err(err))
            },
            |src| self.upload_file_stream(&path, Some(ASSET_TAG_COMPRESSED), src),
        )
    }

    fn warn(&self, message: &str) {
        (self.warn_fn)(message);
    }
}

const fn should_trip_circuit(err: &StoreError) -> bool {
    !matches!(
        err,
        StoreError::NotFound { .. }
            | StoreError::InvalidPath { .. }
            | StoreError::AlreadyExists { .. }
            | StoreError::Precondition { .. }
            | StoreError::NotModified { .. }
    )
}

fn build_store(resolved: &ResolvedBackend) -> io::Result<Arc<dyn ObjectStore>> {
    match resolved {
        ResolvedBackend::LocalFs { dir } => {
            // shortcut: unbounded local cache dir; add LRU/max-size cap if branch switching fills disk
            fs::create_dir_all(dir)?;
            let store = LocalFileSystem::new_with_prefix(dir).map_err(store_err)?;
            Ok(Arc::new(store))
        }
        ResolvedBackend::Aws(aws) => build_s3_store(aws),
    }
}

fn s3_client_options(aws: &ResolvedAwsConfig) -> ClientOptions {
    ClientOptions::new()
        .with_allow_http(aws.allow_http)
        // Disable total-request timeout so large bucket downloads aren't aborted mid-stream.
        .with_timeout_disabled()
        .with_connect_timeout(aws.connect_timeout)
        .with_read_timeout(aws.read_timeout)
}

fn s3_retry_config(aws: &ResolvedAwsConfig) -> RetryConfig {
    RetryConfig {
        max_retries: aws.max_retries,
        retry_timeout: aws.retry_timeout,
        ..RetryConfig::default()
    }
}

fn build_s3_store(aws: &ResolvedAwsConfig) -> io::Result<Arc<dyn ObjectStore>> {
    // Ignore `Err`: indicates a process-wide rustls provider is already installed.
    let _ = rustls_graviola::default_provider().install_default();

    let mut builder = AmazonS3Builder::new()
        .with_bucket_name(&aws.bucket)
        .with_client_options(s3_client_options(aws))
        .with_retry(s3_retry_config(aws))
        .with_crypto_provider(Arc::new(GraviolaCryptoProvider));

    if let Some(region) = aws.region.as_deref() {
        builder = builder.with_region(region);
    }
    if let Some(key_id) = aws.access_key_id.as_deref() {
        builder = builder.with_access_key_id(key_id);
    }
    if let Some(secret) = aws.secret_access_key.as_deref() {
        builder = builder.with_secret_access_key(secret);
    }
    if let Some(token) = aws.session_token.as_deref() {
        builder = builder.with_token(token);
    }
    if let Some(endpoint) = aws.endpoint.as_deref() {
        builder = builder.with_endpoint(endpoint);
    }

    let store = builder.build().map_err(store_err)?;
    Ok(Arc::new(store))
}

fn resolve_backend(
    project_root: &Path,
    config: &CacheManifestConfig,
    env_var: &impl Fn(&str) -> Option<String>,
) -> io::Result<Option<ResolvedBackend>> {
    let aws = &config.aws;
    if let Some(bucket) = lookup_env(
        aws.bucket.as_deref(),
        &[DEFAULT_AWS_BUCKET_ENV, DEFAULT_AWS_BUCKET_FALLBACK_ENV],
        env_var,
    ) {
        let region = lookup_env(
            aws.region.as_deref(),
            &[DEFAULT_AWS_REGION_ENV, DEFAULT_AWS_REGION_FALLBACK_ENV],
            env_var,
        );
        let access_key_id = lookup_env(
            aws.access_key_id.as_deref(),
            &[DEFAULT_AWS_ACCESS_KEY_ID_ENV],
            env_var,
        );
        let secret_access_key = lookup_env(
            aws.secret_access_key.as_deref(),
            &[DEFAULT_AWS_SECRET_ACCESS_KEY_ENV],
            env_var,
        );
        if access_key_id.is_some() != secret_access_key.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AWS cache credentials require both access key ID and secret access key to be set",
            ));
        }
        let session_token = lookup_env(
            aws.session_token.as_deref(),
            &[DEFAULT_AWS_SESSION_TOKEN_ENV],
            env_var,
        );
        let mut endpoint_defaults =
            Vec::with_capacity(1 + DEFAULT_AWS_ENDPOINT_FALLBACK_ENVS.len());
        endpoint_defaults.push(DEFAULT_AWS_ENDPOINT_ENV);
        endpoint_defaults.extend_from_slice(DEFAULT_AWS_ENDPOINT_FALLBACK_ENVS);
        let endpoint = lookup_env(aws.endpoint.as_deref(), &endpoint_defaults, env_var);

        let allow_http = match lookup_env(
            aws.allow_http.as_deref(),
            &[DEFAULT_AWS_ALLOW_HTTP_ENV],
            env_var,
        ) {
            Some(raw) => parse_env_bool(&raw)?,
            None => false,
        };

        return Ok(Some(ResolvedBackend::Aws(ResolvedAwsConfig {
            bucket,
            region,
            access_key_id,
            secret_access_key,
            session_token,
            endpoint,
            allow_http,
            max_retries: aws.max_retries,
            retry_timeout: aws.retry_timeout,
            connect_timeout: aws.connect_timeout,
            read_timeout: aws.read_timeout,
        })));
    }

    let Some(raw_dir) = lookup_env(Some(&config.dir_env), &[], env_var) else {
        return Ok(None);
    };
    let path = PathBuf::from(raw_dir);
    let dir = if path.is_absolute() {
        path
    } else {
        project_root.join(path)
    };
    Ok(Some(ResolvedBackend::LocalFs { dir }))
}

fn lookup_env(
    custom: Option<&str>,
    defaults: &[&str],
    env_var: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let read_non_empty = |var| {
        env_var(var)
            .map(|val| val.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    custom.map_or_else(
        || defaults.iter().copied().find_map(read_non_empty),
        read_non_empty,
    )
}

fn parse_env_bool(raw: &str) -> io::Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid boolean value for allow_http env var: {other:?}"),
        )),
    }
}

fn bucket_object_path(prefix: Option<&str>, digest: &[u8; 32]) -> ObjectPath {
    let hex = encode_hex(digest);
    let raw = prefix.map_or_else(
        || format!("v{FORMAT_VERSION}/buckets/{hex}"),
        |p| format!("{p}/v{FORMAT_VERSION}/buckets/{hex}"),
    );
    ObjectPath::from(raw)
}

fn asset_object_path(prefix: Option<&str>, level: i32, asset_hash: &[u8; 32]) -> ObjectPath {
    let hex = encode_hex(asset_hash);
    let raw = prefix.map_or_else(
        || format!("v{FORMAT_VERSION}/assets/zstd-{level}/{hex}"),
        |p| format!("{p}/v{FORMAT_VERSION}/assets/zstd-{level}/{hex}"),
    );
    ObjectPath::from(raw)
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn store_err(err: StoreError) -> io::Error {
    io::Error::other(err)
}

/// Pure-`rustc` [`CryptoProvider`] backed by `graviola` for AWS `SigV4` SHA-256 and HMAC-SHA256.
#[derive(Debug)]
struct GraviolaCryptoProvider;

impl CryptoProvider for GraviolaCryptoProvider {
    fn digest(&self, algorithm: DigestAlgorithm) -> object_store::Result<Box<dyn DigestContext>> {
        match algorithm {
            DigestAlgorithm::Sha256 => Ok(Box::new(GraviolaSha256Context {
                ctx: Some(Sha256::new()),
                out: [0_u8; 32],
            })),
            other => Err(StoreError::NotSupported {
                source: Box::new(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported digest algorithm for AWS cache: {other:?}"),
                )),
            }),
        }
    }

    fn hmac(
        &self,
        algorithm: DigestAlgorithm,
        key: &[u8],
    ) -> object_store::Result<Box<dyn HmacContext>> {
        match algorithm {
            DigestAlgorithm::Sha256 => Ok(Box::new(GraviolaHmacSha256Context {
                ctx: Some(hmac::Hmac::<Sha256>::new(key)),
                out: [0_u8; 32],
            })),
            other => Err(StoreError::NotSupported {
                source: Box::new(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported HMAC algorithm for AWS cache: {other:?}"),
                )),
            }),
        }
    }

    fn sign(
        &self,
        _algorithm: SigningAlgorithm,
        _key: &[u8],
    ) -> object_store::Result<Box<dyn Signer>> {
        Err(StoreError::NotSupported {
            source: Box::new(io::Error::new(
                io::ErrorKind::Unsupported,
                "asymmetric signing is not used by AWS S3 cache",
            )),
        })
    }
}

struct GraviolaSha256Context {
    ctx: Option<<Sha256 as Hash>::Context>,
    out: [u8; 32],
}

impl DigestContext for GraviolaSha256Context {
    fn update(&mut self, data: &[u8]) {
        if let Some(ctx) = self.ctx.as_mut() {
            HashContext::update(ctx, data);
        }
    }

    fn finish(&mut self) -> object_store::Result<&[u8]> {
        if let Some(ctx) = self.ctx.take() {
            let hash = HashContext::finish(ctx);
            self.out.copy_from_slice(hash.as_ref());
        }
        Ok(&self.out)
    }
}

struct GraviolaHmacSha256Context {
    ctx: Option<hmac::Hmac<Sha256>>,
    out: [u8; 32],
}

impl HmacContext for GraviolaHmacSha256Context {
    fn update(&mut self, data: &[u8]) {
        if let Some(ctx) = self.ctx.as_mut() {
            ctx.update(data);
        }
    }

    fn finish(&mut self) -> object_store::Result<&[u8]> {
        if let Some(ctx) = self.ctx.take() {
            let tag = ctx.finish();
            self.out.copy_from_slice(tag.as_ref());
        }
        Ok(&self.out)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        fmt,
        future::Future,
        pin::Pin,
        process,
        sync::{
            Mutex,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
    };

    use bevy_asset::io::{AssetReader, Reader};
    use futures_lite::future::block_on;
    use futures_util::stream::{self, BoxStream};
    use object_store::{
        ClientConfigKey, CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload,
        ObjectMeta, PutMultipartOptions, PutOptions, PutResult,
    };

    use super::*;
    #[cfg(feature = "compression")]
    use crate::format::Compression;
    #[cfg(feature = "encryption")]
    use crate::format::{Encryption, EncryptionKey};
    use crate::{
        format::ExtoConfig,
        manifest::{
            AwsCacheConfig, DEFAULT_AWS_CONNECT_TIMEOUT, DEFAULT_AWS_MAX_RETRIES,
            DEFAULT_AWS_READ_TIMEOUT, DEFAULT_AWS_RETRY_TIMEOUT,
        },
        pack::{ASSET_CACHE_MIN_BYTES, collect_assets, pack_collected_with_cache},
        reader::ExtoAssetReader,
    };

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("bevy_exto_cache_{label}_{}_{id}", process::id()));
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

    fn silent_warn(_msg: &str) {}

    #[derive(Default)]
    struct CacheStats {
        bucket_hits: AtomicUsize,
        bucket_misses: AtomicUsize,
        bucket_stores: AtomicUsize,
        asset_compressed_hits: AtomicUsize,
        asset_incompressible_hits: AtomicUsize,
        asset_misses: AtomicUsize,
        asset_stores: AtomicUsize,
        warnings: Mutex<Vec<String>>,
    }

    struct SpyCache {
        inner: ObjectStoreCache,
        stats: CacheStats,
    }

    impl SpyCache {
        fn new(inner: ObjectStoreCache) -> Self {
            Self {
                inner,
                stats: CacheStats::default(),
            }
        }

        fn reset(&self) {
            self.stats.bucket_hits.store(0, Ordering::SeqCst);
            self.stats.bucket_misses.store(0, Ordering::SeqCst);
            self.stats.bucket_stores.store(0, Ordering::SeqCst);
            self.stats.asset_compressed_hits.store(0, Ordering::SeqCst);
            self.stats
                .asset_incompressible_hits
                .store(0, Ordering::SeqCst);
            self.stats.asset_misses.store(0, Ordering::SeqCst);
            self.stats.asset_stores.store(0, Ordering::SeqCst);
            self.stats.warnings.lock().unwrap().clear();
        }
    }

    impl PackCache for SpyCache {
        fn fetch_bucket(&self, digest: &[u8; 32], dest: &mut File) -> io::Result<bool> {
            let hit = self.inner.fetch_bucket(digest, dest)?;
            if hit {
                self.stats.bucket_hits.fetch_add(1, Ordering::SeqCst);
            } else {
                self.stats.bucket_misses.fetch_add(1, Ordering::SeqCst);
            }
            Ok(hit)
        }

        fn store_bucket(&self, digest: &[u8; 32], src: &Path) -> io::Result<()> {
            self.stats.bucket_stores.fetch_add(1, Ordering::SeqCst);
            self.inner.store_bucket(digest, src)
        }

        fn fetch_asset(
            &self,
            level: i32,
            asset_hash: &[u8; 32],
            dest: &mut File,
        ) -> io::Result<Option<u64>> {
            let res = self.inner.fetch_asset(level, asset_hash, dest)?;
            match res {
                None => {
                    self.stats.asset_misses.fetch_add(1, Ordering::SeqCst);
                }
                Some(0) => {
                    self.stats
                        .asset_incompressible_hits
                        .fetch_add(1, Ordering::SeqCst);
                }
                Some(_) => {
                    self.stats
                        .asset_compressed_hits
                        .fetch_add(1, Ordering::SeqCst);
                }
            }
            Ok(res)
        }

        fn store_asset(
            &self,
            level: i32,
            asset_hash: &[u8; 32],
            compressed_src: Option<&Path>,
        ) -> io::Result<()> {
            self.stats.asset_stores.fetch_add(1, Ordering::SeqCst);
            self.inner.store_asset(level, asset_hash, compressed_src)
        }

        fn warn(&self, message: &str) {
            self.stats.warnings.lock().unwrap().push(message.to_owned());
        }
    }

    struct FailingCache {
        warnings: Mutex<Vec<String>>,
    }

    impl FailingCache {
        fn new() -> Self {
            Self {
                warnings: Mutex::new(Vec::new()),
            }
        }
    }

    impl PackCache for FailingCache {
        fn fetch_bucket(&self, _digest: &[u8; 32], _dest: &mut File) -> io::Result<bool> {
            Err(io::Error::other("simulated bucket fetch outage"))
        }

        fn store_bucket(&self, _digest: &[u8; 32], _src: &Path) -> io::Result<()> {
            Err(io::Error::other("simulated bucket store 403"))
        }

        fn fetch_asset(
            &self,
            _level: i32,
            _asset_hash: &[u8; 32],
            _dest: &mut File,
        ) -> io::Result<Option<u64>> {
            Err(io::Error::other("simulated asset fetch outage"))
        }

        fn store_asset(
            &self,
            _level: i32,
            _asset_hash: &[u8; 32],
            _compressed_src: Option<&Path>,
        ) -> io::Result<()> {
            Err(io::Error::other("simulated asset store 403"))
        }

        fn warn(&self, message: &str) {
            self.warnings.lock().unwrap().push(message.to_owned());
        }
    }

    fn read_asset(reader: &ExtoAssetReader, path: &str) -> Vec<u8> {
        block_on(async {
            let mut out = Vec::new();
            reader
                .read(Path::new(path))
                .await
                .unwrap()
                .read_to_end(&mut out)
                .await
                .unwrap();
            out
        })
    }

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut state = 0x1234_5678_9abc_def0_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                u8::try_from(state & 0xff).unwrap()
            })
            .collect()
    }

    #[test]
    fn resolve_backend_auto_detects_from_env_and_precedence() {
        let (root, abs_cache) = if cfg!(windows) {
            (Path::new(r"C:\workspace\game"), r"D:\var\cache\exto")
        } else {
            (Path::new("/workspace/game"), "/var/cache/exto")
        };
        assert!(root.is_absolute());
        assert!(Path::new(abs_cache).is_absolute());
        let default_cfg = CacheManifestConfig::default();

        // Neither env var set -> disabled silently (no warnings even with ambient AWS creds).
        let ambient_only = HashMap::from([
            ("AWS_ACCESS_KEY_ID", "only-id"),
            ("AWS_ALLOW_HTTP", "maybe"),
        ]);
        assert_eq!(
            resolve_backend(root, &default_cfg, &|var| {
                ambient_only.get(var).map(|v| (*v).to_owned())
            })
            .unwrap(),
            None
        );
        assert!(
            ObjectStoreCache::open_with_env(
                root,
                &default_cfg,
                |_| None,
                |msg| assert!(msg.is_empty(), "unexpected warning: {msg}"),
            )
            .unwrap()
            .is_none()
        );

        // LocalFs: relative -> joined to project_root, absolute -> kept; blank AWS_BUCKET falls through.
        for (raw, expected) in [
            (".exto-cache", root.join(".exto-cache")),
            (abs_cache, PathBuf::from(abs_cache)),
        ] {
            let env = HashMap::from([
                ("AWS_BUCKET", "   "),
                ("AWS_ACCESS_KEY_ID", "only-id"),
                ("EXTO_CACHE_DIR", raw),
            ]);
            let got = resolve_backend(root, &default_cfg, &|var| {
                env.get(var).map(|v| (*v).to_owned())
            })
            .unwrap();
            assert_eq!(got, Some(ResolvedBackend::LocalFs { dir: expected }));
        }

        // AWS takes precedence over LocalFs when both are set, using standard AWS fallback names.
        let env_both = HashMap::from([
            ("EXTO_CACHE_DIR", ".exto-cache"),
            ("AWS_BUCKET_NAME", "game-cache"),
            ("AWS_DEFAULT_REGION", "eu-west-1"),
            ("AWS_ACCESS_KEY_ID", "AKIA_TEST"),
            ("AWS_SECRET_ACCESS_KEY", "SECRET_TEST"),
            ("AWS_SESSION_TOKEN", "TOKEN_TEST"),
            ("AWS_ENDPOINT", "http://localhost:9000"),
            ("AWS_ALLOW_HTTP", "true"),
        ]);
        assert_eq!(
            resolve_backend(root, &default_cfg, &|var| {
                env_both.get(var).map(|v| (*v).to_owned())
            })
            .unwrap(),
            Some(ResolvedBackend::Aws(ResolvedAwsConfig {
                bucket: String::from("game-cache"),
                region: Some(String::from("eu-west-1")),
                access_key_id: Some(String::from("AKIA_TEST")),
                secret_access_key: Some(String::from("SECRET_TEST")),
                session_token: Some(String::from("TOKEN_TEST")),
                endpoint: Some(String::from("http://localhost:9000")),
                allow_http: true,
                max_retries: DEFAULT_AWS_MAX_RETRIES,
                retry_timeout: DEFAULT_AWS_RETRY_TIMEOUT,
                connect_timeout: DEFAULT_AWS_CONNECT_TIMEOUT,
                read_timeout: DEFAULT_AWS_READ_TIMEOUT,
            }))
        );

        // Half-configured credentials and invalid allow_http fail clearly when AWS is active.
        for bad_env in [
            HashMap::from([("AWS_BUCKET", "b"), ("AWS_ACCESS_KEY_ID", "only-id")]),
            HashMap::from([("AWS_BUCKET", "b"), ("AWS_ALLOW_HTTP", "maybe")]),
        ] {
            assert!(
                resolve_backend(root, &default_cfg, &|var| {
                    bad_env.get(var).map(|v| (*v).to_owned())
                })
                .is_err()
            );
        }
    }

    #[test]
    fn resolve_backend_isolates_custom_env_overrides() {
        let root = Path::new("/workspace/game");
        let custom_cfg = CacheManifestConfig {
            prefix: None,
            dir_env: String::from("CUSTOM_DIR"),
            aws: AwsCacheConfig {
                bucket: Some(String::from("CUSTOM_BUCKET")),
                region: Some(String::from("CUSTOM_REGION")),
                access_key_id: Some(String::from("CUSTOM_KEY")),
                secret_access_key: Some(String::from("CUSTOM_SECRET")),
                session_token: Some(String::from("CUSTOM_TOKEN")),
                endpoint: Some(String::from("CUSTOM_ENDPOINT")),
                allow_http: Some(String::from("CUSTOM_HTTP")),
                max_retries: 4,
                retry_timeout: Duration::from_secs(20),
                connect_timeout: Duration::from_secs(3),
                read_timeout: Duration::from_secs(60),
            },
        };
        let ambient_plus_bucket = HashMap::from([
            ("CUSTOM_BUCKET", "isolated-bucket"),
            ("AWS_BUCKET", "ambient-bucket"),
            ("AWS_REGION", "us-east-1"),
            ("AWS_ACCESS_KEY_ID", "AMBIENT_KEY"),
            ("AWS_SECRET_ACCESS_KEY", "AMBIENT_SECRET"),
            ("AWS_SESSION_TOKEN", "AMBIENT_TOKEN"),
            ("AWS_ENDPOINT_URL_S3", "https://ambient.example"),
            ("AWS_ALLOW_HTTP", "true"),
            ("EXTO_CACHE_DIR", ".ambient-cache"),
        ]);
        assert_eq!(
            resolve_backend(root, &custom_cfg, &|var| {
                ambient_plus_bucket.get(var).map(|v| (*v).to_owned())
            })
            .unwrap(),
            Some(ResolvedBackend::Aws(ResolvedAwsConfig {
                bucket: String::from("isolated-bucket"),
                region: None,
                access_key_id: None,
                secret_access_key: None,
                session_token: None,
                endpoint: None,
                allow_http: false,
                max_retries: 4,
                retry_timeout: Duration::from_secs(20),
                connect_timeout: Duration::from_secs(3),
                read_timeout: Duration::from_secs(60),
            }))
        );

        // Without CUSTOM_BUCKET, ambient AWS_BUCKET and EXTO_CACHE_DIR are ignored; CUSTOM_DIR works.
        let custom_local_env = HashMap::from([
            ("AWS_BUCKET", "ambient-bucket"),
            ("EXTO_CACHE_DIR", ".ambient-cache"),
            ("CUSTOM_DIR", "local-cache"),
        ]);
        assert_eq!(
            resolve_backend(root, &custom_cfg, &|var| {
                custom_local_env.get(var).map(|v| (*v).to_owned())
            })
            .unwrap(),
            Some(ResolvedBackend::LocalFs {
                dir: root.join("local-cache"),
            })
        );
    }

    #[test]
    fn graviola_crypto_provider_matches_rfc_vectors_and_builds_s3_store() {
        let provider = GraviolaCryptoProvider;

        // FIPS 180-4 SHA-256("abc").
        let mut digest = provider.digest(DigestAlgorithm::Sha256).unwrap();
        digest.update(b"a");
        digest.update(b"bc");
        let hash: [u8; 32] = digest.finish().unwrap().try_into().unwrap();
        assert_eq!(
            encode_hex(&hash),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // RFC 4231 Test Case 2 HMAC-SHA256("Jefe", "what do ya want for nothing?").
        let mut mac = provider.hmac(DigestAlgorithm::Sha256, b"Jefe").unwrap();
        mac.update(b"what do ya want ");
        mac.update(b"for nothing?");
        let tag: [u8; 32] = mac.finish().unwrap().try_into().unwrap();
        assert_eq!(
            encode_hex(&tag),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Offline AmazonS3Builder construction succeeds with Graviola TLS + CryptoProvider,
        // disabled total timeout, and configured retry/socket timeouts.
        let aws = ResolvedAwsConfig {
            bucket: String::from("test-bucket"),
            region: Some(String::from("us-east-1")),
            access_key_id: Some(String::from("AKIA_TEST")),
            secret_access_key: Some(String::from("SECRET_TEST")),
            session_token: Some(String::from("TOKEN_TEST")),
            endpoint: Some(String::from("http://127.0.0.1:9000")),
            allow_http: true,
            max_retries: 3,
            retry_timeout: Duration::from_secs(25),
            connect_timeout: Duration::from_secs(7),
            read_timeout: Duration::from_secs(45),
        };
        let opts = s3_client_options(&aws);
        assert_eq!(
            opts.get_config_value(&ClientConfigKey::AllowHttp)
                .as_deref(),
            Some("true")
        );
        assert_eq!(opts.get_config_value(&ClientConfigKey::Timeout), None);
        assert_eq!(
            opts.get_config_value(&ClientConfigKey::ConnectTimeout)
                .as_deref(),
            Some("7s")
        );
        assert_eq!(
            opts.get_config_value(&ClientConfigKey::ReadTimeout)
                .as_deref(),
            Some("45s")
        );
        let retry = s3_retry_config(&aws);
        assert_eq!(retry.max_retries, 3);
        assert_eq!(retry.retry_timeout, Duration::from_secs(25));

        let s3 = build_s3_store(&aws);
        assert!(s3.is_ok(), "failed to build S3 store: {:?}", s3.err());
    }

    fn test_config(out: &Path, key_byte: u8) -> ExtoConfig {
        let cfg = ExtoConfig::new(1, "gamedat", out).unwrap();
        #[cfg(feature = "compression")]
        let cfg = cfg.with_compression(Compression::Zstd(3)).unwrap();
        #[cfg(feature = "encryption")]
        let cfg = cfg
            .with_encryption(Encryption::AesGcmSiv(EncryptionKey::from_bytes(
                [key_byte; 32],
            )))
            .unwrap();
        #[cfg(not(feature = "encryption"))]
        let _ = key_byte;
        cfg
    }

    fn open_localfs_spy(root: &Path, prefix: Option<&str>) -> SpyCache {
        let manifest = CacheManifestConfig {
            prefix: prefix.map(str::to_owned),
            dir_env: String::from("TEST_CACHE_DIR"),
            aws: AwsCacheConfig::default(),
        };
        let raw = ObjectStoreCache::open_with_env(
            root,
            &manifest,
            |var| (var == "TEST_CACHE_DIR").then(|| String::from("cache_store")),
            silent_warn,
        )
        .unwrap()
        .expect("localfs cache should open when env var is set");
        SpyCache::new(raw)
    }

    #[test]
    fn localfs_caches_buckets_and_large_assets_across_edits_and_key_rotation() {
        let tmp = TempDir::new("localfs_e2e");
        let assets = tmp.path().join("assets");
        let out_a = tmp.path().join("out_a");
        let out_b = tmp.path().join("out_b");
        fs::create_dir_all(&assets).unwrap();

        let large_len = usize::try_from(ASSET_CACHE_MIN_BYTES).unwrap() + 64 * 1024;
        let big_text = b"bevy_exto_assets_cacheable_block_".repeat(large_len / 33 + 1);
        let big_noise = pseudo_random_bytes(large_len);
        fs::write(assets.join("small.txt"), b"v1-small").unwrap();
        fs::write(assets.join("big_text.bin"), &big_text).unwrap();
        fs::write(assets.join("big_noise.bin"), &big_noise).unwrap();

        let spy = open_localfs_spy(tmp.path(), Some("ci/test"));
        assert!(tmp.path().join("cache_store").is_dir());

        let cfg_a = test_config(&out_a, 0x11);
        let (files, _) = collect_assets(&assets).unwrap();
        let report1 = pack_collected_with_cache(&files, &out_a, &cfg_a, Some(&spy)).unwrap();
        assert_eq!(report1.rebuilt_buckets, vec![0]);
        assert_eq!(spy.stats.bucket_misses.load(Ordering::SeqCst), 1);
        assert_eq!(spy.stats.bucket_stores.load(Ordering::SeqCst), 1);
        #[cfg(feature = "compression")]
        {
            assert_eq!(spy.stats.asset_misses.load(Ordering::SeqCst), 2);
            assert_eq!(spy.stats.asset_stores.load(Ordering::SeqCst), 2);
        }

        // Clean output dir hits Tier-1 bucket cache with zero rebuilds or asset lookups.
        spy.reset();
        let cfg_b = test_config(&out_b, 0x11);
        pack_collected_with_cache(&files, &out_b, &cfg_b, Some(&spy)).unwrap();
        assert_eq!(spy.stats.bucket_hits.load(Ordering::SeqCst), 1);
        assert_eq!(spy.stats.bucket_stores.load(Ordering::SeqCst), 0);
        assert_eq!(spy.stats.asset_misses.load(Ordering::SeqCst), 0);
        assert_eq!(
            fs::read(out_a.join("0.gamedat")).unwrap(),
            fs::read(out_b.join("0.gamedat")).unwrap()
        );
        let reader_b = ExtoAssetReader::open(cfg_b).unwrap();
        assert_eq!(read_asset(&reader_b, "small.txt"), b"v1-small");
        assert_eq!(read_asset(&reader_b, "big_text.bin"), big_text);
        assert_eq!(read_asset(&reader_b, "big_noise.bin"), big_noise);

        // Editing small.txt misses Tier-1, but hits Tier-2 for both large assets.
        spy.reset();
        fs::write(assets.join("small.txt"), b"v2-edited").unwrap();
        let (files_v2, _) = collect_assets(&assets).unwrap();
        pack_collected_with_cache(&files_v2, &out_a, &cfg_a, Some(&spy)).unwrap();
        assert_eq!(spy.stats.bucket_misses.load(Ordering::SeqCst), 1);
        assert_eq!(spy.stats.bucket_stores.load(Ordering::SeqCst), 1);
        #[cfg(feature = "compression")]
        {
            assert_eq!(spy.stats.asset_compressed_hits.load(Ordering::SeqCst), 1);
            assert_eq!(
                spy.stats.asset_incompressible_hits.load(Ordering::SeqCst),
                1
            );
            assert_eq!(spy.stats.asset_misses.load(Ordering::SeqCst), 0);
            assert_eq!(spy.stats.asset_stores.load(Ordering::SeqCst), 0);
        }
        let reader_v2 = ExtoAssetReader::open(cfg_a).unwrap();
        assert_eq!(read_asset(&reader_v2, "small.txt"), b"v2-edited");
        assert_eq!(read_asset(&reader_v2, "big_text.bin"), big_text);
        assert_eq!(read_asset(&reader_v2, "big_noise.bin"), big_noise);

        // Key rotation misses Tier-1 bucket cache, reuses Tier-2 compressed/incompressible entries.
        #[cfg(feature = "encryption")]
        {
            spy.reset();
            let out_rotated = tmp.path().join("out_rotated");
            let cfg_rot = test_config(&out_rotated, 0x22);
            pack_collected_with_cache(&files_v2, &out_rotated, &cfg_rot, Some(&spy)).unwrap();
            assert_eq!(spy.stats.bucket_misses.load(Ordering::SeqCst), 1);
            #[cfg(feature = "compression")]
            {
                assert_eq!(spy.stats.asset_compressed_hits.load(Ordering::SeqCst), 1);
                assert_eq!(
                    spy.stats.asset_incompressible_hits.load(Ordering::SeqCst),
                    1
                );
                assert_eq!(spy.stats.asset_stores.load(Ordering::SeqCst), 0);
            }
            let reader_rot = ExtoAssetReader::open(cfg_rot).unwrap();
            assert_eq!(read_asset(&reader_rot, "small.txt"), b"v2-edited");
            assert_eq!(read_asset(&reader_rot, "big_text.bin"), big_text);
            assert_eq!(read_asset(&reader_rot, "big_noise.bin"), big_noise);
        }
    }

    #[test]
    fn corrupt_cached_bucket_rebuilds_locally() {
        let tmp = TempDir::new("localfs_corrupt");
        let assets = tmp.path().join("assets");
        let out_seed = tmp.path().join("out_seed");
        let out_corrupt = tmp.path().join("out_corrupt");
        fs::create_dir_all(&assets).unwrap();
        fs::write(assets.join("hello.txt"), b"cached payload").unwrap();

        let spy = open_localfs_spy(tmp.path(), Some("ci/test"));
        let (files, _) = collect_assets(&assets).unwrap();
        pack_collected_with_cache(&files, &out_seed, &test_config(&out_seed, 0x11), Some(&spy))
            .unwrap();

        let buckets_cache_dir = tmp
            .path()
            .join(format!("cache_store/ci/test/v{FORMAT_VERSION}/buckets"));
        for entry in fs::read_dir(&buckets_cache_dir).unwrap() {
            fs::write(entry.unwrap().path(), b"TRUNCATED").unwrap();
        }

        spy.reset();
        let cfg_corrupt = test_config(&out_corrupt, 0x11);
        pack_collected_with_cache(&files, &out_corrupt, &cfg_corrupt, Some(&spy)).unwrap();
        assert!(
            spy.stats
                .warnings
                .lock()
                .unwrap()
                .iter()
                .any(|w| w.contains("corrupt cached bucket"))
        );
        let reader = ExtoAssetReader::open(cfg_corrupt).unwrap();
        assert_eq!(read_asset(&reader, "hello.txt"), b"cached payload");
    }

    #[test]
    fn failing_cache_soft_fails_and_packs_locally() {
        let tmp = TempDir::new("soft_fail");
        let assets = tmp.path().join("assets");
        let out = tmp.path().join("out");
        fs::create_dir_all(&assets).unwrap();

        let large_len = usize::try_from(ASSET_CACHE_MIN_BYTES).unwrap() + 1024;
        let big = b"fallback-payload-".repeat(large_len / 17 + 1);
        fs::write(assets.join("big.txt"), &big).unwrap();

        let failing = FailingCache::new();
        let cfg = ExtoConfig::new(2, "gamedat", &out).unwrap();
        let (files, _) = collect_assets(&assets).unwrap();

        pack_collected_with_cache(&files, &out, &cfg, Some(&failing)).unwrap();
        assert!(!failing.warnings.lock().unwrap().is_empty());

        let reader = ExtoAssetReader::open(cfg).unwrap();
        assert_eq!(read_asset(&reader, "big.txt"), big);
    }

    #[derive(Debug, Clone, Copy)]
    enum MockFailureMode {
        GetForbidden,
        GetNotFoundPutGeneric,
    }

    #[derive(Debug)]
    struct CountingFailingStore {
        mode: MockFailureMode,
        get_calls: AtomicUsize,
        put_calls: AtomicUsize,
    }

    impl CountingFailingStore {
        const fn new(mode: MockFailureMode) -> Self {
            Self {
                mode,
                get_calls: AtomicUsize::new(0),
                put_calls: AtomicUsize::new(0),
            }
        }
    }

    impl fmt::Display for CountingFailingStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("CountingFailingStore")
        }
    }

    impl ObjectStore for CountingFailingStore {
        fn put_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _location: &'life1 ObjectPath,
            _payload: PutPayload,
            _opts: PutOptions,
        ) -> Pin<Box<dyn Future<Output = object_store::Result<PutResult>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(StoreError::Generic {
                    store: "mock",
                    source: Box::new(io::Error::other("simulated network timeout")),
                })
            })
        }

        fn put_multipart_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _location: &'life1 ObjectPath,
            _opts: PutMultipartOptions,
        ) -> Pin<
            Box<
                dyn Future<Output = object_store::Result<Box<dyn MultipartUpload>>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(StoreError::Generic {
                    store: "mock",
                    source: Box::new(io::Error::other("simulated multipart outage")),
                })
            })
        }

        fn get_opts<'life0, 'life1, 'async_trait>(
            &'life0 self,
            location: &'life1 ObjectPath,
            _options: GetOptions,
        ) -> Pin<Box<dyn Future<Output = object_store::Result<GetResult>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            let path = location.to_string();
            let mode = self.mode;
            Box::pin(async move {
                match mode {
                    MockFailureMode::GetForbidden => Err(StoreError::PermissionDenied {
                        path,
                        source: Box::new(io::Error::other("simulated 403")),
                    }),
                    MockFailureMode::GetNotFoundPutGeneric => Err(StoreError::NotFound {
                        path,
                        source: Box::new(io::Error::other("simulated 404")),
                    }),
                }
            })
        }

        fn delete_stream(
            &self,
            _locations: BoxStream<'static, object_store::Result<ObjectPath>>,
        ) -> BoxStream<'static, object_store::Result<ObjectPath>> {
            Box::pin(stream::empty())
        }

        fn list(
            &self,
            _prefix: Option<&ObjectPath>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            Box::pin(stream::empty())
        }

        fn list_with_delimiter<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _prefix: Option<&'life1 ObjectPath>,
        ) -> Pin<Box<dyn Future<Output = object_store::Result<ListResult>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async {
                Err(StoreError::NotImplemented {
                    operation: String::from("list_with_delimiter"),
                    implementer: String::from("CountingFailingStore"),
                })
            })
        }

        fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _from: &'life1 ObjectPath,
            _to: &'life2 ObjectPath,
            _options: CopyOptions,
        ) -> Pin<Box<dyn Future<Output = object_store::Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async {
                Err(StoreError::NotImplemented {
                    operation: String::from("copy_opts"),
                    implementer: String::from("CountingFailingStore"),
                })
            })
        }
    }

    #[test]
    fn circuit_breaker_trips_once_on_auth_or_network_error_and_ignores_misses() {
        let tmp = TempDir::new("circuit_breaker");
        let assets = tmp.path().join("assets");
        fs::create_dir_all(&assets).unwrap();

        let large_len = usize::try_from(ASSET_CACHE_MIN_BYTES).unwrap() + 1024;
        let big = b"breaker-test-payload-".repeat(large_len / 21 + 1);
        for i in 0..4 {
            fs::write(assets.join(format!("small_{i}.txt")), format!("v{i}")).unwrap();
        }
        fs::write(assets.join("big_a.bin"), &big).unwrap();
        fs::write(assets.join("big_b.bin"), &big).unwrap();
        let (files, _) = collect_assets(&assets).unwrap();

        // 1) PermissionDenied on the first get trips immediately: 1 store call, 1 warning.
        let out_forbidden = tmp.path().join("out_forbidden");
        let cfg_forbidden = ExtoConfig::new(4, "gamedat", &out_forbidden).unwrap();
        let store_403 = Arc::new(CountingFailingStore::new(MockFailureMode::GetForbidden));
        let spy_403 = SpyCache::new(
            ObjectStoreCache::from_store(store_403.clone(), None, silent_warn).unwrap(),
        );
        pack_collected_with_cache(&files, &out_forbidden, &cfg_forbidden, Some(&spy_403)).unwrap();
        assert_eq!(store_403.get_calls.load(Ordering::SeqCst), 1);
        assert_eq!(store_403.put_calls.load(Ordering::SeqCst), 0);
        let warnings_403 = spy_403.stats.warnings.lock().unwrap().clone();
        assert_eq!(warnings_403.len(), 1);
        assert!(warnings_403[0].contains("disabling cache for remainder of build"));
        let reader = ExtoAssetReader::open(cfg_forbidden).unwrap();
        assert_eq!(read_asset(&reader, "big_a.bin"), big);

        // 2) NotFound misses do not trip; Generic error on the first put trips for remaining buckets.
        let small_assets = tmp.path().join("small_assets");
        fs::create_dir_all(&small_assets).unwrap();
        for i in 0..8 {
            fs::write(small_assets.join(format!("f_{i}.txt")), format!("s{i}")).unwrap();
        }
        let (small_files, _) = collect_assets(&small_assets).unwrap();
        let out_put_err = tmp.path().join("out_put_err");
        let cfg_put_err = ExtoConfig::new(4, "gamedat", &out_put_err).unwrap();
        let store_put_err = Arc::new(CountingFailingStore::new(
            MockFailureMode::GetNotFoundPutGeneric,
        ));
        let spy_put_err = SpyCache::new(
            ObjectStoreCache::from_store(store_put_err.clone(), None, silent_warn).unwrap(),
        );
        pack_collected_with_cache(&small_files, &out_put_err, &cfg_put_err, Some(&spy_put_err))
            .unwrap();
        assert_eq!(store_put_err.get_calls.load(Ordering::SeqCst), 1);
        assert_eq!(store_put_err.put_calls.load(Ordering::SeqCst), 1);
        assert_eq!(spy_put_err.stats.warnings.lock().unwrap().len(), 1);
    }

    #[cfg(feature = "compression")]
    #[test]
    fn corrupt_cached_asset_does_not_trip_circuit_breaker() {
        let tmp = TempDir::new("corrupt_asset_no_trip");
        let assets = tmp.path().join("assets");
        let out = tmp.path().join("out");
        fs::create_dir_all(&assets).unwrap();

        let large_len = usize::try_from(ASSET_CACHE_MIN_BYTES).unwrap() + 1024;
        let big = b"corrupt-asset-recovery-".repeat(large_len / 23 + 1);
        fs::write(assets.join("big.bin"), &big).unwrap();

        let asset_hash = *blake3::hash(&big).as_bytes();
        let cache_dir = tmp.path().join("cache_store");
        fs::create_dir_all(&cache_dir).unwrap();
        let store = Arc::new(LocalFileSystem::new_with_prefix(&cache_dir).unwrap());
        let cache = ObjectStoreCache::from_store(store.clone(), None, silent_warn).unwrap();

        // Seed an invalid tag byte for the large asset.
        let asset_path = asset_object_path(None, 3, &asset_hash);
        cache
            .runtime
            .block_on(store.put(&asset_path, PutPayload::from_static(&[0xff])))
            .unwrap();

        let spy = SpyCache::new(cache);
        let cfg = test_config(&out, 0x33);
        let (files, _) = collect_assets(&assets).unwrap();
        pack_collected_with_cache(&files, &out, &cfg, Some(&spy)).unwrap();

        assert!(!spy.inner.is_disabled());
        assert_eq!(spy.stats.bucket_stores.load(Ordering::SeqCst), 1);
        let healed = spy
            .inner
            .runtime
            .block_on(async { store.get(&asset_path).await.unwrap().bytes().await.unwrap() });
        assert_eq!(healed[0], ASSET_TAG_COMPRESSED);
    }

    #[test]
    fn multipart_upload_preserves_exact_bytes_across_chunk_boundaries() {
        let tmp = TempDir::new("multipart");
        let store = Arc::new(LocalFileSystem::new_with_prefix(tmp.path()).unwrap());
        let cache = ObjectStoreCache::from_store(store, None, silent_warn).unwrap();

        let chunk_size = 64_usize;
        for len in [63_usize, 64, 65, 127, 128, 129] {
            let payload: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let src = tmp.path().join(format!("src_{len}.bin"));
            fs::write(&src, &payload).unwrap();

            // Plain bucket upload (no leading tag).
            let plain_path = ObjectPath::from(format!("multipart/plain_{len}"));
            cache
                .upload_file_stream_with_chunk_size(&plain_path, None, &src, chunk_size)
                .unwrap();
            let got_plain = cache.runtime.block_on(async {
                cache
                    .store
                    .get(&plain_path)
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            });
            assert_eq!(got_plain.as_ref(), payload.as_slice());

            // Tagged compressed asset upload (1-byte tag prefix).
            let tagged_path = ObjectPath::from(format!("multipart/tagged_{len}"));
            cache
                .upload_file_stream_with_chunk_size(
                    &tagged_path,
                    Some(ASSET_TAG_COMPRESSED),
                    &src,
                    chunk_size,
                )
                .unwrap();
            let got_tagged = cache.runtime.block_on(async {
                cache
                    .store
                    .get(&tagged_path)
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            });
            assert_eq!(got_tagged[0], ASSET_TAG_COMPRESSED);
            assert_eq!(&got_tagged[1..], payload.as_slice());
        }
    }
}
