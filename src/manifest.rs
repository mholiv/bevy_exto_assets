//! `Cargo.toml` metadata parser for `[package.metadata.bevy_exto_assets]` and
//! `[workspace.metadata.bevy_exto_assets]`.

use std::{
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use toml_edit::{Document, Item, Table, TableLike};

use crate::format::{
    Compression, DEFAULT_BUCKETS, DEFAULT_COMPRESSION, DEFAULT_COMPRESSION_LEVEL,
    DEFAULT_ENCRYPTION_KEY_ENV, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, Encryption, EncryptionKey,
    ExtoConfig,
};

const SECTION_NAME: &str = "bevy_exto_assets";

/// Default environment variable name holding the `localfs` cache directory path.
pub const DEFAULT_LOCALFS_CACHE_DIR_ENV: &str = "EXTO_CACHE_DIR";
/// Default maximum number of retry attempts for AWS S3 cache requests.
pub const DEFAULT_AWS_MAX_RETRIES: usize = 2;
/// Default total retry time budget for AWS S3 cache requests.
pub const DEFAULT_AWS_RETRY_TIMEOUT: Duration = Duration::from_secs(15);
/// Default TCP/TLS connect timeout for AWS S3 cache requests.
pub const DEFAULT_AWS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default per-read timeout for AWS S3 cache requests.
pub const DEFAULT_AWS_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Build cache configuration parsed from `[package.metadata.bevy_exto_assets.cache]`
/// (or `[workspace.metadata.bevy_exto_assets.cache]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheManifestConfig {
    /// Optional normalized object key prefix (forward-slash separated, no leading/trailing `/`).
    pub prefix: Option<String>,
    /// Selected cache backend and its environment variable mapping.
    pub backend: CacheBackendConfig,
}

/// Selected build cache backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheBackendConfig {
    /// Local filesystem directory configured via an environment variable.
    LocalFs {
        /// Environment variable name holding the cache directory path.
        dir_env: String,
    },
    /// AWS S3 (or S3-compatible) store configured via environment variables and client settings.
    Aws(AwsCacheConfig),
}

/// AWS S3 cache environment variable mapping and HTTP/retry settings.
///
/// Any `None` env var field uses the standard AWS / `object_store` default environment variable
/// names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsCacheConfig {
    /// Custom env var for S3 bucket name.
    pub bucket: Option<String>,
    /// Custom env var for AWS region.
    pub region: Option<String>,
    /// Custom env var for AWS access key ID.
    pub access_key_id: Option<String>,
    /// Custom env var for AWS secret access key.
    pub secret_access_key: Option<String>,
    /// Custom env var for AWS session token.
    pub session_token: Option<String>,
    /// Custom env var for custom S3 endpoint URL.
    pub endpoint: Option<String>,
    /// Custom env var for allowing plain HTTP endpoints.
    pub allow_http: Option<String>,
    /// Maximum retry attempts per S3 request (`0` disables retries).
    pub max_retries: usize,
    /// Total retry time budget per S3 request.
    pub retry_timeout: Duration,
    /// TCP/TLS connect timeout per S3 request.
    pub connect_timeout: Duration,
    /// Per-read timeout for S3 response headers and streamed chunks.
    pub read_timeout: Duration,
}

impl Default for AwsCacheConfig {
    fn default() -> Self {
        Self {
            bucket: None,
            region: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            endpoint: None,
            allow_http: None,
            max_retries: DEFAULT_AWS_MAX_RETRIES,
            retry_timeout: DEFAULT_AWS_RETRY_TIMEOUT,
            connect_timeout: DEFAULT_AWS_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_AWS_READ_TIMEOUT,
        }
    }
}

/// Source from which `build.rs` resolves the 256-bit AES-256-GCM-SIV encryption key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptionKeySource {
    /// Environment variable name holding a Base64-encoded 256-bit key.
    Env(String),
    /// File path (relative to the manifest directory unless absolute) containing either raw
    /// 32-byte key material or a Base64-encoded 256-bit key.
    File(PathBuf),
}

/// Parsed build configuration extracted from a consuming project's `Cargo.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestConfig {
    /// Shared bucket configuration used at build time and baked into runtime.
    ///
    /// When [`Self::encryption_key`] is `Some`, `build.rs` resolves the key and attaches
    /// [`Encryption::AesGcmSiv`] before packing.
    pub config: ExtoConfig,
    /// Key source to resolve at build time when encryption is enabled.
    pub encryption_key: Option<EncryptionKeySource>,
    /// Whether to embed the resolved encryption key into the compiled binary (`true` by default).
    pub embed_key: bool,
    /// Optional build-time cache configuration (ignored when the `cache` feature is disabled).
    pub cache: Option<CacheManifestConfig>,
}

struct RawManifestFields<'a> {
    buckets: usize,
    extension: &'a str,
    output_dir: PathBuf,
    compression_mode: Option<bool>,
    compression_level: Option<i32>,
    encryption_enabled: bool,
    embed_key: Option<bool>,
    key_sources: Vec<EncryptionKeySource>,
    cache: Option<CacheManifestConfig>,
}

impl Default for RawManifestFields<'_> {
    fn default() -> Self {
        Self {
            buckets: DEFAULT_BUCKETS,
            extension: DEFAULT_EXTENSION,
            output_dir: PathBuf::from(DEFAULT_OUTPUT_DIR),
            compression_mode: None,
            compression_level: None,
            encryption_enabled: false,
            embed_key: None,
            key_sources: Vec::new(),
            cache: None,
        }
    }
}

/// Result of locating the source assets directory for build-time packing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetsDir {
    /// Existing `imported_assets/Default` or `assets` directory to pack.
    Found(PathBuf),
    /// Neither directory exists yet.
    Missing {
        /// Expected `assets` path reported in build warnings.
        default_assets: PathBuf,
        /// Existing `imported_assets` parent to watch for a future `Default` directory.
        imported_root: Option<PathBuf>,
    },
}

/// Resolves Cargo's `<profile>` directory from a build script's `OUT_DIR`.
pub fn find_profile_dir(out_dir: &Path) -> Option<PathBuf> {
    // Handles both legacy (`<profile>/build/<pkg>-<hash>/out`) and newer
    // (`<profile>/build/<pkg>/<hash>/out`) Cargo target layouts.
    out_dir
        .ancestors()
        .find(|ancestor| ancestor.file_name().is_some_and(|name| name == "build"))
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

/// Locates the consuming project root containing `Cargo.toml` from Cargo's profile output
/// directory (`<target_dir>/[<triple>/]<profile>`), falling back to an absolute `BEVY_ASSET_ROOT`.
pub fn find_project_root(profile_dir: &Path, asset_root: Option<&OsStr>) -> Option<PathBuf> {
    profile_dir
        .ancestors()
        .skip(1)
        .take(3)
        .find(|dir| dir.join("Cargo.toml").is_file())
        .map(Path::to_path_buf)
        .or_else(|| {
            asset_root
                .filter(|raw| !raw.is_empty())
                .map(PathBuf::from)
                // A dependency's `build.rs` runs with cwd = its own manifest dir, so relative
                // paths like `.` would falsely match this crate's own `Cargo.toml`.
                .filter(|dir| dir.is_absolute() && dir.join("Cargo.toml").is_file())
        })
}

/// Loads a 256-bit encryption key from an environment variable lookup or key file.
///
/// Key files may contain either 32 raw bytes or a whitespace-trimmed Base64-encoded 256-bit key.
pub fn resolve_encryption_key_with(
    project_root: &Path,
    source: &EncryptionKeySource,
    env_var: impl FnOnce(&str) -> Option<String>,
) -> io::Result<EncryptionKey> {
    match source {
        EncryptionKeySource::Env(var) => {
            let raw = env_var(var).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "encryption is enabled, but environment variable `{var}` is not set (expected a Base64-encoded 256-bit key)"
                    ),
                )
            })?;
            EncryptionKey::from_base64(raw.trim()).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid key in environment variable `{var}`: {err}"),
                )
            })
        }
        EncryptionKeySource::File(path) => {
            let resolved = if path.is_absolute() {
                path.clone()
            } else {
                project_root.join(path)
            };
            let bytes = fs::read(&resolved).map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!(
                        "failed to read encryption_key_file {}: {err}",
                        resolved.display()
                    ),
                )
            })?;
            if let Ok(raw_key) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Ok(EncryptionKey::from_bytes(raw_key));
            }
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "encryption_key_file {} must contain either 32 raw bytes or a Base64-encoded 256-bit key",
                        resolved.display()
                    ),
                )
            })?;
            EncryptionKey::from_base64(text.trim()).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "invalid key in encryption_key_file {}: {err}",
                        resolved.display()
                    ),
                )
            })
        }
    }
}

/// Renders the Rust source for `baked_config.rs` and returns whether `exto_external_key` should
/// be enabled.
pub fn render_baked_config(config: &ExtoConfig, embed_key: bool) -> io::Result<(String, bool)> {
    let dir = config.output_dir().to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "output_dir must be valid UTF-8",
        )
    })?;

    let compression = match config.compression() {
        Compression::None => String::from("Compression::None"),
        Compression::Zstd(level) => format!("Compression::Zstd({level})"),
    };

    let (encryption_key, external_key) = match config.encryption() {
        Encryption::None => (String::from("None"), false),
        Encryption::AesGcmSiv(key) if embed_key => {
            // Write key bytes only into OUT_DIR (never stdout) so build logs never expose secrets.
            let bytes = key
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:#04x}"))
                .collect::<Vec<_>>()
                .join(", ");
            (format!("Some([{bytes}])"), false)
        }
        Encryption::AesGcmSiv(_) => (String::from("None"), true),
    };

    let generated = format!(
        "const BAKED_BUCKETS: usize = {};\n\
         const BAKED_EXTENSION: &str = {:?};\n\
         const BAKED_DIR: &str = {:?};\n\
         const BAKED_COMPRESSION: Compression = {compression};\n\
         const BAKED_ENCRYPTION_KEY: Option<[u8; 32]> = {encryption_key};\n",
        config.buckets(),
        config.extension(),
        dir,
    );

    Ok((generated, external_key))
}

/// Returns `true` if `raw` enables `EXTO_SKIP_PACK` (`"1"`, `"true"`, or `"yes"`,
/// case-insensitive).
#[must_use]
pub fn should_skip_pack(raw: Option<&str>) -> bool {
    raw.is_some_and(|val| {
        matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

/// Resolves the assets directory mirroring Bevy's `BEVY_ASSET_ROOT` and `imported_assets/Default`
/// vs `assets` lookup order.
pub fn resolve_assets_dir(project_root: &Path, asset_root_env: Option<&OsStr>) -> AssetsDir {
    let asset_root = asset_root_env.filter(|v| !v.is_empty()).map_or_else(
        || project_root.to_path_buf(),
        |raw| {
            let path = PathBuf::from(raw);
            if path.is_absolute() {
                path
            } else {
                project_root.join(path)
            }
        },
    );

    let imported_root = asset_root.join("imported_assets");
    let imported = imported_root.join("Default");
    if imported.is_dir() {
        return AssetsDir::Found(imported);
    }

    let default_assets = asset_root.join("assets");
    if default_assets.is_dir() {
        return AssetsDir::Found(default_assets);
    }

    AssetsDir::Missing {
        default_assets,
        imported_root: imported_root.is_dir().then_some(imported_root),
    }
}

/// Parses `bevy_exto_assets` metadata from a `Cargo.toml` string.
///
/// Looks up `[package.metadata.bevy_exto_assets]` or `[workspace.metadata.bevy_exto_assets]`,
/// falling back to defaults when neither section is present.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] or [`io::ErrorKind::InvalidInput`] on invalid TOML,
/// ambiguous configuration (both package and workspace sections set, or multiple encryption key
/// sources), conflicting options, unknown keys, wrong types, disabled Cargo features, or
/// out-of-range values.
pub fn parse_manifest_config(toml_source: &str) -> io::Result<ManifestConfig> {
    let doc = Document::parse(toml_source).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to parse Cargo.toml: {err}"),
        )
    })?;

    let root = doc.as_table();
    let package_section = metadata_section(root, "package")?;
    let workspace_section = metadata_section(root, "workspace")?;

    let section = match (package_section, workspace_section) {
        (Some(_), Some(_)) => {
            return Err(invalid_data(
                "found both [package.metadata.bevy_exto_assets] and [workspace.metadata.bevy_exto_assets]; configure only one",
            ));
        }
        (Some(table), None) | (None, Some(table)) => Some(table),
        (None, None) => None,
    };

    let fields = section.map_or_else(|| Ok(RawManifestFields::default()), parse_section_fields)?;

    let compression = resolve_compression(fields.compression_mode, fields.compression_level)?;
    let encryption_key =
        resolve_encryption_key_source(fields.encryption_enabled, fields.key_sources)?;
    let embed_key = resolve_embed_key(fields.encryption_enabled, fields.embed_key)?;

    let config = ExtoConfig::new(fields.buckets, fields.extension, fields.output_dir)?
        .with_compression(compression)?;
    Ok(ManifestConfig {
        config,
        encryption_key,
        embed_key,
        cache: fields.cache,
    })
}

fn parse_section_fields(table: &dyn TableLike) -> io::Result<RawManifestFields<'_>> {
    let mut fields = RawManifestFields::default();

    for (key, item) in table.iter() {
        match key {
            "buckets" => {
                let raw = item.as_integer().ok_or_else(|| {
                    invalid_data("`buckets` in metadata.bevy_exto_assets must be an integer")
                })?;
                fields.buckets = usize::try_from(raw).map_err(|_| {
                    invalid_data(format!(
                        "`buckets` in metadata.bevy_exto_assets must be a positive integer, got {raw}"
                    ))
                })?;
            }
            "extension" => {
                fields.extension = item.as_str().ok_or_else(|| {
                    invalid_data("`extension` in metadata.bevy_exto_assets must be a string")
                })?;
            }
            "output_dir" => {
                let raw = item.as_str().ok_or_else(|| {
                    invalid_data("`output_dir` in metadata.bevy_exto_assets must be a string")
                })?;
                fields.output_dir = PathBuf::from(raw);
            }
            "compression" => fields.compression_mode = Some(parse_compression_mode(item)?),
            "compression_level" => {
                let raw = item.as_integer().ok_or_else(|| {
                    invalid_data(
                        "`compression_level` in metadata.bevy_exto_assets must be an integer",
                    )
                })?;
                fields.compression_level = Some(i32::try_from(raw).map_err(|_| {
                    invalid_data(format!(
                        "`compression_level` in metadata.bevy_exto_assets is out of i32 range: {raw}"
                    ))
                })?);
            }
            "encryption" => fields.encryption_enabled = parse_encryption_mode(item)?,
            "embed_key" => {
                let raw = item.as_bool().ok_or_else(|| {
                    invalid_data("`embed_key` in metadata.bevy_exto_assets must be a boolean")
                })?;
                fields.embed_key = Some(raw);
            }
            "encryption_key_env" | "encryption_key_file" => {
                fields.key_sources.push(parse_key_source_field(key, item)?);
            }
            "cache" => {
                let cache_table = item.as_table_like().ok_or_else(|| {
                    invalid_data("`cache` in metadata.bevy_exto_assets must be a TOML table")
                })?;
                fields.cache = Some(parse_cache_section(cache_table)?);
            }
            other => {
                return Err(invalid_data(format!(
                    "unknown key {other:?} in metadata.bevy_exto_assets"
                )));
            }
        }
    }

    Ok(fields)
}

fn parse_env_var_name(field: &str, item: &Item) -> io::Result<String> {
    let raw = item.as_str().ok_or_else(|| {
        invalid_data(format!(
            "`{field}` in metadata.bevy_exto_assets must be a string"
        ))
    })?;
    if raw.is_empty() || raw.contains(['=', '\0', '\n', '\r']) {
        return Err(invalid_data(format!(
            "`{field}` in metadata.bevy_exto_assets must be a valid environment variable name"
        )));
    }
    Ok(raw.to_owned())
}

fn parse_non_negative_usize(field: &str, item: &Item) -> io::Result<usize> {
    let raw = item.as_integer().ok_or_else(|| {
        invalid_data(format!(
            "`{field}` in metadata.bevy_exto_assets must be a non-negative integer"
        ))
    })?;
    usize::try_from(raw).map_err(|_| {
        invalid_data(format!(
            "`{field}` in metadata.bevy_exto_assets must be a non-negative integer, got {raw}"
        ))
    })
}

fn parse_positive_secs(field: &str, item: &Item) -> io::Result<Duration> {
    let raw = item.as_integer().ok_or_else(|| {
        invalid_data(format!(
            "`{field}` in metadata.bevy_exto_assets must be a positive integer"
        ))
    })?;
    u64::try_from(raw)
        .ok()
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
        .ok_or_else(|| {
            invalid_data(format!(
                "`{field}` in metadata.bevy_exto_assets must be a positive integer, got {raw}"
            ))
        })
}

fn parse_aws_cache_field(key: &str, item: &Item, aws: &mut AwsCacheConfig) -> io::Result<bool> {
    match key {
        "bucket_env" => aws.bucket = Some(parse_env_var_name("cache.bucket_env", item)?),
        "region_env" => aws.region = Some(parse_env_var_name("cache.region_env", item)?),
        "access_key_id_env" => {
            aws.access_key_id = Some(parse_env_var_name("cache.access_key_id_env", item)?);
        }
        "secret_access_key_env" => {
            aws.secret_access_key = Some(parse_env_var_name("cache.secret_access_key_env", item)?);
        }
        "session_token_env" => {
            aws.session_token = Some(parse_env_var_name("cache.session_token_env", item)?);
        }
        "endpoint_env" => aws.endpoint = Some(parse_env_var_name("cache.endpoint_env", item)?),
        "allow_http_env" => {
            aws.allow_http = Some(parse_env_var_name("cache.allow_http_env", item)?);
        }
        "max_retries" => aws.max_retries = parse_non_negative_usize("cache.max_retries", item)?,
        "retry_timeout_secs" => {
            aws.retry_timeout = parse_positive_secs("cache.retry_timeout_secs", item)?;
        }
        "connect_timeout_secs" => {
            aws.connect_timeout = parse_positive_secs("cache.connect_timeout_secs", item)?;
        }
        "read_timeout_secs" => {
            aws.read_timeout = parse_positive_secs("cache.read_timeout_secs", item)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_cache_section(table: &dyn TableLike) -> io::Result<CacheManifestConfig> {
    let mut backend_kind: Option<&str> = None;
    let mut prefix: Option<String> = None;
    let mut dir_env: Option<String> = None;
    let mut aws = AwsCacheConfig::default();
    let mut has_aws_option = false;

    for (key, item) in table.iter() {
        match key {
            "backend" => {
                let raw = item.as_str().ok_or_else(|| {
                    invalid_data(
                        "`cache.backend` in metadata.bevy_exto_assets must be \"aws\" or \"localfs\"",
                    )
                })?;
                match raw {
                    "aws" | "localfs" => backend_kind = Some(raw),
                    other => {
                        return Err(invalid_data(format!(
                            "`cache.backend` in metadata.bevy_exto_assets must be \"aws\" or \"localfs\", got {other:?}"
                        )));
                    }
                }
            }
            "prefix" => {
                let raw = item.as_str().ok_or_else(|| {
                    invalid_data("`cache.prefix` in metadata.bevy_exto_assets must be a string")
                })?;
                prefix = normalize_cache_prefix(raw)?;
            }
            "dir_env" => dir_env = Some(parse_env_var_name("cache.dir_env", item)?),
            other if parse_aws_cache_field(other, item, &mut aws)? => has_aws_option = true,
            other => {
                return Err(invalid_data(format!(
                    "unknown key {other:?} in metadata.bevy_exto_assets.cache"
                )));
            }
        }
    }

    let backend = match backend_kind {
        Some("localfs") => {
            if has_aws_option {
                return Err(invalid_data(
                    "AWS cache keys in metadata.bevy_exto_assets.cache are only valid when `backend` is \"aws\"",
                ));
            }
            CacheBackendConfig::LocalFs {
                dir_env: dir_env.unwrap_or_else(|| DEFAULT_LOCALFS_CACHE_DIR_ENV.to_owned()),
            }
        }
        Some("aws") => {
            if dir_env.is_some() {
                return Err(invalid_data(
                    "`cache.dir_env` in metadata.bevy_exto_assets.cache is only valid when `backend` is \"localfs\"",
                ));
            }
            CacheBackendConfig::Aws(aws)
        }
        _ => {
            return Err(invalid_data(
                "`cache.backend` in metadata.bevy_exto_assets.cache is required and must be \"aws\" or \"localfs\"",
            ));
        }
    };

    Ok(CacheManifestConfig { prefix, backend })
}

fn normalize_cache_prefix(raw: &str) -> io::Result<Option<String>> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.contains(['\\', '\0', '\n', '\r']) {
        return Err(invalid_data(
            "`cache.prefix` in metadata.bevy_exto_assets must not contain backslashes or control characters",
        ));
    }
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    let segments: Option<Vec<&str>> = trimmed
        .split('/')
        .map(|seg| (!seg.is_empty() && seg != "." && seg != "..").then_some(seg))
        .collect();
    let parts = segments.ok_or_else(|| {
        invalid_data(
            "`cache.prefix` in metadata.bevy_exto_assets must not contain empty, `.`, or `..` path segments",
        )
    })?;
    Ok(Some(parts.join("/")))
}

fn parse_key_source_field(key: &str, item: &Item) -> io::Result<EncryptionKeySource> {
    match key {
        "encryption_key_env" => Ok(EncryptionKeySource::Env(parse_env_var_name(key, item)?)),
        "encryption_key_file" => {
            let raw = item.as_str().ok_or_else(|| {
                invalid_data(format!(
                    "`{key}` in metadata.bevy_exto_assets must be a string"
                ))
            })?;
            if raw.is_empty() || raw.contains(['\0', '\n', '\r']) {
                return Err(invalid_data(
                    "`encryption_key_file` in metadata.bevy_exto_assets must not be empty or contain control characters",
                ));
            }
            Ok(EncryptionKeySource::File(PathBuf::from(raw)))
        }
        _ => Err(invalid_data(format!(
            "unknown key {key:?} in metadata.bevy_exto_assets"
        ))),
    }
}

fn parse_compression_mode(item: &Item) -> io::Result<bool> {
    let text = item.as_str().ok_or_else(|| {
        invalid_data("`compression` in metadata.bevy_exto_assets must be \"zstd\" or \"none\"")
    })?;
    match text {
        "none" => Ok(false),
        "zstd" => Ok(true),
        other => Err(invalid_data(format!(
            "`compression` in metadata.bevy_exto_assets must be \"zstd\" or \"none\", got {other:?}"
        ))),
    }
}

fn parse_encryption_mode(item: &Item) -> io::Result<bool> {
    let text = item.as_str().ok_or_else(|| {
        invalid_data(
            "`encryption` in metadata.bevy_exto_assets must be \"aes-gcm-siv\" or \"none\"",
        )
    })?;
    match text {
        "none" => Ok(false),
        "aes-gcm-siv" => Ok(true),
        other => Err(invalid_data(format!(
            "`encryption` in metadata.bevy_exto_assets must be \"aes-gcm-siv\" or \"none\", got {other:?}"
        ))),
    }
}

fn resolve_compression(mode: Option<bool>, level: Option<i32>) -> io::Result<Compression> {
    match (mode, level) {
        (Some(false), Some(_)) => Err(invalid_data(
            "cannot set `compression_level` when `compression` is \"none\"",
        )),
        (Some(false), None) => Ok(Compression::None),
        (Some(true) | None, Some(lvl)) => Ok(Compression::Zstd(lvl)),
        (Some(true), None) => Ok(Compression::Zstd(DEFAULT_COMPRESSION_LEVEL)),
        (None, None) => Ok(DEFAULT_COMPRESSION),
    }
}

fn resolve_encryption_key_source(
    encryption_enabled: bool,
    mut key_sources: Vec<EncryptionKeySource>,
) -> io::Result<Option<EncryptionKeySource>> {
    if key_sources.len() > 1 {
        return Err(invalid_data(
            "configure at most one of `encryption_key_env` or `encryption_key_file`",
        ));
    }

    if !encryption_enabled {
        if !key_sources.is_empty() {
            return Err(invalid_data(
                "encryption key source set in metadata.bevy_exto_assets, but `encryption` is \"none\"",
            ));
        }
        return Ok(None);
    }

    // Validate that the `encryption` Cargo feature is enabled before resolving the key.
    Encryption::AesGcmSiv(EncryptionKey::from_bytes([0; 32])).validate()?;

    Ok(Some(key_sources.pop().unwrap_or_else(|| {
        EncryptionKeySource::Env(DEFAULT_ENCRYPTION_KEY_ENV.to_owned())
    })))
}

fn resolve_embed_key(encryption_enabled: bool, embed_key: Option<bool>) -> io::Result<bool> {
    if !encryption_enabled && embed_key.is_some() {
        return Err(invalid_data(
            "cannot set `embed_key` in metadata.bevy_exto_assets when `encryption` is \"none\"",
        ));
    }
    Ok(embed_key.unwrap_or(true))
}

fn metadata_section<'a>(root: &'a Table, scope: &str) -> io::Result<Option<&'a dyn TableLike>> {
    let Some(metadata) = root
        .get(scope)
        .and_then(Item::as_table_like)
        .and_then(|table| table.get("metadata"))
        .and_then(Item::as_table_like)
    else {
        return Ok(None);
    };

    let Some(section) = metadata.get(SECTION_NAME) else {
        return Ok(None);
    };

    section.as_table_like().map(Some).ok_or_else(|| {
        invalid_data(format!(
            "[{scope}.metadata.{SECTION_NAME}] must be a TOML table"
        ))
    })
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn defaults_when_metadata_section_absent() {
        let parsed = parse_manifest_config(
            r#"
            [package]
            name = "demo"
            version = "0.1.0"
            "#,
        )
        .unwrap();

        assert_eq!(parsed.config.buckets().get(), DEFAULT_BUCKETS);
        assert_eq!(parsed.config.extension(), DEFAULT_EXTENSION);
        assert_eq!(parsed.config.output_dir(), Path::new(DEFAULT_OUTPUT_DIR));
        assert_eq!(parsed.config.compression(), DEFAULT_COMPRESSION);
        assert!(parsed.encryption_key.is_none());
        assert!(parsed.embed_key);
    }

    #[test]
    fn reads_package_metadata_section() {
        let parsed = parse_manifest_config(
            r#"
            [package]
            name = "demo"

            [package.metadata.bevy_exto_assets]
            buckets = 16
            extension = ".pak"
            output_dir = "packed"
            compression = "none"
            encryption = "none"
            "#,
        )
        .unwrap();

        assert_eq!(parsed.config.buckets().get(), 16);
        assert_eq!(parsed.config.extension(), "pak");
        assert_eq!(parsed.config.output_dir(), Path::new("packed"));
        assert_eq!(parsed.config.compression(), Compression::None);
        assert!(parsed.encryption_key.is_none());
    }

    #[test]
    fn reads_workspace_inline_metadata_section() {
        let parsed = parse_manifest_config(
            r#"
            [workspace]
            members = ["game"]

            [workspace.metadata]
            bevy_exto_assets = { buckets = 4, extension = "dat", compression = "none" }
            "#,
        )
        .unwrap();

        assert_eq!(parsed.config.buckets().get(), 4);
        assert_eq!(parsed.config.extension(), "dat");
        assert_eq!(parsed.config.output_dir(), Path::new(DEFAULT_OUTPUT_DIR));
        assert_eq!(parsed.config.compression(), Compression::None);
    }

    #[cfg(feature = "compression")]
    #[test]
    fn reads_compression_settings() {
        let explicit = parse_manifest_config(
            r#"
            [package.metadata.bevy_exto_assets]
            compression = "zstd"
            compression_level = 9
            "#,
        )
        .unwrap();
        assert_eq!(explicit.config.compression(), Compression::Zstd(9));

        let level_only = parse_manifest_config(
            r"
            [package.metadata.bevy_exto_assets]
            compression_level = -2
            ",
        )
        .unwrap();
        assert_eq!(level_only.config.compression(), Compression::Zstd(-2));

        let zero_normalizes = parse_manifest_config(
            r#"
            [package.metadata.bevy_exto_assets]
            compression = "zstd"
            compression_level = 0
            "#,
        )
        .unwrap();
        assert_eq!(
            zero_normalizes.config.compression(),
            Compression::Zstd(DEFAULT_COMPRESSION_LEVEL)
        );
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn reads_encryption_key_sources() {
        let default_env = parse_manifest_config(
            r#"
            [package.metadata.bevy_exto_assets]
            encryption = "aes-gcm-siv"
            "#,
        )
        .unwrap();
        assert_eq!(
            default_env.encryption_key,
            Some(EncryptionKeySource::Env(
                DEFAULT_ENCRYPTION_KEY_ENV.to_owned()
            ))
        );
        assert!(default_env.embed_key);

        let custom_env = parse_manifest_config(
            r#"
            [package.metadata.bevy_exto_assets]
            encryption = "aes-gcm-siv"
            encryption_key_env = "MY_GAME_KEY"
            embed_key = false
            "#,
        )
        .unwrap();
        assert_eq!(
            custom_env.encryption_key,
            Some(EncryptionKeySource::Env("MY_GAME_KEY".to_owned()))
        );
        assert!(!custom_env.embed_key);

        let file_key = parse_manifest_config(
            r#"
            [package.metadata.bevy_exto_assets]
            encryption = "aes-gcm-siv"
            encryption_key_file = "secrets/asset.key"
            "#,
        )
        .unwrap();
        assert_eq!(
            file_key.encryption_key,
            Some(EncryptionKeySource::File(PathBuf::from(
                "secrets/asset.key"
            )))
        );
    }

    #[test]
    fn rejects_invalid_and_ambiguous_configs() {
        let cases = [
            // Both package and workspace configured
            r"
            [package.metadata.bevy_exto_assets]
            buckets = 4
            [workspace.metadata.bevy_exto_assets]
            buckets = 8
            ",
            // Typo key
            r#"
            [package.metadata.bevy_exto_assets]
            extention = "pak"
            "#,
            // Zero buckets
            r"
            [package.metadata.bevy_exto_assets]
            buckets = 0
            ",
            // Negative buckets
            r"
            [package.metadata.bevy_exto_assets]
            buckets = -2
            ",
            // Wrong type
            r#"
            [package.metadata.bevy_exto_assets]
            buckets = "8"
            "#,
            // Invalid extension
            r#"
            [package.metadata.bevy_exto_assets]
            extension = "../bad"
            "#,
            // Unsupported assets_dir key (asset root follows Bevy's BEVY_ASSET_ROOT / defaults)
            r#"
            [package.metadata.bevy_exto_assets]
            assets_dir = "my_assets"
            "#,
            // Booleans rejected for compression and encryption
            r"
            [package.metadata.bevy_exto_assets]
            compression = true
            ",
            r"
            [package.metadata.bevy_exto_assets]
            compression = false
            ",
            r"
            [package.metadata.bevy_exto_assets]
            encryption = true
            ",
            r"
            [package.metadata.bevy_exto_assets]
            encryption = false
            ",
            // Unknown compression codec
            r#"
            [package.metadata.bevy_exto_assets]
            compression = "lz4"
            "#,
            // Level set with compression disabled
            r#"
            [package.metadata.bevy_exto_assets]
            compression = "none"
            compression_level = 3
            "#,
            // Out-of-range compression level
            r#"
            [package.metadata.bevy_exto_assets]
            compression = "zstd"
            compression_level = 99
            "#,
            // Unknown encryption algorithm
            r#"
            [package.metadata.bevy_exto_assets]
            encryption = "chacha20"
            "#,
            // Inline keys are disallowed in Cargo.toml
            r#"
            [package.metadata.bevy_exto_assets]
            encryption = "aes-gcm-siv"
            encryption_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
            "#,
            // Key source set when encryption disabled
            r#"
            [package.metadata.bevy_exto_assets]
            encryption_key_env = "EXTO_ENCRYPTION_KEY"
            "#,
            // Multiple key sources set simultaneously
            r#"
            [package.metadata.bevy_exto_assets]
            encryption = "aes-gcm-siv"
            encryption_key_env = "EXTO_ENCRYPTION_KEY"
            encryption_key_file = "secrets/asset.key"
            "#,
            // embed_key set when encryption is disabled
            r"
            [package.metadata.bevy_exto_assets]
            embed_key = false
            ",
            // Non-boolean embed_key
            r#"
            [package.metadata.bevy_exto_assets]
            encryption = "aes-gcm-siv"
            embed_key = "false"
            "#,
        ];

        for toml in cases {
            assert!(
                parse_manifest_config(toml).is_err(),
                "expected error for:\n{toml}"
            );
        }
    }

    #[test]
    fn rejects_invalid_cache_configs() {
        let cases = [
            // Cache must be a table
            r#"
            [package.metadata.bevy_exto_assets]
            cache = "aws"
            "#,
            // Cache backend is required and only supports "aws" or "localfs"
            r#"
            [package.metadata.bevy_exto_assets.cache]
            prefix = "ci"
            "#,
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "auto"
            "#,
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "gcs"
            "#,
            // Cross-backend keys rejected (including AWS defaults under localfs)
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"localfs\"\nbucket_env = \"MY_BUCKET\"",
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"localfs\"\nmax_retries = 2",
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"localfs\"\nread_timeout_secs = 30",
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"aws\"\ndir_env = \"MY_CACHE_DIR\"",
            // Invalid AWS retry/timeout bounds and types
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"aws\"\nmax_retries = -1",
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"aws\"\nmax_retries = \"2\"",
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"aws\"\nretry_timeout_secs = 0",
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"aws\"\nconnect_timeout_secs = 0",
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"aws\"\nread_timeout_secs = -5",
            "[package.metadata.bevy_exto_assets.cache]\nbackend = \"aws\"\nread_timeout_secs = \"30\"",
            // Unknown cache key
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "aws"
            unknown_key = "x"
            "#,
            // Invalid cache env var name
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "aws"
            bucket_env = "BAD=NAME"
            "#,
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "localfs"
            dir_env = ""
            "#,
            // Unsafe cache prefixes
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "localfs"
            prefix = "../escape"
            "#,
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "localfs"
            prefix = "a//b"
            "#,
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "localfs"
            prefix = "a\\b"
            "#,
        ];

        for toml in cases {
            assert!(
                parse_manifest_config(toml).is_err(),
                "expected error for:\n{toml}"
            );
        }
    }

    #[test]
    fn reads_cache_localfs_and_aws_settings() {
        let local_default = parse_manifest_config(
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "localfs"
            "#,
        )
        .unwrap();
        assert_eq!(
            local_default.cache,
            Some(CacheManifestConfig {
                prefix: None,
                backend: CacheBackendConfig::LocalFs {
                    dir_env: DEFAULT_LOCALFS_CACHE_DIR_ENV.to_owned(),
                },
            })
        );

        let local_custom = parse_manifest_config(
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "localfs"
            dir_env = "MY_GAME_CACHE"
            prefix = "/team/game/"
            "#,
        )
        .unwrap();
        assert_eq!(
            local_custom.cache,
            Some(CacheManifestConfig {
                prefix: Some(String::from("team/game")),
                backend: CacheBackendConfig::LocalFs {
                    dir_env: String::from("MY_GAME_CACHE"),
                },
            })
        );

        let aws_default = parse_manifest_config(
            r#"
            [workspace.metadata.bevy_exto_assets]
            cache = { backend = "aws", prefix = "" }
            "#,
        )
        .unwrap();
        assert_eq!(
            aws_default.cache,
            Some(CacheManifestConfig {
                prefix: None,
                backend: CacheBackendConfig::Aws(AwsCacheConfig::default()),
            })
        );

        let aws_custom = parse_manifest_config(
            r#"
            [package.metadata.bevy_exto_assets.cache]
            backend = "aws"
            prefix = "exto/ci"
            bucket_env = "GAME_S3_BUCKET"
            region_env = "GAME_S3_REGION"
            access_key_id_env = "GAME_S3_KEY"
            secret_access_key_env = "GAME_S3_SECRET"
            session_token_env = "GAME_S3_TOKEN"
            endpoint_env = "GAME_S3_ENDPOINT"
            allow_http_env = "GAME_S3_HTTP"
            max_retries = 0
            retry_timeout_secs = 45
            connect_timeout_secs = 10
            read_timeout_secs = 120
            "#,
        )
        .unwrap();
        assert_eq!(
            aws_custom.cache,
            Some(CacheManifestConfig {
                prefix: Some(String::from("exto/ci")),
                backend: CacheBackendConfig::Aws(AwsCacheConfig {
                    bucket: Some(String::from("GAME_S3_BUCKET")),
                    region: Some(String::from("GAME_S3_REGION")),
                    access_key_id: Some(String::from("GAME_S3_KEY")),
                    secret_access_key: Some(String::from("GAME_S3_SECRET")),
                    session_token: Some(String::from("GAME_S3_TOKEN")),
                    endpoint: Some(String::from("GAME_S3_ENDPOINT")),
                    allow_http: Some(String::from("GAME_S3_HTTP")),
                    max_retries: 0,
                    retry_timeout: Duration::from_secs(45),
                    connect_timeout: Duration::from_secs(10),
                    read_timeout: Duration::from_secs(120),
                }),
            })
        );
    }

    #[test]
    fn find_project_root_handles_custom_targets_and_asset_root_fallback() {
        let base =
            std::env::temp_dir().join(format!("bevy_exto_assets_find_root_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        let repo = base.join("repo");
        let member = repo.join("crates/game");
        let no_manifest = base.join("empty");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::create_dir_all(&no_manifest).unwrap();
        std::fs::write(
            repo.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/game\"]\n",
        )
        .unwrap();
        std::fs::write(member.join("Cargo.toml"), "[package]\nname = \"game\"\n").unwrap();

        // Standard, profile-named-target, custom in-repo target dir, cross-compile, nested, and `.` target dir.
        for profile_dir in [
            repo.join("target/debug"),
            repo.join("target/target"),
            repo.join("target-win/debug"),
            repo.join("target/x86_64-pc-windows-gnu/release"),
            repo.join("target-win/x86_64-pc-windows-gnu/release"),
            repo.join("target/rust-analyzer/debug"),
            repo.join("debug"),
        ] {
            assert_eq!(
                find_project_root(&profile_dir, None),
                Some(repo.clone()),
                "failed for {}",
                profile_dir.display()
            );
        }

        // Workspace root from profile_dir takes precedence over a member BEVY_ASSET_ROOT.
        assert_eq!(
            find_project_root(&repo.join("target/debug"), Some(member.as_os_str())),
            Some(repo.clone())
        );

        // External target dir falls back only to a non-empty absolute BEVY_ASSET_ROOT with Cargo.toml.
        let shared_cache = base.join("cache/target/debug");
        assert_eq!(find_project_root(&shared_cache, None), None);
        assert_eq!(find_project_root(&shared_cache, Some(OsStr::new(""))), None);
        assert_eq!(
            find_project_root(&shared_cache, Some(OsStr::new("."))),
            None
        );
        assert_eq!(
            find_project_root(&shared_cache, Some(no_manifest.as_os_str())),
            None
        );
        assert_eq!(
            find_project_root(&shared_cache, Some(repo.as_os_str())),
            Some(repo)
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn find_profile_dir_handles_legacy_and_new_cargo_layouts() {
        assert_eq!(
            find_profile_dir(Path::new("/repo/target/debug/build/pkg-1234/out")),
            Some(PathBuf::from("/repo/target/debug"))
        );
        assert_eq!(
            find_profile_dir(Path::new(
                "/repo/target/x86_64-unknown-linux-gnu/release/build/pkg/abcd/out"
            )),
            Some(PathBuf::from(
                "/repo/target/x86_64-unknown-linux-gnu/release"
            ))
        );
        assert_eq!(find_profile_dir(Path::new("/repo/target/debug")), None);
    }

    #[test]
    fn resolve_encryption_key_supports_env_raw_and_crlf_base64_files() {
        let base = std::env::temp_dir().join(format!(
            "bevy_exto_assets_resolve_key_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let expected: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

        // Env var trims surrounding whitespace/newlines and rejects missing vars.
        let from_env = resolve_encryption_key_with(
            &base,
            &EncryptionKeySource::Env(String::from("GAME_KEY")),
            |var| (var == "GAME_KEY").then(|| format!("  {b64}\r\n")),
        )
        .unwrap();
        assert_eq!(from_env.as_bytes(), &expected);
        let missing_err = resolve_encryption_key_with(
            &base,
            &EncryptionKeySource::Env(String::from("MISSING_KEY")),
            |_| None,
        )
        .unwrap_err();
        assert_eq!(missing_err.kind(), io::ErrorKind::NotFound);

        // Raw 32-byte key file (including non-UTF-8 bytes) loads directly.
        let raw_bytes = [0xff_u8; 32];
        fs::write(base.join("raw.key"), raw_bytes).unwrap();
        let from_raw = resolve_encryption_key_with(
            &base,
            &EncryptionKeySource::File(PathBuf::from("raw.key")),
            |_| None,
        )
        .unwrap();
        assert_eq!(from_raw.as_bytes(), &raw_bytes);

        // Base64 key file trims `\r\n`; invalid binary lengths fail with InvalidInput.
        fs::write(base.join("b64.key"), format!("{b64}\r\n")).unwrap();
        let from_b64 = resolve_encryption_key_with(
            &base,
            &EncryptionKeySource::File(PathBuf::from("b64.key")),
            |_| None,
        )
        .unwrap();
        assert_eq!(from_b64.as_bytes(), &expected);

        fs::write(base.join("bad.key"), [0xff_u8; 16]).unwrap();
        let bad_err = resolve_encryption_key_with(
            &base,
            &EncryptionKeySource::File(PathBuf::from("bad.key")),
            |_| None,
        )
        .unwrap_err();
        assert_eq!(bad_err.kind(), io::ErrorKind::InvalidInput);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn render_baked_config_emits_embedded_and_external_key_modes() {
        let plain_cfg = ExtoConfig::new(4, "pak", "out")
            .unwrap()
            .with_compression(Compression::None)
            .unwrap();
        let (plain_src, plain_external) = render_baked_config(&plain_cfg, true).unwrap();
        assert!(!plain_external);
        assert!(plain_src.contains("const BAKED_BUCKETS: usize = 4;"));
        assert!(plain_src.contains("const BAKED_EXTENSION: &str = \"pak\";"));
        assert!(plain_src.contains("const BAKED_DIR: &str = \"out\";"));
        assert!(plain_src.contains("const BAKED_COMPRESSION: Compression = Compression::None;"));
        assert!(plain_src.contains("const BAKED_ENCRYPTION_KEY: Option<[u8; 32]> = None;"));

        #[cfg(feature = "encryption")]
        {
            let key = EncryptionKey::from_bytes([0xab; 32]);
            let enc_cfg = plain_cfg
                .with_encryption(Encryption::AesGcmSiv(key))
                .unwrap();

            let (embedded_src, embedded_external) = render_baked_config(&enc_cfg, true).unwrap();
            assert!(!embedded_external);
            assert!(embedded_src.contains("Some([0xab, 0xab,"));

            let (ext_src, ext_external) = render_baked_config(&enc_cfg, false).unwrap();
            assert!(ext_external);
            assert!(ext_src.contains("const BAKED_ENCRYPTION_KEY: Option<[u8; 32]> = None;"));
            assert!(!ext_src.contains("0xab"));
        }
    }

    #[test]
    fn resolve_assets_dir_prefers_imported_default_over_assets_and_reports_missing() {
        let base = std::env::temp_dir().join(format!(
            "bevy_exto_assets_resolve_assets_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // Missing both directories reports Missing with no imported_root.
        assert_eq!(
            resolve_assets_dir(&base, None),
            AssetsDir::Missing {
                default_assets: base.join("assets"),
                imported_root: None,
            }
        );

        // Existing `imported_assets` without `Default` reports it as watchable.
        let imported_root = base.join("imported_assets");
        fs::create_dir_all(&imported_root).unwrap();
        assert_eq!(
            resolve_assets_dir(&base, None),
            AssetsDir::Missing {
                default_assets: base.join("assets"),
                imported_root: Some(imported_root.clone()),
            }
        );

        // `assets` is picked when `imported_assets/Default` does not exist.
        let assets = base.join("assets");
        fs::create_dir_all(&assets).unwrap();
        assert_eq!(resolve_assets_dir(&base, None), AssetsDir::Found(assets));

        // `imported_assets/Default` takes precedence over `assets`.
        let imported_default = imported_root.join("Default");
        fs::create_dir_all(&imported_default).unwrap();
        assert_eq!(
            resolve_assets_dir(&base, None),
            AssetsDir::Found(imported_default)
        );

        // Relative BEVY_ASSET_ROOT resolves under project_root.
        let sub_assets = base.join("sub/assets");
        fs::create_dir_all(&sub_assets).unwrap();
        assert_eq!(
            resolve_assets_dir(&base, Some(OsStr::new("sub"))),
            AssetsDir::Found(sub_assets)
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn should_skip_pack_parses_truthy_values() {
        for truthy in ["1", "true", "TRUE", " yes ", "Yes"] {
            assert!(
                should_skip_pack(Some(truthy)),
                "expected true for {truthy:?}"
            );
        }
        for falsy in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("no"),
            Some("2"),
        ] {
            assert!(!should_skip_pack(falsy), "expected false for {falsy:?}");
        }
    }
}
