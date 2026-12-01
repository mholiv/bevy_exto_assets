//! `Cargo.toml` metadata parser for `[package.metadata.bevy_exto_assets]` and
//! `[workspace.metadata.bevy_exto_assets]`.

use std::{
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
};

use toml_edit::{Document, Item, Table, TableLike};

use crate::format::{
    Compression, DEFAULT_BUCKETS, DEFAULT_COMPRESSION, DEFAULT_COMPRESSION_LEVEL,
    DEFAULT_ENCRYPTION_KEY_ENV, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, Encryption, EncryptionKey,
    ExtoConfig,
};

const SECTION_NAME: &str = "bevy_exto_assets";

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
        }
    }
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
            other => {
                return Err(invalid_data(format!(
                    "unknown key {other:?} in metadata.bevy_exto_assets"
                )));
            }
        }
    }

    Ok(fields)
}

fn parse_key_source_field(key: &str, item: &Item) -> io::Result<EncryptionKeySource> {
    let raw = item.as_str().ok_or_else(|| {
        invalid_data(format!(
            "`{key}` in metadata.bevy_exto_assets must be a string"
        ))
    })?;
    match key {
        "encryption_key_env" => {
            if raw.is_empty() || raw.contains(['=', '\0', '\n', '\r']) {
                return Err(invalid_data(
                    "`encryption_key_env` in metadata.bevy_exto_assets must be a valid environment variable name",
                ));
            }
            Ok(EncryptionKeySource::Env(raw.to_owned()))
        }
        "encryption_key_file" => {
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
}
