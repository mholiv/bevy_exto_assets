//! `Cargo.toml` metadata parser for `[package.metadata.bevy_exto_assets]` and
//! `[workspace.metadata.bevy_exto_assets]`.

use std::{io, path::PathBuf};

use toml_edit::{Document, Item, Table, TableLike};

use crate::format::{DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, ExtoConfig};

const SECTION_NAME: &str = "bevy_exto_assets";

/// Parsed build configuration extracted from a consuming project's `Cargo.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestConfig {
    /// Shared bucket configuration used at build time and baked into runtime.
    pub config: ExtoConfig,
    /// Optional explicit source assets directory (relative to the manifest directory unless absolute).
    pub assets_dir: Option<PathBuf>,
}

/// Parses `bevy_exto_assets` metadata from a `Cargo.toml` string.
///
/// Looks up `[package.metadata.bevy_exto_assets]` or `[workspace.metadata.bevy_exto_assets]`,
/// falling back to defaults when neither section is present.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] or [`io::ErrorKind::InvalidInput`] on invalid TOML,
/// ambiguous configuration (both package and workspace sections set), unknown keys, wrong types,
/// or out-of-range values.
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "found both [package.metadata.bevy_exto_assets] and [workspace.metadata.bevy_exto_assets]; configure only one",
            ));
        }
        (Some(table), None) | (None, Some(table)) => Some(table),
        (None, None) => None,
    };

    let mut buckets = DEFAULT_BUCKETS;
    let mut extension = DEFAULT_EXTENSION;
    let mut output_dir = PathBuf::from(DEFAULT_OUTPUT_DIR);
    let mut assets_dir = None;

    if let Some(table) = section {
        for (key, item) in table.iter() {
            match key {
                "buckets" => {
                    let raw = item.as_integer().ok_or_else(|| {
                        invalid_data("`buckets` in metadata.bevy_exto_assets must be an integer")
                    })?;
                    buckets = usize::try_from(raw).map_err(|_| {
                        invalid_data(format!(
                            "`buckets` in metadata.bevy_exto_assets must be a positive integer, got {raw}"
                        ))
                    })?;
                }
                "extension" => {
                    extension = item.as_str().ok_or_else(|| {
                        invalid_data("`extension` in metadata.bevy_exto_assets must be a string")
                    })?;
                }
                "output_dir" => {
                    let raw = item.as_str().ok_or_else(|| {
                        invalid_data("`output_dir` in metadata.bevy_exto_assets must be a string")
                    })?;
                    output_dir = PathBuf::from(raw);
                }
                "assets_dir" => {
                    let raw = item.as_str().ok_or_else(|| {
                        invalid_data("`assets_dir` in metadata.bevy_exto_assets must be a string")
                    })?;
                    if raw.is_empty() {
                        return Err(invalid_data(
                            "`assets_dir` in metadata.bevy_exto_assets must not be empty",
                        ));
                    }
                    assets_dir = Some(PathBuf::from(raw));
                }
                other => {
                    return Err(invalid_data(format!(
                        "unknown key {other:?} in metadata.bevy_exto_assets"
                    )));
                }
            }
        }
    }

    let config = ExtoConfig::new(buckets, extension, output_dir)?;
    Ok(ManifestConfig { config, assets_dir })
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
        assert!(parsed.assets_dir.is_none());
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
            assets_dir = "my_assets"
            "#,
        )
        .unwrap();

        assert_eq!(parsed.config.buckets().get(), 16);
        assert_eq!(parsed.config.extension(), "pak");
        assert_eq!(parsed.config.output_dir(), Path::new("packed"));
        assert_eq!(parsed.assets_dir.as_deref(), Some(Path::new("my_assets")));
    }

    #[test]
    fn reads_workspace_inline_metadata_section() {
        let parsed = parse_manifest_config(
            r#"
            [workspace]
            members = ["game"]

            [workspace.metadata]
            bevy_exto_assets = { buckets = 4, extension = "dat" }
            "#,
        )
        .unwrap();

        assert_eq!(parsed.config.buckets().get(), 4);
        assert_eq!(parsed.config.extension(), "dat");
        assert_eq!(parsed.config.output_dir(), Path::new(DEFAULT_OUTPUT_DIR));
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
            // Empty assets_dir
            r#"
            [package.metadata.bevy_exto_assets]
            assets_dir = ""
            "#,
        ];

        for toml in cases {
            assert!(
                parse_manifest_config(toml).is_err(),
                "expected error for:\n{toml}"
            );
        }
    }
}
