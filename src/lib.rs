#![doc = include_str!("../README.md")]

mod format;
#[cfg(test)]
mod manifest;
mod pack;
mod reader;

use std::{io, path::Path};

use bevy_app::{App, Plugin};
use bevy_asset::{
    AssetApp, AssetPlugin,
    io::{AssetSourceBuilder, AssetSourceId},
};
use log::error;

pub use format::{
    DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, ExtoConfig, bucket_for_path,
};
pub use pack::PackReport;
pub use reader::ExtoAssetReader;

const BAKED_BUCKETS: usize = parse_baked_usize(option_env!("EXTO_BAKED_BUCKETS"), DEFAULT_BUCKETS);
const BAKED_EXTENSION: &str = match option_env!("EXTO_BAKED_EXTENSION") {
    Some(ext) => ext,
    None => DEFAULT_EXTENSION,
};
const BAKED_DIR: &str = match option_env!("EXTO_BAKED_DIR") {
    Some(dir) => dir,
    None => DEFAULT_OUTPUT_DIR,
};

const fn parse_baked_usize(raw: Option<&str>, fallback: usize) -> usize {
    let Some(text) = raw else {
        return fallback;
    };
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return fallback;
    }

    let mut value = 0_usize;
    let mut idx = 0;
    while idx < bytes.len() {
        let digit = bytes[idx].wrapping_sub(b'0');
        if digit > 9 {
            return fallback;
        }
        value = value.saturating_mul(10).saturating_add(digit as usize);
        idx += 1;
    }
    if value == 0 { fallback } else { value }
}

impl Default for ExtoConfig {
    fn default() -> Self {
        Self::from_build()
    }
}

impl ExtoConfig {
    /// Returns the configuration baked at build time from `[package.metadata.bevy_exto_assets]`
    /// (or `[workspace.metadata.bevy_exto_assets]`), falling back to crate defaults.
    #[must_use]
    pub fn from_build() -> Self {
        // `build.rs` already validated these values before emitting `cargo::rustc-env`.
        Self::new(BAKED_BUCKETS, BAKED_EXTENSION, BAKED_DIR).unwrap_or_else(|_| {
            // Unreachable unless the compile-time constants are tampered with externally.
            Self::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR)
                .unwrap_or_else(|_| unreachable!("crate defaults are valid"))
        })
    }
}

/// Packs all files under `assets_dir` into deterministic bucket files under `config.output_dir()`.
///
/// Only buckets whose BLAKE3 content digest differs from the existing bucket header on disk are
/// rewritten. Stale bucket files from a previous larger bucket count or different extension are
/// cleaned up automatically.
///
/// # Errors
///
/// Returns an [`io::Error`] if `assets_dir` cannot be read, any path is non-UTF-8, or writing
/// bucket files fails.
pub fn pack(assets_dir: &Path, config: &ExtoConfig) -> io::Result<PackReport> {
    let (files, _dirs) = pack::collect_assets(assets_dir)?;
    pack::pack_collected(&files, config.output_dir(), config)
}

/// Bevy plugin that replaces the default asset source with [`ExtoAssetReader`].
///
/// Must be added before [`AssetPlugin`] (or `DefaultPlugins`) so the default asset source is
/// overridden before Bevy initializes asset loading.
///
/// [`ExtoAssetPlugin::default()`] automatically uses the configuration baked from `Cargo.toml`
/// at build time so build and runtime settings stay in sync.
///
/// ```rust
/// use bevy_app::App;
/// use bevy_asset::AssetPlugin;
/// use bevy_exto_assets::ExtoAssetPlugin;
///
/// let mut app = App::new();
/// app.add_plugins((ExtoAssetPlugin::default(), AssetPlugin::default()));
/// ```
#[derive(Debug, Default, Clone)]
pub struct ExtoAssetPlugin {
    config: ExtoConfig,
}

impl ExtoAssetPlugin {
    /// Creates a plugin using an explicit [`ExtoConfig`] instead of the build-time defaults.
    #[must_use]
    pub const fn new(config: ExtoConfig) -> Self {
        Self { config }
    }

    /// Returns the configuration used by this plugin.
    #[must_use]
    pub const fn config(&self) -> &ExtoConfig {
        &self.config
    }
}

impl Plugin for ExtoAssetPlugin {
    fn build(&self, app: &mut App) {
        if app.is_plugin_added::<AssetPlugin>() {
            error!(
                "ExtoAssetPlugin must be added before AssetPlugin when replacing the default asset source"
            );
        }

        let reader = ExtoAssetReader::new(self.config.clone());
        let processed = reader.clone();

        app.register_asset_source(
            AssetSourceId::Default,
            AssetSourceBuilder::new(move || Box::new(reader.clone()))
                .with_processed_reader(move || Box::new(processed.clone())),
        );
    }
}
