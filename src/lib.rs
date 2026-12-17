#![cfg_attr(
    any(not(doctest), feature = "encryption"),
    doc = include_str!("../README.md")
)]

#[cfg(all(test, feature = "cache"))]
mod cache;
mod codec;
mod format;
#[cfg(test)]
mod manifest;
mod pack;
mod reader;

use std::{
    io,
    path::{Path, PathBuf},
};

use bevy_app::{App, Plugin};
use bevy_asset::{
    AssetApp, AssetPlugin,
    io::{AssetSourceBuilder, AssetSourceId},
};
use log::error;

pub use format::{
    Compression, DEFAULT_BUCKETS, DEFAULT_COMPRESSION, DEFAULT_COMPRESSION_LEVEL,
    DEFAULT_ENCRYPTION_KEY_ENV, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, Encryption, EncryptionKey,
    ExtoConfig, MAX_COMPRESSION_LEVEL, MIN_COMPRESSION_LEVEL, bucket_for_path,
};
pub use pack::PackReport;
pub use reader::ExtoAssetReader;

include!(concat!(env!("OUT_DIR"), "/baked_config.rs"));

impl Default for ExtoConfig {
    fn default() -> Self {
        Self::from_build()
    }
}

impl ExtoConfig {
    /// Returns the configuration baked at build time from `[package.metadata.bevy_exto_assets]`
    /// (or `[workspace.metadata.bevy_exto_assets]`, or `EXTO_MANIFEST`), falling back to crate
    /// defaults.
    ///
    /// When encryption is enabled with `embed_key = false`, [`Self::encryption`] is
    /// [`Encryption::None`] until a runtime key is attached via [`Self::with_encryption`] or
    /// `ExtoAssetPlugin::with_encryption_key`.
    #[must_use]
    pub fn from_build() -> Self {
        // `build.rs` already validated these values before emitting baked config.
        let encryption = BAKED_ENCRYPTION_KEY
            .map(EncryptionKey::from_bytes)
            .map_or(Encryption::None, Encryption::AesGcmSiv);

        Self::new(BAKED_BUCKETS, BAKED_EXTENSION, BAKED_DIR)
            .and_then(|cfg| cfg.with_compression(BAKED_COMPRESSION))
            .and_then(|cfg| cfg.with_encryption(encryption))
            .unwrap_or_else(|_| {
                // Unreachable unless compile-time constants are tampered with externally.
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
/// Returns an [`io::Error`] if `assets_dir` cannot be read, contains a directory symlink cycle,
/// any path is non-UTF-8, two files normalize to the same asset path, compression or encryption
/// fails, or writing bucket files fails.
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
/// at build time so build and runtime settings stay in sync. When `embed_key = false` is set in
/// `Cargo.toml`, [`Default`] is disabled at compile time and you must construct the plugin with
/// `ExtoAssetPlugin::with_encryption_key` (or [`ExtoAssetPlugin::new`]).
///
/// ```rust
/// use bevy_app::App;
/// use bevy_asset::AssetPlugin;
/// use bevy_exto_assets::ExtoAssetPlugin;
///
/// let mut app = App::new();
/// app.add_plugins((ExtoAssetPlugin::default(), AssetPlugin::default()));
/// ```
#[derive(Debug, Clone)]
#[cfg_attr(not(exto_external_key), derive(Default))]
pub struct ExtoAssetPlugin {
    config: ExtoConfig,
}

impl ExtoAssetPlugin {
    /// Creates a plugin using an explicit [`ExtoConfig`] instead of the build-time defaults.
    #[must_use]
    pub const fn new(config: ExtoConfig) -> Self {
        Self { config }
    }

    /// Creates a plugin using the settings baked at build time from `Cargo.toml` together with a
    /// runtime [`EncryptionKey`].
    ///
    /// Use this when `encryption = "aes-gcm-siv"` and `embed_key = false` are configured in
    /// `Cargo.toml`.
    #[cfg(feature = "encryption")]
    #[must_use]
    pub fn with_encryption_key(key: EncryptionKey) -> Self {
        // `with_encryption` only errors when the `encryption` feature is disabled.
        let config = ExtoConfig::from_build()
            .with_encryption(Encryption::AesGcmSiv(key))
            .unwrap_or_else(|_| unreachable!("encryption feature is enabled"));
        Self { config }
    }

    /// Sets an application subdirectory name used when searching `$XDG_DATA_DIRS` on Unix
    /// (`<data_dir>/<app_name>/<output_dir>`) if buckets are not found next to the executable.
    #[must_use]
    pub fn with_app_name(mut self, app_name: impl Into<PathBuf>) -> Self {
        self.config = self.config.with_app_name(app_name);
        self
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

    fn finish(&self, _app: &mut App) {
        if cfg!(exto_external_key) && !self.config.is_encrypted() {
            error!(
                "bevy_exto_assets was built with encryption enabled and `embed_key = false`, \
                 but no encryption key was provided; use `ExtoAssetPlugin::with_encryption_key(key)`"
            );
        }
    }
}
