#![doc = include_str!("../README.md")]

mod codec;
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
    Compression, DEFAULT_BUCKETS, DEFAULT_COMPRESSION, DEFAULT_COMPRESSION_LEVEL,
    DEFAULT_ENCRYPTION_KEY_ENV, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, Encryption, EncryptionKey,
    ExtoConfig, MAX_COMPRESSION_LEVEL, MIN_COMPRESSION_LEVEL, bucket_for_path,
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
const BAKED_COMPRESSION: Compression = parse_baked_compression(
    option_env!("EXTO_BAKED_COMPRESSION"),
    option_env!("EXTO_BAKED_COMPRESSION_LEVEL"),
);
const BAKED_KEY_RAW: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/exto_key.bin"));
const BAKED_ENCRYPTION_KEY: Option<[u8; 32]> =
    parse_baked_key_bytes(option_env!("EXTO_BAKED_ENCRYPTION"), BAKED_KEY_RAW);

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut idx = 0;
    while idx < a.len() {
        if a[idx] != b[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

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

const fn parse_baked_i32(raw: Option<&str>, fallback: i32) -> i32 {
    let Some(text) = raw else {
        return fallback;
    };
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return fallback;
    }

    let (negative, mut idx) = if bytes[0] == b'-' {
        (true, 1)
    } else {
        (false, 0)
    };
    if idx >= bytes.len() {
        return fallback;
    }

    let mut value = 0_i64;
    while idx < bytes.len() {
        let digit = bytes[idx].wrapping_sub(b'0');
        if digit > 9 {
            return fallback;
        }
        value = value.saturating_mul(10).saturating_add(digit as i64);
        idx += 1;
    }

    let signed = if negative { -value } else { value };
    if signed < i32::MIN as i64 || signed > i32::MAX as i64 {
        fallback
    } else {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "signed is explicitly range-checked to i32::MIN..=i32::MAX above"
        )]
        {
            signed as i32
        }
    }
}

const fn parse_baked_compression(mode: Option<&str>, level: Option<&str>) -> Compression {
    let Some(mode) = mode else {
        return DEFAULT_COMPRESSION;
    };
    if bytes_eq(mode.as_bytes(), b"none") {
        Compression::None
    } else if bytes_eq(mode.as_bytes(), b"zstd") {
        Compression::Zstd(parse_baked_i32(level, DEFAULT_COMPRESSION_LEVEL))
    } else {
        DEFAULT_COMPRESSION
    }
}

const fn parse_baked_key_bytes(mode: Option<&str>, raw: &[u8]) -> Option<[u8; 32]> {
    let Some(mode) = mode else {
        return None;
    };
    if !bytes_eq(mode.as_bytes(), b"aes-gcm-siv") || raw.len() != 32 {
        return None;
    }
    let mut out = [0_u8; 32];
    let mut idx = 0;
    while idx < 32 {
        out[idx] = raw[idx];
        idx += 1;
    }
    Some(out)
}

impl Default for ExtoConfig {
    fn default() -> Self {
        Self::from_build()
    }
}

impl ExtoConfig {
    /// Returns the configuration baked at build time from `[package.metadata.bevy_exto_assets]`
    /// (or `[workspace.metadata.bevy_exto_assets]`), falling back to crate defaults.
    ///
    /// When encryption is enabled with `embed_key = false`, [`Self::encryption`] is
    /// [`Encryption::None`] until a runtime key is attached via [`Self::with_encryption`] or
    /// [`ExtoAssetPlugin::with_encryption_key`].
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
/// [`ExtoAssetPlugin::with_encryption_key`] (or [`ExtoAssetPlugin::new`]).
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
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if the `encryption` Cargo feature is disabled.
    pub fn with_encryption_key(key: EncryptionKey) -> io::Result<Self> {
        let config = ExtoConfig::from_build().with_encryption(Encryption::AesGcmSiv(key))?;
        Ok(Self { config })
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
        if cfg!(exto_external_key) && !self.config.is_encrypted() {
            error!(
                "bevy_exto_assets was built with encryption enabled and `embed_key = false`, \
                 but no encryption key was provided; use `ExtoAssetPlugin::with_encryption_key(key)`"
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
