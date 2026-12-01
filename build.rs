//! Build script that reads `[package.metadata.bevy_exto_assets]` (or
//! `[workspace.metadata.bevy_exto_assets]`), packs changed asset buckets incrementally, and bakes
//! the resolved settings into compile-time environment variables for runtime use.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

#[expect(
    dead_code,
    reason = "build script only uses encode/encrypt paths from shared codec module"
)]
#[path = "src/codec.rs"]
mod codec;
#[expect(
    dead_code,
    reason = "build script only uses a subset of shared format constants and helpers"
)]
#[path = "src/format.rs"]
mod format;
#[path = "src/manifest.rs"]
mod manifest;
#[path = "src/pack.rs"]
mod pack;

use format::{
    Compression, DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, Encryption, EncryptionKey,
    ExtoConfig,
};
use manifest::{EncryptionKeySource, ManifestConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rustc-check-cfg=cfg(exto_external_key)");
    println!("cargo::rerun-if-env-changed=DOCS_RS");

    let out_dir = PathBuf::from(
        env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::other("OUT_DIR environment variable is not set"))?,
    );

    if env::var_os("DOCS_RS").is_some() {
        let default_config =
            ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR)?;
        emit_baked_config(&out_dir, &default_config, true)?;
        return Ok(());
    }

    let profile_dir = find_profile_dir(&out_dir).ok_or_else(|| {
        io::Error::other(format!(
            "could not determine Cargo profile output directory from OUT_DIR: {}",
            out_dir.display()
        ))
    })?;

    let Some(project_root) = find_project_root(&out_dir) else {
        println!(
            "cargo::warning=bevy_exto_assets could not locate project root from OUT_DIR; skipping asset packing and using default settings"
        );
        let default_config =
            ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR)?;
        emit_baked_config(&out_dir, &default_config, true)?;
        return Ok(());
    };

    let manifest_path = project_root.join("Cargo.toml");
    println!("cargo::rerun-if-changed={}", manifest_path.display());

    let manifest_cfg = if manifest_path.is_file() {
        let contents = fs::read_to_string(&manifest_path)?;
        manifest::parse_manifest_config(&contents)?
    } else {
        ManifestConfig {
            config: ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR)?,
            encryption_key: None,
            embed_key: true,
        }
    };

    let config = match manifest_cfg.encryption_key {
        Some(source) => {
            let key = resolve_encryption_key(&project_root, &source)?;
            manifest_cfg
                .config
                .with_encryption(Encryption::AesGcmSiv(key))?
        }
        None => manifest_cfg.config,
    };

    emit_baked_config(&out_dir, &config, manifest_cfg.embed_key)?;

    let Some(assets_dir) = resolve_assets_dir(&project_root) else {
        return Ok(());
    };

    let output_dir = if config.output_dir().is_absolute() {
        config.output_dir().to_path_buf()
    } else {
        profile_dir.join(config.output_dir())
    };

    let (files, dirs) = pack::collect_assets(&assets_dir)?;
    for dir in &dirs {
        println!("cargo::rerun-if-changed={}", dir.display());
    }
    for file in &files {
        println!("cargo::rerun-if-changed={}", file.full_path.display());
    }

    let report = pack::pack_collected(&files, &output_dir, &config)?;
    let _ = (
        report.rebuilt_buckets.len(),
        report.skipped_buckets.len(),
        report.removed_stale,
        report.total_assets,
    );

    Ok(())
}

fn resolve_encryption_key(
    project_root: &Path,
    source: &EncryptionKeySource,
) -> io::Result<EncryptionKey> {
    match source {
        EncryptionKeySource::Env(var) => {
            println!("cargo::rerun-if-env-changed={var}");
            let raw = env::var(var).map_err(|_| {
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
            println!("cargo::rerun-if-changed={}", resolved.display());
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

fn emit_baked_config(out_dir: &Path, config: &ExtoConfig, embed_key: bool) -> io::Result<()> {
    let dir = config.output_dir().to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "output_dir must be valid UTF-8",
        )
    })?;
    println!("cargo::rustc-env=EXTO_BAKED_BUCKETS={}", config.buckets());
    println!(
        "cargo::rustc-env=EXTO_BAKED_EXTENSION={}",
        config.extension()
    );
    println!("cargo::rustc-env=EXTO_BAKED_DIR={dir}");

    match config.compression() {
        Compression::None => {
            println!("cargo::rustc-env=EXTO_BAKED_COMPRESSION=none");
        }
        Compression::Zstd(level) => {
            println!("cargo::rustc-env=EXTO_BAKED_COMPRESSION=zstd");
            println!("cargo::rustc-env=EXTO_BAKED_COMPRESSION_LEVEL={level}");
        }
    }

    let key_path = out_dir.join("exto_key.bin");
    match config.encryption() {
        Encryption::None => {
            println!("cargo::rustc-env=EXTO_BAKED_ENCRYPTION=none");
            write_if_changed(&key_path, &[])?;
        }
        Encryption::AesGcmSiv(key) => {
            println!("cargo::rustc-env=EXTO_BAKED_ENCRYPTION=aes-gcm-siv");
            if embed_key {
                // Write raw key bytes into OUT_DIR instead of printing via `rustc-env` so build
                // logs (including `cargo build -vv`) never expose key material.
                write_if_changed(&key_path, key.as_bytes())?;
            } else {
                write_if_changed(&key_path, &[])?;
                println!("cargo::rustc-cfg=exto_external_key");
            }
        }
    }

    Ok(())
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if fs::read(path).ok().as_deref() == Some(bytes) {
        return Ok(());
    }
    fs::write(path, bytes)
}

fn find_profile_dir(out_dir: &Path) -> Option<PathBuf> {
    // Handles both legacy (`<profile>/build/<pkg>-<hash>/out`) and newer
    // (`<profile>/build/<pkg>/<hash>/out`) Cargo target layouts.
    out_dir
        .ancestors()
        .find(|ancestor| ancestor.file_name().is_some_and(|name| name == "build"))
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

fn find_project_root(out_dir: &Path) -> Option<PathBuf> {
    out_dir
        .ancestors()
        .find(|ancestor| ancestor.file_name().is_some_and(|name| name == "target"))
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

fn resolve_assets_dir(project_root: &Path) -> Option<PathBuf> {
    // Mirror Bevy's `FileAssetReader::get_base_path()` env resolution (`BEVY_ASSET_ROOT`, then
    // consuming project root) and default folders (`imported_assets/Default`, then `assets`).
    println!("cargo::rerun-if-env-changed=BEVY_ASSET_ROOT");

    let asset_root = env::var_os("BEVY_ASSET_ROOT")
        .filter(|v| !v.is_empty())
        .map_or_else(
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

    let imported = asset_root.join("imported_assets").join("Default");
    if imported.is_dir() {
        return Some(imported);
    }

    let default_assets = asset_root.join("assets");
    if default_assets.is_dir() {
        return Some(default_assets);
    }

    println!("cargo::rerun-if-changed={}", imported.display());
    println!("cargo::rerun-if-changed={}", default_assets.display());

    let building_self = env::var_os("CARGO_MANIFEST_DIR")
        .is_some_and(|manifest_dir| Path::new(&manifest_dir) == project_root);
    if !building_self {
        println!(
            "cargo::warning=bevy_exto_assets could not find an assets directory at {}; skipping asset packing",
            default_assets.display()
        );
    }

    None
}
