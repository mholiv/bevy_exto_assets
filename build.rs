//! Build script that reads `[package.metadata.bevy_exto_assets]` (or
//! `[workspace.metadata.bevy_exto_assets]`), packs changed asset buckets incrementally, and writes
//! the resolved settings as compile-time constants into `OUT_DIR`.

use std::{
    env,
    ffi::OsStr,
    fs, io,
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
use manifest::EncryptionKeySource;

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

    println!("cargo::rerun-if-env-changed=BEVY_ASSET_ROOT");
    let asset_root_env = env::var_os("BEVY_ASSET_ROOT");

    let profile_dir = find_profile_dir(&out_dir).ok_or_else(|| {
        io::Error::other(format!(
            "could not determine Cargo profile output directory from OUT_DIR: {}",
            out_dir.display()
        ))
    })?;

    let project_root = manifest::find_project_root(&profile_dir, asset_root_env.as_deref())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "bevy_exto_assets could not locate project Cargo.toml from Cargo output directory {}; \
                     when using an external CARGO_TARGET_DIR, set BEVY_ASSET_ROOT to the absolute project root \
                     (or configure `[env] BEVY_ASSET_ROOT = {{ value = \"\", relative = true }}` in .cargo/config.toml)",
                    profile_dir.display()
                ),
            )
        })?;

    let manifest_path = project_root.join("Cargo.toml");
    println!("cargo::rerun-if-changed={}", manifest_path.display());

    let contents = fs::read_to_string(&manifest_path)?;
    let manifest_cfg = manifest::parse_manifest_config(&contents)?;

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

    let Some(assets_dir) = resolve_assets_dir(&project_root, asset_root_env.as_deref()) else {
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

    let compression = match config.compression() {
        Compression::None => String::from("Compression::None"),
        Compression::Zstd(level) => format!("Compression::Zstd({level})"),
    };

    let encryption_key = match config.encryption() {
        Encryption::None => String::from("None"),
        Encryption::AesGcmSiv(key) if embed_key => {
            // Write key bytes only into OUT_DIR (never stdout) so build logs never expose secrets.
            let bytes = key
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:#04x}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("Some([{bytes}])")
        }
        Encryption::AesGcmSiv(_) => {
            println!("cargo::rustc-cfg=exto_external_key");
            String::from("None")
        }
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

    write_if_changed(&out_dir.join("baked_config.rs"), generated.as_bytes())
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

fn resolve_assets_dir(project_root: &Path, asset_root_env: Option<&OsStr>) -> Option<PathBuf> {
    // Mirror Bevy's `FileAssetReader::get_base_path()` env resolution (`BEVY_ASSET_ROOT`, then
    // consuming project root) and default folders (`imported_assets/Default`, then `assets`).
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
        return Some(imported);
    }

    let default_assets = asset_root.join("assets");
    if default_assets.is_dir() {
        return Some(default_assets);
    }

    // shortcut: Cargo treats missing rerun-if-changed paths as permanently dirty and scans
    // directories recursively (including `target/` under `asset_root`), so creating `assets/`
    // later requires touching `Cargo.toml`; revisit if Cargo adds shallow/existence watches.
    if imported_root.is_dir() {
        println!("cargo::rerun-if-changed={}", imported_root.display());
    }

    let building_self = env::var_os("CARGO_MANIFEST_DIR")
        .is_some_and(|manifest_dir| Path::new(&manifest_dir) == project_root);
    if !building_self {
        println!(
            "cargo::warning=bevy_exto_assets could not find an assets directory at {}; skipping asset packing (touch Cargo.toml after creating it to re-run)",
            default_assets.display()
        );
    }

    None
}
