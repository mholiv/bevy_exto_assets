//! Build script that reads `[package.metadata.bevy_exto_assets]` (or
//! `[workspace.metadata.bevy_exto_assets]`), packs changed asset buckets incrementally, and writes
//! the resolved settings as compile-time constants into `OUT_DIR`.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

#[cfg(feature = "cache")]
#[path = "src/cache.rs"]
mod cache;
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
#[expect(
    dead_code,
    reason = "build script only calls `pack_collected_with_cache` from shared pack module"
)]
#[path = "src/pack.rs"]
mod pack;

use format::{DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, Encryption, ExtoConfig};
use manifest::{AssetsDir, EncryptionKeySource};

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

    let profile_dir = manifest::find_profile_dir(&out_dir).ok_or_else(|| {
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
            emit_key_rerun_directive(&project_root, &source);
            let key = manifest::resolve_encryption_key_with(&project_root, &source, |var| {
                env::var(var).ok()
            })?;
            manifest_cfg
                .config
                .with_encryption(Encryption::AesGcmSiv(key))?
        }
        None => manifest_cfg.config,
    };

    emit_baked_config(&out_dir, &config, manifest_cfg.embed_key)?;

    let assets_dir = match manifest::resolve_assets_dir(&project_root, asset_root_env.as_deref()) {
        AssetsDir::Found(dir) => dir,
        AssetsDir::Missing {
            default_assets,
            imported_root,
        } => {
            // shortcut: Cargo treats missing rerun-if-changed paths as permanently dirty and scans
            // directories recursively (including `target/` under `asset_root`), so creating
            // `assets/` later requires touching `Cargo.toml`; revisit if Cargo adds shallow watches.
            if let Some(imported_root) = imported_root {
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
            return Ok(());
        }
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

    let pack_cache = open_build_cache(&project_root, manifest_cfg.cache.as_ref());
    let report = pack::pack_collected_with_cache(
        &files,
        &output_dir,
        &config,
        pack_cache.as_deref(),
    )?;
    let _ = (
        report.rebuilt_buckets.len(),
        report.skipped_buckets.len(),
        report.removed_stale,
        report.total_assets,
    );

    Ok(())
}

#[cfg(feature = "cache")]
fn open_build_cache(
    project_root: &Path,
    cache_cfg: Option<&manifest::CacheManifestConfig>,
) -> Option<Box<dyn pack::PackCache>> {
    let cfg = cache_cfg?;
    match cache::ObjectStoreCache::open_with_env(
        project_root,
        cfg,
        |var| env::var(var).ok(),
        emit_cache_warning,
    ) {
        Ok(Some(opened)) => Some(Box::new(opened)),
        Ok(None) => None,
        Err(err) => {
            emit_cache_warning(&format!(
                "cache initialization failed ({err}); falling back to local packing"
            ));
            None
        }
    }
}

#[cfg(not(feature = "cache"))]
const fn open_build_cache(
    _project_root: &Path,
    _cache_cfg: Option<&manifest::CacheManifestConfig>,
) -> Option<Box<dyn pack::PackCache>> {
    None
}

#[cfg(feature = "cache")]
fn emit_cache_warning(message: &str) {
    println!("cargo::warning=bevy_exto_assets: {message}");
}

fn emit_key_rerun_directive(project_root: &Path, source: &EncryptionKeySource) {
    match source {
        EncryptionKeySource::Env(var) => println!("cargo::rerun-if-env-changed={var}"),
        EncryptionKeySource::File(path) => {
            let resolved = if path.is_absolute() {
                path.clone()
            } else {
                project_root.join(path)
            };
            println!("cargo::rerun-if-changed={}", resolved.display());
        }
    }
}

fn emit_baked_config(out_dir: &Path, config: &ExtoConfig, embed_key: bool) -> io::Result<()> {
    let (generated, external_key) = manifest::render_baked_config(config, embed_key)?;
    if external_key {
        println!("cargo::rustc-cfg=exto_external_key");
    }
    write_if_changed(&out_dir.join("baked_config.rs"), generated.as_bytes())
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if fs::read(path).ok().as_deref() == Some(bytes) {
        return Ok(());
    }
    fs::write(path, bytes)
}
