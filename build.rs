//! Build script that reads `[package.metadata.bevy_exto_assets]` (or
//! `[workspace.metadata.bevy_exto_assets]`), packs changed asset buckets incrementally, and bakes
//! the resolved settings into compile-time environment variables for runtime use.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

#[path = "src/format.rs"]
mod format;
#[path = "src/manifest.rs"]
mod manifest;
#[path = "src/pack.rs"]
mod pack;

use format::{DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR, ExtoConfig};
use manifest::ManifestConfig;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-env-changed=DOCS_RS");

    if env::var_os("DOCS_RS").is_some() {
        let default_config =
            ExtoConfig::new(DEFAULT_BUCKETS, DEFAULT_EXTENSION, DEFAULT_OUTPUT_DIR)?;
        emit_baked_config(&default_config)?;
        return Ok(());
    }

    let out_dir = PathBuf::from(
        env::var_os("OUT_DIR")
            .ok_or_else(|| io::Error::other("OUT_DIR environment variable is not set"))?,
    );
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
        emit_baked_config(&default_config)?;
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
            assets_dir: None,
        }
    };

    emit_baked_config(&manifest_cfg.config)?;

    let Some(assets_dir) = resolve_assets_dir(&project_root, manifest_cfg.assets_dir.as_deref())?
    else {
        return Ok(());
    };

    let output_dir = if manifest_cfg.config.output_dir().is_absolute() {
        manifest_cfg.config.output_dir().to_path_buf()
    } else {
        profile_dir.join(manifest_cfg.config.output_dir())
    };

    let (files, dirs) = pack::collect_assets(&assets_dir)?;
    for dir in &dirs {
        println!("cargo::rerun-if-changed={}", dir.display());
    }
    for file in &files {
        println!("cargo::rerun-if-changed={}", file.full_path.display());
    }

    let report = pack::pack_collected(&files, &output_dir, &manifest_cfg.config)?;
    let _ = (
        report.rebuilt_buckets.len(),
        report.skipped_buckets.len(),
        report.removed_stale,
        report.total_assets,
    );

    Ok(())
}

fn emit_baked_config(config: &ExtoConfig) -> io::Result<()> {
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
    Ok(())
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

fn resolve_assets_dir(
    project_root: &Path,
    configured: Option<&Path>,
) -> io::Result<Option<PathBuf>> {
    if let Some(explicit) = configured {
        let resolved = if explicit.is_absolute() {
            explicit.to_path_buf()
        } else {
            project_root.join(explicit)
        };
        if resolved.is_dir() {
            return Ok(Some(resolved));
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "configured assets_dir in Cargo.toml does not exist: {}",
                resolved.display()
            ),
        ));
    }

    let imported = project_root.join("imported_assets").join("Default");
    if imported.is_dir() {
        return Ok(Some(imported));
    }

    let default_assets = project_root.join("assets");
    if default_assets.is_dir() {
        return Ok(Some(default_assets));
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

    Ok(None)
}
