# Bevy External Assets

A Bevy plugin that packs your `assets/` folder into deterministic external bucket files at build
time and reads them on demand through a custom `AssetReader`.

- **Shared build + runtime config** via `Cargo.toml` metadata (baked at compile time so build and
  runtime cannot drift).
- **Deterministic placement** spread evenly across a configurable number of buckets (`8` by
  default).
- **Incremental bucket rebuilds**: adding, editing, or deleting an asset only rebuilds the single
  affected bucket.

## Configuration

Add an optional `[package.metadata.bevy_exto_assets]` section to your crate's `Cargo.toml` (or
`[workspace.metadata.bevy_exto_assets]` in the workspace root `Cargo.toml` for workspaces). All
keys are optional:

```toml
[package.metadata.bevy_exto_assets]
buckets = 8           # number of bucket files (>= 1), default: 8
extension = "gamedat" # bucket file extension, default: "gamedat"
output_dir = "exto"   # relative -> <target>/<profile>/exto at build, <exe_dir>/exto at runtime
assets_dir = "assets" # defaults to imported_assets/Default if present, else assets
```

At build time, `bevy_exto_assets` writes `0.<ext>` .. `(buckets - 1).<ext>` into the output
directory next to your compiled binary. When shipping your game, distribute that bucket directory
alongside your executable.

## Usage

Register `ExtoAssetPlugin::default()` before `AssetPlugin` (or `DefaultPlugins`). It automatically
uses the settings configured in `Cargo.toml`:

```rust
use bevy_app::App;
use bevy_asset::AssetPlugin;
use bevy_exto_assets::ExtoAssetPlugin;

let mut app = App::new();
app.add_plugins((ExtoAssetPlugin::default(), AssetPlugin::default()));
```
