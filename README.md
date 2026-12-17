# Bevy External Assets

![MIT/Apache 2.0](https://img.shields.io/badge/license-MIT%2FApache-blue.svg)
[![Docs.rs](https://docs.rs/bevy_exto_assets/badge.svg)](https://docs.rs/bevy_exto_assets)
[![Crates.io](https://img.shields.io/crates/v/bevy_exto_assets.svg)](https://crates.io/crates/bevy_exto_assets)
[![CI](https://github.com/mholiv/bevy_exto_assets/actions/workflows/ci.yaml/badge.svg)](https://github.com/mholiv/bevy_exto_assets/actions/workflows/ci.yaml)

A Pure-Rust Bevy plugin that packs your `assets/` folder into deterministic external bucket files at build time, with optional Zstandard compression and AES-256-GCM-SIV encryption, and reads them on demand through a custom `AssetReader`.

- **Shared build + runtime config** via `Cargo.toml` metadata.
- **Deterministic placement** spread evenly across a configurable number of buckets.
- **Incremental bucket rebuilds**: adding, editing, or deleting an asset only rebuilds the single affected bucket.
- **Streaming low-memory I/O**: packs and reads assets incrementally with bounded buffers (64 KiB encrypted chunks and streaming zstd), avoiding full-file intermediate copies.
- **Pure-Rust end to end**: no C compiler or FFI dependencies or non rust code in any features.
- **Delta-patch friendly**: unchanged packed assets stay byte-identical across bucket rebuilds (even when compressed and encrypted) for SteamPipe and other delta-patching game distributors.

## Bevy Compatibility

| `bevy` | `bevy_exto_assets` |
| ------ | ------------------ |
| 0.20   | 0.1                |

## Configuration

Add an optional `[package.metadata.bevy_exto_assets]` section to your crate's `Cargo.toml` (or `[workspace.metadata.bevy_exto_assets]` in the workspace root `Cargo.toml` for workspaces). All keys are optional:

```toml
[package.metadata.bevy_exto_assets]
buckets = 8           # number of bucket files (>= 1), default: 8
extension = "gamedat" # bucket file extension, default: "gamedat"
output_dir = "exto"   # relative -> <target>/<profile>/exto at build, <exe_dir>/exto at runtime

compression = "zstd"  # "zstd" | "none", default: "zstd"
compression_level = 3 # zstd level (-131072..=22), default: 3*

encryption = "aes-gcm-siv"                 # "none" | "aes-gcm-siv", default: "none"
encryption_key_env = "EXTO_ENCRYPTION_KEY" # Base64-encoded 256-bit key env var (default when encrypted)
# Or load from a file instead (raw 32-byte or Base64-encoded key):
# encryption_key_file = "secrets/asset.key"
embed_key = true                           # true | false, default: true

# Optional build-time glob filters (relative `/`-separated paths; `exclude` overrides `include`):
include = ["**/*.png", "**/*.ogg", "levels/**"]
exclude = ["**/*.blend", "**/*.blend1", "**/wip/**"]
```
* While zstd technically goes down to -131072 the author of this crate opinionatedly recommends -3 threw 22.

Glob patterns use path-aware matching across all platforms (`*` and `?` match within a single path segment; `**` matches across directories, including root for `**/*.ext`). Omit `include` to include all files by default; set `include = []` to match nothing.

Set `EXTO_MANIFEST` at build time to load config from another file instead of the root `Cargo.toml` (relative paths resolve from the project/workspace root). Files named `Cargo.toml` read `[package.metadata.bevy_exto_assets]` / `[workspace.metadata.bevy_exto_assets]`; other `.toml` files use the same keys directly at top level.

Generate a 256-bit Base64 key with `openssl rand -base64 32`.

> **Note on encryption**: By default (`embed_key = true`), the key is compiled into the game binary so `ExtoAssetPlugin::default()` can decrypt buckets automatically at runtime. This protects asset archives against casual inspection and tampering, not a reverse engineer with access to the executable. Set `embed_key = false` to omit the key from the binary and supply it at runtime via `ExtoAssetPlugin::with_encryption_key`. This may or may not be more secure depending on how you do it. ¯\\_ (ツ)_/¯

At build time, `bevy_exto_assets` writes numbered bucket files (e.g., `0.gamedat`–`7.gamedat`, zero-padded for 10+ buckets) into `output_dir` next to your binary. Ship that folder alongside your executable (or under `$XDG_DATA_DIRS/<app_name>/<output_dir>` on Linux via `with_app_name`).

## Build Cache (Optional)

Enable the opt-in `cache` feature (default off) to cache packed buckets and large compressed assets (`>= 256 KiB`) across clean builds and CI runs via `localfs` or AWS S3 (or S3-compatible stores):

```toml
[dependencies]
bevy_exto_assets = { version = "0.1", features = ["cache"] }
```

The backend is selected automatically from environment variables.

1. **AWS S3**: used when `AWS_BUCKET` (or `AWS_BUCKET_NAME`, or a custom `bucket_env`) is set.
2. **Local filesystem**: used when `EXTO_CACHE_DIR` (or a custom `dir_env`) is set.
3. **Disabled**: when neither is set, caching is skipped silently without warnings.

```toml
[package.metadata.bevy_exto_assets.cache]
prefix = "exto" # optional key prefix inside the bucket or cache dir

# Local filesystem env var name (optional; shown value is the default):
dir_env = "EXTO_CACHE_DIR"

# AWS env var names (all optional; shown values are the defaults):
bucket_env = "AWS_BUCKET"               # falls back to AWS_BUCKET_NAME if uncustomized
region_env = "AWS_REGION"               # falls back to AWS_DEFAULT_REGION if uncustomized
access_key_id_env = "AWS_ACCESS_KEY_ID"
secret_access_key_env = "AWS_SECRET_ACCESS_KEY"
session_token_env = "AWS_SESSION_TOKEN"
endpoint_env = "AWS_ENDPOINT_URL_S3"    # falls back to AWS_ENDPOINT_URL, AWS_ENDPOINT if uncustomized
allow_http_env = "AWS_ALLOW_HTTP"

# AWS HTTP/retry tuning (all optional; shown values are the defaults):
max_retries = 2           # retry attempts per request (0 disables retries)
retry_timeout_secs = 15   # total retry budget per request
connect_timeout_secs = 5  # TCP/TLS connect timeout
read_timeout_secs = 30    # per-read timeout (total download timeout is disabled)
```

Cache settings in `Cargo.toml` are ignored when the `cache` feature is off. Cache initialization or I/O errors emit a `cargo::warning` and fall back to local packing.

## Cargo Features

`compression` and `encryption` are enabled by default; `cache` is opt-in:

- `compression`: enables zstd compression (`structured-zstd`).
- `encryption`: enables AES-256-GCM-SIV encryption (`aes-gcm-siv`).
- `cache`: enables build-time `localfs` or s3 compatible remote cache.
 

## Usage

Register `ExtoAssetPlugin::default()` before `AssetPlugin` (or `DefaultPlugins`). It automatically uses the settings configured in `Cargo.toml`:

```rust,no_run
use bevy::prelude::*;
use bevy_exto_assets::ExtoAssetPlugin;

fn main() {
    App::new()
        .add_plugins((ExtoAssetPlugin::default(), DefaultPlugins))
        .run();
}
```

When using encryption with `embed_key = false` you must provide an encryption key:

```rust,no_run
use bevy::prelude::*;
use bevy_exto_assets::{EncryptionKey, ExtoAssetPlugin};

fn main() {
    let key = EncryptionKey::from_bytes([0; 32]); // load your 256-bit key at runtime

    App::new()
        .add_plugins((ExtoAssetPlugin::with_encryption_key(key), DefaultPlugins))
        .run();
}
```

On Linux, your binary and asset buckets can be installed separately (for example `/usr/bin/my_game` and `/usr/share/my_game/exto`). You can specify the app name dir under `$XDG_DATA_DIRS` via  `with_app_name` (also available on `ExtoConfig` and chainable on `with_encryption_key`):

```rust,no_run
use bevy::prelude::*;
use bevy_exto_assets::ExtoAssetPlugin;

fn main() {
    App::new()
        .add_plugins((
            ExtoAssetPlugin::default().with_app_name("my_game"),
            DefaultPlugins,
        ))
        .run();
}
```
