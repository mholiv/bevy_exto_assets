# Bevy External Assets

A Pure-Rust Bevy plugin that packs your `assets/` folder into deterministic external bucket files at build time—with optional Zstandard compression and AES-256-GCM-SIV encryption—and reads them on demand through a custom `AssetReader`.

- **Shared build + runtime config** via `Cargo.toml` metadata.
- **Deterministic placement** spread evenly across a configurable number of buckets.
- **Incremental bucket rebuilds**: adding, editing, or deleting an asset only rebuilds the single affected bucket.
- **Streaming low-memory I/O**: packs and reads assets incrementally with bounded buffers (64 KiB encrypted chunks and streaming zstd), avoiding full-file intermediate copies.
- **Pure-Rust end to end**: no C compiler or FFI dependencies—compression or non rust code in any features.

## Configuration

Add an optional `[package.metadata.bevy_exto_assets]` section to your crate's `Cargo.toml` (or `[workspace.metadata.bevy_exto_assets]` in the workspace root `Cargo.toml` for workspaces). All keys are optional:

```toml
[package.metadata.bevy_exto_assets]
buckets = 8           # number of bucket files (>= 1), default: 8
extension = "gamedat" # bucket file extension, default: "gamedat"
output_dir = "exto"   # relative -> <target>/<profile>/exto at build, <exe_dir>/exto at runtime

compression = "zstd"  # "zstd" | "none", default: "zstd"
compression_level = 3 # zstd level (-131072..=22), default: 3

encryption = "aes-gcm-siv"                 # "none" | "aes-gcm-siv", default: "none"
encryption_key_env = "EXTO_ENCRYPTION_KEY" # Base64-encoded 256-bit key env var (default when encrypted)
# Or load from a file instead (raw 32-byte or Base64-encoded key):
# encryption_key_file = "secrets/asset.key"
embed_key = true                           # true | false, default: true
```

Generate a 256-bit Base64 key with `openssl rand -base64 32`.

> **Note on encryption**: By default (`embed_key = true`), the key is compiled into the game binary so `ExtoAssetPlugin::default()` can decrypt buckets automatically at runtime. This protects asset archives against casual inspection and tampering, not a reverse engineer with access to the executable. Set `embed_key = false` to omit the key from the binary and supply it at runtime via `ExtoAssetPlugin::with_encryption_key`. This may or may not be more secure depending on how you do it. ¯\_ (ツ)_/¯

At build time, `bevy_exto_assets` writes `0.<ext>` .. `(buckets - 1).<ext>` into the output directory next to your compiled binary. When shipping your game, distribute that bucket directory alongside your executable.

## Build Cache (Optional)

Enable the opt-in `cache` feature (default off, build-time only—never linked into your game binary) to cache packed buckets and large compressed assets (`>= 256 KiB`) across clean builds and CI runs via `localfs` or AWS S3 (or S3-compatible stores):

```toml
[dependencies]
bevy_exto_assets = { version = "0.1", features = ["cache"] }

[package.metadata.bevy_exto_assets.cache]
backend = "aws" # "aws" | "localfs" (required when this table is present)
prefix = "exto" # optional key prefix inside the bucket or cache dir

# AWS env var names (all optional; shown values are the defaults):
bucket_env = "AWS_BUCKET"               # falls back to AWS_BUCKET_NAME if uncustomized
region_env = "AWS_REGION"               # falls back to AWS_DEFAULT_REGION if uncustomized
access_key_id_env = "AWS_ACCESS_KEY_ID"
secret_access_key_env = "AWS_SECRET_ACCESS_KEY"
session_token_env = "AWS_SESSION_TOKEN"
endpoint_env = "AWS_ENDPOINT_URL_S3"    # falls back to AWS_ENDPOINT_URL, AWS_ENDPOINT if uncustomized
allow_http_env = "AWS_ALLOW_HTTP"

# For backend = "localfs", use dir_env instead of AWS keys:
# dir_env = "EXTO_CACHE_DIR"            # relative paths resolve from project root
```

Cache settings in `Cargo.toml` are ignored when the `cache` feature is off, so local builds can leave it disabled while CI enables `--features bevy_exto_assets/cache`. Cache errors or unset env vars emit a `cargo::warning` and fall back to local packing. Note that cached compressed assets are stored unencrypted (treat the cache store as trusted).

## Cargo Features

`compression` and `encryption` are enabled by default; `cache` is opt-in:

- `compression`: enables Zstandard compression (`structured-zstd`). When disabled, compression defaults to `"none"`.
- `encryption`: enables AES-256-GCM-SIV encryption (`aes-gcm-siv`).
- `cache`: enables build-time `localfs` / AWS S3 bucket and compressed-asset caching (`object_store` + `rustls-graviola`).

To disable either dependency at both build time and runtime:

```toml
[dependencies]
bevy_exto_assets = { version = "0.1", default-features = false, features = ["compression"] }
```

## Usage

Register `ExtoAssetPlugin::default()` before `AssetPlugin` (or `DefaultPlugins`). It automatically uses the settings configured in `Cargo.toml`:

```rust
use bevy_app::App;
use bevy_asset::AssetPlugin;
use bevy_exto_assets::ExtoAssetPlugin;

let mut app = App::new();
app.add_plugins((ExtoAssetPlugin::default(), AssetPlugin::default()));
```

When `embed_key = false` is configured in `Cargo.toml`, `ExtoAssetPlugin::default()` is disabled at compile time—provide the runtime key (e.g. fetched from a server or user session) instead:

```rust
use bevy_app::App;
use bevy_asset::AssetPlugin;
use bevy_exto_assets::{EncryptionKey, ExtoAssetPlugin};

fn build_app(key: EncryptionKey) -> std::io::Result<App> {
    let mut app = App::new();
    app.add_plugins((
        ExtoAssetPlugin::with_encryption_key(key)?,
        AssetPlugin::default(),
    ));
    Ok(app)
}
```
