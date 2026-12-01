# Simple Example

A minimal Bevy 0.20 app demonstrating `bevy_exto_assets` configured via `[package.metadata.bevy_exto_assets]` in `Cargo.toml` (`buckets = 4`, `extension = "gamedat"`, `output_dir = "game_data"`, `compression = "zstd"`, `compression_level = 3`).

At build time, `assets/` is packed into `target/debug/game_data/0.gamedat` .. `3.gamedat`, and `ExtoAssetPlugin::default()` loads `branding/icon.png` directly from those buckets at runtime.

To try AES-256-GCM-SIV encryption as well, uncomment `encryption = "aes-gcm-siv"` in `Cargo.toml` and set `EXTO_ENCRYPTION_KEY="$(openssl rand -base64 32)"` before building.

## Run

From this directory:

```sh
cargo run
```

Or from the repository root:

```sh
cargo run --manifest-path examples/simple/Cargo.toml
```
