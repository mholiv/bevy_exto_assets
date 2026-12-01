# Simple Example

A minimal Bevy 0.20 app demonstrating `bevy_exto_assets` configured via
`[package.metadata.bevy_exto_assets]` in `Cargo.toml` (`buckets = 4`, `extension = "gamedat"`,
`output_dir = "game_data"`).

At build time, `assets/` is packed into `target/debug/game_data/0.gamedat` .. `3.gamedat`, and
`ExtoAssetPlugin::default()` loads `branding/icon.png` directly from those buckets at runtime.

## Run

From this directory:

```sh
cargo run
```

Or from the repository root:

```sh
cargo run --manifest-path examples/simple/Cargo.toml
```
