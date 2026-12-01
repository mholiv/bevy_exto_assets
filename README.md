# Bevy External Assets

A Bevy plugin for replacing the default asset source with an external asset reader.

## Usage

Register `ExtoAssetPlugin` before `AssetPlugin` (or `DefaultPlugins`):

```rust
use bevy_app::App;
use bevy_asset::AssetPlugin;
use bevy_exto_assets::ExtoAssetPlugin;

let mut app = App::new();
app.add_plugins((ExtoAssetPlugin, AssetPlugin::default()));
```
