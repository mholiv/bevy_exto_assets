#![doc = include_str!("../README.md")]

use std::path::Path;

use bevy_app::{App, Plugin};
use bevy_asset::{
    AssetApp, AssetPlugin,
    io::{AssetReader, AssetReaderError, AssetSourceBuilder, AssetSourceId, PathStream, Reader, VecReader},
};
use log::error;

/// Bevy plugin that replaces the default asset source with [`ExtoAssetReader`].
///
/// Must be added before [`AssetPlugin`] (or `DefaultPlugins`) so the default asset
/// source is overridden before Bevy initializes asset loading.
///
/// ```rust
/// use bevy_app::App;
/// use bevy_asset::AssetPlugin;
/// use bevy_exto_assets::ExtoAssetPlugin;
///
/// let mut app = App::new();
/// app.add_plugins((ExtoAssetPlugin, AssetPlugin::default()));
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct ExtoAssetPlugin;

impl Plugin for ExtoAssetPlugin {
    fn build(&self, app: &mut App) {
        if app.is_plugin_added::<AssetPlugin>() {
            error!(
                "ExtoAssetPlugin must be added before AssetPlugin when replacing the default asset source"
            );
        }

        app.register_asset_source(
            AssetSourceId::Default,
            AssetSourceBuilder::new(|| Box::new(ExtoAssetReader))
                .with_processed_reader(|| Box::new(ExtoAssetReader)),
        );
    }
}

/// [`AssetReader`] registered as the default asset source by [`ExtoAssetPlugin`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ExtoAssetReader;

impl AssetReader for ExtoAssetReader {
    fn read<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Future<Output = Result<impl Reader + 'a, AssetReaderError>> {
        // shortcut: stub reader always returns NotFound, replace with external asset loading
        std::future::ready(Err::<VecReader, _>(AssetReaderError::NotFound(
            path.to_path_buf(),
        )))
    }

    fn read_meta<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Future<Output = Result<impl Reader + 'a, AssetReaderError>> {
        // shortcut: stub reader always returns NotFound, replace with external asset metadata loading
        std::future::ready(Err::<VecReader, _>(AssetReaderError::NotFound(
            path.to_path_buf(),
        )))
    }

    fn read_directory<'a>(
        &'a self,
        path: &'a Path,
    ) -> impl Future<Output = Result<Box<PathStream>, AssetReaderError>> {
        // shortcut: stub reader always returns NotFound, replace with external directory listing
        std::future::ready(Err(AssetReaderError::NotFound(path.to_path_buf())))
    }

    fn is_directory<'a>(&'a self, _path: &'a Path) -> impl Future<Output = Result<bool, AssetReaderError>> {
        // shortcut: stub reader always returns false, replace with external directory check
        std::future::ready(Ok(false))
    }
}
