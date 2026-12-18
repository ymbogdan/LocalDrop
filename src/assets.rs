use include_dir::{include_dir, Dir};
use std::path::Path;

pub static ASSETS: Dir = include_dir!("$CARGO_MANIFEST_DIR/embed");

pub fn bytes(path: &str) -> Option<&'static [u8]> {
    ASSETS.get_file(path).map(|file| file.contents())
}

pub fn materialize(root: &Path) -> std::io::Result<()> {
    fn walk(dir: &Dir, root: &Path) -> std::io::Result<()> {
        for file in dir.files() {
            let path = root.join(file.path());
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, file.contents())?;
        }
        for child in dir.dirs() {
            walk(child, root)?;
        }
        Ok(())
    }
    walk(&ASSETS, root)
}
