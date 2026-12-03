use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};

const ASSETS: &[&str] = &["app.css", "app.js", "index.html", "licenses.md"];
const REBUILD: &str =
    "rebuild the UI with `npm ci --ignore-scripts --prefix web` and `npm run build --prefix web`";

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=assets");
    println!("cargo:rerun-if-changed=assets.sha256");

    let assets = Path::new("assets");
    let mut names = fs::read_dir(assets)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort_unstable();
    if !names
        .iter()
        .map(|name| name.to_str())
        .eq(ASSETS.iter().copied().map(Some))
    {
        return Err(io::Error::other(format!("unexpected UI assets, {REBUILD}")));
    }

    let mut expected = String::new();
    for name in ASSETS {
        let path = assets.join(name);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(io::Error::other(format!(
                "invalid UI asset {name}, {REBUILD}"
            )));
        }
        let checksum = Sha256::digest(fs::read(path)?);
        for byte in checksum {
            use std::fmt::Write;
            write!(expected, "{byte:02x}").expect("writing to a string");
        }
        expected.push_str(&format!("  {name}\n"));
    }

    if fs::read_to_string("assets.sha256")? != expected {
        return Err(io::Error::other(format!(
            "UI asset checksum mismatch, {REBUILD}"
        )));
    }
    Ok(())
}
