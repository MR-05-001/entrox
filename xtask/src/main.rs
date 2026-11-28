mod docs;

use std::env;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::process::ExitCode;

const PAGE: &str = "docs/man/entrox-algorithms.7";
const USAGE: &str = "Usage: cargo xtask docs [--check]\n\nGenerate the algorithm catalog, or check that it is up to date.";

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let check = match args.as_slice() {
        [command] if command == "docs" => false,
        [command, flag] if command == "docs" && flag == "--check" => true,
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(PAGE);
    match update_document(&path, docs::render().as_bytes(), check) {
        Ok(written) => {
            if written {
                println!("Generated {PAGE}");
            } else {
                println!("{PAGE} is up to date");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}

fn update_document(path: &Path, generated: &[u8], check: bool) -> io::Result<bool> {
    match fs::read(path) {
        Ok(current) if current == generated => return Ok(false),
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if check {
        return Err(io::Error::other(format!(
            "{PAGE} is missing or stale; run `cargo xtask docs`"
        )));
    }
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    fs::write(path, generated)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_reports_missing_and_stale_docs_without_modifying_them() {
        let directory = tempfile::tempdir_in(env::current_dir().unwrap()).unwrap();
        let page = directory.path().join("man/entrox-algorithms.7");
        let generated = b"generated\n";

        assert!(update_document(&page, generated, true).is_err());
        assert!(!page.parent().unwrap().exists());
        assert!(update_document(&page, generated, false).unwrap());
        assert!(!update_document(&page, generated, true).unwrap());
        assert!(!update_document(&page, generated, false).unwrap());

        fs::write(&page, b"stale\n").unwrap();
        assert!(update_document(&page, generated, true).is_err());
        assert_eq!(fs::read(&page).unwrap(), b"stale\n");
        assert!(update_document(&page, generated, false).unwrap());
        assert_eq!(fs::read(&page).unwrap(), generated);
    }
}
