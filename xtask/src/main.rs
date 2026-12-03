mod calibrate;
mod docs;

use std::env;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::process::ExitCode;

const CALIBRATION_PATH: &str = "docs/calibration-baseline.json";
const USAGE: &str = concat!(
    "Usage:\n",
    "  cargo xtask docs [--check]\n",
    "  cargo xtask calibrate [--check] [--write]\n\n",
    "Generate man pages or run deterministic Tier-1 intelligence calibration."
);

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");

    match args.as_slice() {
        [cmd] if cmd == "docs" => run_docs(&root, false),
        [cmd, flag] if cmd == "docs" && flag == "--check" => run_docs(&root, true),
        [cmd] if cmd == "calibrate" => run_calibrate(&root, false, false),
        [cmd, flag] if cmd == "calibrate" && flag == "--check" => run_calibrate(&root, true, false),
        [cmd, flag] if cmd == "calibrate" && flag == "--write" => run_calibrate(&root, false, true),
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_docs(root: &Path, check: bool) -> ExitCode {
    let cli = root.join("crates/entrox-cli");
    for (rel_path, content) in docs::render_all() {
        // Distribute the same pages as standalone docs and inside the CLI crate.
        for base in [root, &cli] {
            let path = base.join(&rel_path);
            match update_document(&path, content.as_bytes(), check) {
                Ok(true) => println!("Generated {}", path.display()),
                Ok(false) => println!("{} is up to date", path.display()),
                Err(error) => {
                    eprintln!("xtask: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }
    ExitCode::SUCCESS
}

fn run_calibrate(root: &Path, check: bool, write: bool) -> ExitCode {
    let report = match calibrate::run_calibration() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("xtask calibrate: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = calibrate::verify_thresholds(&report) {
        eprintln!("xtask calibrate: {err}");
        return ExitCode::FAILURE;
    }

    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(&report).expect("calibration serializes cleanly")
    );
    let baseline_path = root.join(CALIBRATION_PATH);
    if write {
        if let Err(err) = fs::write(&baseline_path, rendered.as_bytes()) {
            eprintln!("xtask calibrate: failed to write {CALIBRATION_PATH}: {err}");
            return ExitCode::FAILURE;
        }
        println!("Updated {CALIBRATION_PATH}");
    } else if check {
        match fs::read_to_string(&baseline_path) {
            Ok(cur) if cur.replace("\r\n", "\n") == rendered => {
                println!("{CALIBRATION_PATH} is up to date")
            }
            Ok(_) | Err(_) => {
                eprintln!(
                    "xtask calibrate: {CALIBRATION_PATH} is missing or stale; run `cargo xtask calibrate --write`"
                );
                return ExitCode::FAILURE;
            }
        }
    }
    println!(
        "Calibration passed: train {}/{}, eval {}/{}, random false-positive rate {:.2}% ({}/{})",
        report.train_passed,
        report.train_total,
        report.eval_passed,
        report.eval_total,
        report.random_false_positive_rate * 100.0,
        report.random_false_positives,
        report.random_negatives_total
    );
    ExitCode::SUCCESS
}

fn update_document(path: &Path, generated: &[u8], check: bool) -> io::Result<bool> {
    match fs::read(path) {
        Ok(current) if normalize_eol(&current) == generated => return Ok(false),
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if check {
        return Err(io::Error::other(format!(
            "{} is missing or stale; run `cargo xtask docs`",
            path.display()
        )));
    }
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    fs::write(path, generated)?;
    Ok(true)
}

fn normalize_eol(bytes: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.replace("\r\n", "\n").into_bytes(),
        Err(_) => bytes.to_vec(),
    }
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
