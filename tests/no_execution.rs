//! Regression guard for ADR-0002/ADR-0015 threat T1: the only process NETHR
//! starts is `clamscan` (fixed arguments, sample on stdin). Any new process
//! spawn in `src/` must be reviewed and added here deliberately.

use std::path::Path;

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn only_clamscan_spawns_a_process() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut spawns = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for (number, line) in text.lines().enumerate() {
            if line.contains("Command::new") || line.contains("process::Command") {
                let name = file
                    .strip_prefix(&src)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                spawns.push(format!("{name}:{}", number + 1));
            }
        }
    }
    assert_eq!(spawns.len(), 1, "unexpected process spawning: {spawns:?}");
    assert!(spawns[0].starts_with("engines/clamav.rs:"), "{spawns:?}");
}
