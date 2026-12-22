//! Quarantine store (spec 008 §2). Samples are synthetic inert bytes; the
//! store never executes anything.

mod common;

use std::path::Path;

use common::*;
use serde_json::Value;

fn ok_json(home: &Path, args: &[&str]) -> Value {
    let mut full = vec!["--format", "json"];
    full.extend_from_slice(args);
    let out = nethr(home, &full);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    parse_stdout(&out)
}

fn err_json(home: &Path, args: &[&str], exit: i32) -> Value {
    let mut full = vec!["--format", "json"];
    full.extend_from_slice(args);
    let out = nethr(home, &full);
    assert_eq!(
        out.status.code(),
        Some(exit),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    parse_stdout(&out)["error"].clone()
}

const HELLO_SHA256: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

#[test]
fn round_trip_add_list_scan_restore_delete() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let sample = write_bytes(home, "sample.txt", b"hello world");
    let sample_str = path_str(&sample);

    let added = ok_json(
        home,
        &["quarantine", "add", &sample_str, "--note", "from <ticket>"],
    );
    assert_eq!(added["kind"], "quarantine_add");
    let data = &added["data"];
    assert_eq!(data["entry"]["sha256"], HELLO_SHA256);
    assert_eq!(data["entry"]["size"], 11);
    assert_eq!(data["already_present"], false);
    assert_eq!(data["original_removed"], false);
    assert_eq!(data["entry"]["note"], "from <ticket>");
    assert!(sample.exists(), "copy, not move, by default");

    let object = home.join("quarantine").join("objects").join(HELLO_SHA256);
    assert_eq!(std::fs::read(&object).unwrap(), b"hello world");
    let perms = std::fs::metadata(&object).unwrap().permissions();
    assert!(perms.readonly());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(perms.mode() & 0o777, 0o400);
        let dir = std::fs::metadata(home.join("quarantine"))
            .unwrap()
            .permissions();
        assert_eq!(dir.mode() & 0o777, 0o700);
    }

    // Same content again: one object, two origins.
    let again = ok_json(home, &["quarantine", "add", &sample_str]);
    assert_eq!(again["data"]["already_present"], true);
    assert_eq!(
        again["data"]["entry"]["origins"].as_array().unwrap().len(),
        2
    );

    let listed = ok_json(home, &["quarantine", "list"]);
    assert_eq!(listed["kind"], "quarantine_list");
    assert_eq!(listed["data"]["items"].as_array().unwrap().len(), 1);

    let scanned = ok_json(
        home,
        &["scan", "--quarantined", &HELLO_SHA256.to_uppercase()],
    );
    let analysis = &scanned["data"]["analyses"][0];
    assert_eq!(analysis["sample"]["hashes"]["sha256"], HELLO_SHA256);
    let analysis_id = analysis["analysis_id"].as_str().unwrap().to_string();
    let shown = ok_json(home, &["quarantine", "show", HELLO_SHA256]);
    assert_eq!(shown["kind"], "quarantine_entry");
    assert_eq!(
        shown["data"]["entry"]["last_analysis_id"],
        analysis_id.as_str()
    );

    let target = home.join("restored.txt");
    let target_str = path_str(&target);
    let restored = ok_json(
        home,
        &["quarantine", "restore", HELLO_SHA256, "--to", &target_str],
    );
    assert_eq!(restored["kind"], "quarantine_restore");
    assert_eq!(std::fs::read(&target).unwrap(), b"hello world");
    assert!(!std::fs::metadata(&target).unwrap().permissions().readonly());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0, "no executable bit");
    }
    let exists = err_json(
        home,
        &["quarantine", "restore", HELLO_SHA256, "--to", &target_str],
        2,
    );
    assert_eq!(exists["code"], "E_USAGE");
    assert_eq!(exists["details"]["reason"], "target_exists");

    let refused = err_json(home, &["quarantine", "delete", HELLO_SHA256], 2);
    assert_eq!(refused["code"], "E_USAGE");
    let deleted = ok_json(home, &["quarantine", "delete", HELLO_SHA256, "--yes"]);
    assert_eq!(deleted["kind"], "quarantine_delete");
    assert!(!object.exists());
    let gone = err_json(home, &["quarantine", "show", HELLO_SHA256], 1);
    assert_eq!(gone["code"], "E_NOT_FOUND");
    let gone = err_json(home, &["scan", "--quarantined", HELLO_SHA256], 1);
    assert_eq!(gone["code"], "E_NOT_FOUND");

    let events = std::fs::read_to_string(home.join("quarantine").join("events.jsonl")).unwrap();
    let kinds: Vec<String> = events
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line).unwrap()["event"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(kinds, ["add", "add", "restore", "delete"]);
}

#[test]
fn move_removes_the_original_after_a_verified_copy() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let sample = write_bytes(home, "move-me.bin", b"inert payload");
    let added = ok_json(home, &["quarantine", "add", &path_str(&sample), "--move"]);
    assert_eq!(added["data"]["original_removed"], true);
    assert_eq!(added["data"]["entry"]["origins"][0]["moved"], true);
    assert!(added["data"]["warnings"].as_array().unwrap().is_empty());
    assert!(!sample.exists());
}

#[test]
fn invalid_inputs_are_refused() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    for bad in ["abc", "../etc/passwd", &"z".repeat(64)] {
        let err = err_json(home, &["quarantine", "show", bad], 2);
        assert_eq!(err["code"], "E_USAGE", "{bad}");
    }
    let err = err_json(
        home,
        &["quarantine", "add", &path_str(&home.join("missing"))],
        1,
    );
    assert_eq!(err["code"], "E_NOT_FOUND");
    let err = err_json(home, &["quarantine", "add", &path_str(home)], 1);
    assert_eq!(err["code"], "E_NOT_A_FILE");

    write_config(home, "[limits]\nmax_file_bytes = 4\n");
    let big = write_bytes(home, "big.bin", b"too large");
    let err = err_json(home, &["quarantine", "add", &path_str(&big)], 4);
    assert_eq!(err["code"], "E_POLICY_MAX_FILE_BYTES");
    assert!(
        !home
            .join("quarantine")
            .join("objects")
            .join(HELLO_SHA256)
            .exists()
    );

    let long = "x".repeat(1025);
    let small = write_bytes(home, "s.bin", b"ab");
    let err = err_json(
        home,
        &["quarantine", "add", &path_str(&small), "--note", &long],
        2,
    );
    assert_eq!(err["code"], "E_USAGE");

    let err = err_json(
        home,
        &["scan", "--quarantined", HELLO_SHA256, &path_str(&small)],
        2,
    );
    assert_eq!(err["code"], "E_USAGE");

    let listed = ok_json(home, &["quarantine", "list"]);
    assert!(listed["data"]["items"].as_array().unwrap().is_empty());
}

#[test]
fn symlinks_are_not_quarantined() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let target = write_bytes(home, "real.bin", b"data");
    let link = home.join("link.bin");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
    #[cfg(windows)]
    if std::os::windows::fs::symlink_file(&target, &link).is_err() {
        eprintln!("SKIPPED: symlink creation needs a privilege this host lacks");
        return;
    }
    let err = err_json(home, &["quarantine", "add", &path_str(&link)], 1);
    assert_eq!(err["code"], "E_NOT_A_FILE");
}

#[test]
fn hostile_origin_and_note_are_sanitized_in_text() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let sample = write_bytes(home, "n.bin", b"zz");
    let out = nethr(
        home,
        &[
            "quarantine",
            "add",
            &path_str(&sample),
            "--note",
            "a\u{1b}[31mred\rb",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(!text.contains('\u{1b}') && !text.contains('\r'), "{text:?}");
    assert!(text.contains("already_present: false"));
}
