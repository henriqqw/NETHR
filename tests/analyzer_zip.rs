//! ZIP analyzer (spec 002 Â§5.3.1, spec 007 LIM-009, ADR-0010).
//!
//! Every archive is generated at runtime; hostile variants are produced by
//! patching header bytes. No archive is ever extracted.

mod common;

use std::io::{Cursor, Write};

use common::*;
use serde_json::Value;
use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

enum Item<'a> {
    File(&'a str, &'a [u8], CompressionMethod),
    Dir(&'a str),
    Symlink(&'a str, &'a str),
}

fn build_zip(items: &[Item<'_>]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for item in items {
        match item {
            Item::File(name, data, method) => {
                let options = SimpleFileOptions::default().compression_method(*method);
                writer.start_file(*name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            Item::Dir(name) => writer
                .add_directory(*name, SimpleFileOptions::default())
                .unwrap(),
            Item::Symlink(name, target) => writer
                .add_symlink(*name, *target, SimpleFileOptions::default())
                .unwrap(),
        }
    }
    writer.finish().unwrap().into_inner()
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    haystack
        .windows(needle.len())
        .enumerate()
        .filter(|(_, window)| *window == needle)
        .map(|(index, _)| index)
        .collect()
}

/// Overwrites a little-endian field in every local and central header.
fn patch_headers(bytes: &mut [u8], local_offset: usize, central_offset: usize, value: &[u8]) {
    for start in find_all(bytes, b"PK\x03\x04") {
        let at = start + local_offset;
        bytes[at..at + value.len()].copy_from_slice(value);
    }
    for start in find_all(bytes, b"PK\x01\x02") {
        let at = start + central_offset;
        bytes[at..at + value.len()].copy_from_slice(value);
    }
}

fn scan(home: &std::path::Path, name: &str, bytes: &[u8]) -> Value {
    let sample = write_bytes(home, name, bytes);
    let out = nethr(
        home,
        &["--format", "json", "scan", "--no-store", &path_str(&sample)],
    );
    let json = parse_stdout(&out);
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "unexpected exit {:?}; stderr: {}",
        out.status.code(),
        stderr(&out)
    );
    json["data"]["analyses"][0].clone()
}

fn zip_check(analysis: &Value) -> &Value {
    analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "zip")
        .expect("zip check present")
}

fn finding<'a>(analysis: &'a Value, key: &str) -> Option<&'a Value> {
    analysis["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["finding_key"] == key)
}

fn zip_finding_keys(analysis: &Value) -> Vec<String> {
    analysis["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["finding_key"].as_str())
        .filter(|key| key.starts_with("zip:"))
        .map(str::to_string)
        .collect()
}

fn limitation_codes(analysis: &Value) -> Vec<String> {
    analysis["coverage"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|limitation| limitation["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn benign_zip_is_listed_verified_and_clean() {
    let temp = tempfile::tempdir().unwrap();
    let text = "plain documentation line\n".repeat(80);
    let bytes = build_zip(&[
        Item::File("readme.txt", b"hello", CompressionMethod::Stored),
        Item::Dir("docs/"),
        Item::File(
            "docs/guide.txt",
            text.as_bytes(),
            CompressionMethod::Deflated,
        ),
    ]);
    let analysis = scan(temp.path(), "bundle.zip", &bytes);

    assert_eq!(analysis["sample"]["format"]["id"], "zip");
    assert_eq!(zip_check(&analysis)["status"], "ok");
    assert!(zip_finding_keys(&analysis).is_empty());
    assert!(limitation_codes(&analysis).is_empty());
    assert_eq!(analysis["coverage"]["complete"], true);
    assert_eq!(analysis["verdict"]["value"], "clean");

    let meta = &analysis["metadata"]["zip"];
    assert_eq!(meta["declared_entries"], 3);
    assert_eq!(meta["listed"], true);
    assert_eq!(meta["encrypted_entries"], 0);
    let entries = meta["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0]["name"], "readme.txt");
    assert_eq!(entries[0]["compression"], "stored");
    assert_eq!(entries[0]["uncompressed_size"], 5);
    assert_eq!(entries[0]["compressed_size"], 5);
    assert_eq!(entries[0]["ratio"], 1.0);
    assert_eq!(entries[0]["verified"], true);

    assert_eq!(entries[1]["name"], "docs/");
    assert_eq!(entries[1]["is_dir"], true);
    assert_eq!(entries[1]["verified"], false);

    assert_eq!(entries[2]["compression"], "deflate");
    assert_eq!(entries[2]["uncompressed_size"], text.len());
    assert_eq!(entries[2]["verified"], true);
    assert_eq!(entries[2]["encrypted"], false);
    assert_eq!(entries[2]["is_symlink"], false);
    assert!(entries[2]["ratio"].as_f64().unwrap() > 1.0);

    let expected_total = 5 + text.len() as u64;
    assert_eq!(meta["total_uncompressed_bytes"], expected_total);
}

#[test]
fn traversal_names_are_flagged_and_sanitized() {
    let temp = tempfile::tempdir().unwrap();
    let bytes = build_zip(&[
        Item::File("../evil.txt", b"x", CompressionMethod::Stored),
        Item::File("/etc/cron.d/job", b"x", CompressionMethod::Stored),
        Item::File("C:/Windows/evil.dll", b"x", CompressionMethod::Stored),
        Item::File("ok\\..\\..\\up.txt", b"x", CompressionMethod::Stored),
        Item::File("safe/..name/file..txt", b"x", CompressionMethod::Stored),
        Item::File("ctl\u{1b}[31m.txt", b"x", CompressionMethod::Stored),
    ]);
    let analysis = scan(temp.path(), "slip.zip", &bytes);

    let traversal = finding(&analysis, "zip:path_traversal").expect("traversal finding");
    assert_eq!(traversal["severity"], "medium");
    assert_eq!(traversal["confidence"], "high");
    assert_eq!(traversal["source"]["type"], "zip");
    assert_eq!(traversal["source"]["name"], "zip");
    let names: Vec<&str> = traversal["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|evidence| evidence["value"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "../evil.txt",
            "/etc/cron.d/job",
            "C:/Windows/evil.dll",
            "ok\\..\\..\\up.txt"
        ]
    );
    assert_eq!(analysis["verdict"]["value"], "suspicious");

    let entries = analysis["metadata"]["zip"]["entries"].as_array().unwrap();
    assert_eq!(entries[5]["name"], "ctl [31m.txt");
}

#[test]
fn symlink_entry_is_reported() {
    let temp = tempfile::tempdir().unwrap();
    let bytes = build_zip(&[
        Item::File("a.txt", b"a", CompressionMethod::Stored),
        Item::Symlink("link", "/etc/passwd"),
    ]);
    let analysis = scan(temp.path(), "link.zip", &bytes);
    let symlink = finding(&analysis, "zip:symlink_entry").expect("symlink finding");
    assert_eq!(symlink["severity"], "low");
    assert_eq!(symlink["evidence"][0]["value"], "link");
    let entries = analysis["metadata"]["zip"]["entries"].as_array().unwrap();
    assert_eq!(entries[1]["is_symlink"], true);
    assert_eq!(entries[1]["verified"], false);
}

#[test]
fn encrypted_entry_is_reported_and_not_decompressed() {
    let temp = tempfile::tempdir().unwrap();
    let mut bytes = build_zip(&[Item::File(
        "secret.txt",
        b"top secret payload",
        CompressionMethod::Stored,
    )]);
    // General purpose bit 0 (encrypted): local header +6, central header +8.
    patch_headers(&mut bytes, 6, 8, &[0x01, 0x00]);
    let analysis = scan(temp.path(), "locked.zip", &bytes);

    let encrypted = finding(&analysis, "zip:encrypted_entries").expect("encrypted finding");
    assert_eq!(encrypted["severity"], "info");
    let meta = &analysis["metadata"]["zip"];
    assert_eq!(meta["encrypted_entries"], 1);
    assert_eq!(meta["entries"][0]["encrypted"], true);
    assert_eq!(meta["entries"][0]["verified"], false);
    assert!(finding(&analysis, "zip:entry_integrity").is_none());
    assert_eq!(zip_check(&analysis)["status"], "ok");
}

#[test]
fn high_ratio_entry_trips_archive_limit_without_decompression() {
    let temp = tempfile::tempdir().unwrap();
    let zeros = vec![0u8; 4 * 1024 * 1024];
    let bytes = build_zip(&[Item::File("zeros.bin", &zeros, CompressionMethod::Deflated)]);
    let analysis = scan(temp.path(), "bomb.zip", &bytes);

    assert!(limitation_codes(&analysis).contains(&"ARCHIVE_LIMIT".to_string()));
    let limit = finding(&analysis, "zip:archive_limit").expect("archive limit finding");
    assert_eq!(limit["severity"], "low");
    assert_eq!(analysis["coverage"]["complete"], false);
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
    let meta = &analysis["metadata"]["zip"];
    assert_eq!(meta["listed"], true);
    assert_eq!(meta["entries"][0]["verified"], false);
    assert!(meta["entries"][0]["ratio"].as_f64().unwrap() > 100.0);
}

#[test]
fn small_compressible_entry_is_below_the_ratio_floor() {
    let temp = tempfile::tempdir().unwrap();
    let zeros = vec![0u8; 512 * 1024];
    let bytes = build_zip(&[Item::File("zeros.bin", &zeros, CompressionMethod::Deflated)]);
    let analysis = scan(temp.path(), "small.zip", &bytes);
    assert!(limitation_codes(&analysis).is_empty());
    assert!(zip_finding_keys(&analysis).is_empty());
    assert_eq!(analysis["metadata"]["zip"]["entries"][0]["verified"], true);
}

#[test]
fn declared_entry_count_over_limit_is_not_listed() {
    let temp = tempfile::tempdir().unwrap();
    write_config(temp.path(), "[archive]\nmax_entries = 3\n");
    let names = ["1.txt", "2.txt", "3.txt", "4.txt", "5.txt"];
    let items: Vec<Item<'_>> = names
        .iter()
        .map(|name| Item::File(name, b"x", CompressionMethod::Stored))
        .collect();
    let analysis = scan(temp.path(), "many.zip", &build_zip(&items));

    let meta = &analysis["metadata"]["zip"];
    assert_eq!(meta["declared_entries"], 5);
    assert_eq!(meta["listed"], false);
    assert!(meta["entries"].as_array().unwrap().is_empty());
    assert!(limitation_codes(&analysis).contains(&"ARCHIVE_LIMIT".to_string()));
    assert!(finding(&analysis, "zip:archive_limit").is_some());
}

#[test]
fn entry_and_total_size_limits_trip_archive_limit() {
    let temp = tempfile::tempdir().unwrap();
    write_config(
        temp.path(),
        "[archive]\nmax_entry_bytes = 1000\nmax_total_bytes = 1500\n",
    );
    let big = vec![b'a'; 2000];
    let analysis = scan(
        temp.path(),
        "entry.zip",
        &build_zip(&[Item::File("big.txt", &big, CompressionMethod::Stored)]),
    );
    assert!(limitation_codes(&analysis).contains(&"ARCHIVE_LIMIT".to_string()));
    assert_eq!(analysis["metadata"]["zip"]["entries"][0]["verified"], false);

    let part = vec![b'b'; 800];
    let analysis = scan(
        temp.path(),
        "total.zip",
        &build_zip(&[
            Item::File("p1.txt", &part, CompressionMethod::Stored),
            Item::File("p2.txt", &part, CompressionMethod::Stored),
        ]),
    );
    assert!(limitation_codes(&analysis).contains(&"ARCHIVE_LIMIT".to_string()));
    assert_eq!(
        analysis["metadata"]["zip"]["total_uncompressed_bytes"],
        1600
    );
}

#[test]
fn header_that_understates_size_fails_integrity() {
    let temp = tempfile::tempdir().unwrap();
    let text = "A".repeat(64 * 1024);
    let mut bytes = build_zip(&[Item::File(
        "liar.txt",
        text.as_bytes(),
        CompressionMethod::Deflated,
    )]);
    // Uncompressed size: local header +22, central header +24.
    patch_headers(&mut bytes, 22, 24, &10u32.to_le_bytes());
    let analysis = scan(temp.path(), "liar.zip", &bytes);

    let integrity = finding(&analysis, "zip:entry_integrity").expect("integrity finding");
    assert_eq!(integrity["severity"], "low");
    assert_eq!(integrity["evidence"][0]["value"], "liar.txt");
    let entry = &analysis["metadata"]["zip"]["entries"][0];
    assert_eq!(entry["uncompressed_size"], 10);
    assert_eq!(entry["verified"], false);
}

#[test]
fn truncated_archive_is_malformed() {
    let temp = tempfile::tempdir().unwrap();
    let bytes = build_zip(&[Item::File("a.txt", b"abc", CompressionMethod::Stored)]);
    let truncated = &bytes[..bytes.len() - 12];
    let analysis = scan(temp.path(), "cut.zip", truncated);

    assert_eq!(analysis["sample"]["format"]["id"], "zip");
    assert_eq!(zip_check(&analysis)["status"], "error");
    assert!(finding(&analysis, "zip:malformed_archive").is_some());
    assert!(limitation_codes(&analysis).contains(&"FORMAT_MALFORMED".to_string()));
    assert!(analysis["metadata"].get("zip").is_none());
}

#[test]
fn central_directory_is_read_from_file_when_buffer_is_truncated() {
    let temp = tempfile::tempdir().unwrap();
    write_config(temp.path(), "[limits]\nmax_analysis_bytes = 4096\n");
    let payload: Vec<u8> = (0..16 * 1024u32).map(|i| (i * 7 % 251) as u8).collect();
    let bytes = build_zip(&[Item::File("data.bin", &payload, CompressionMethod::Stored)]);
    let analysis = scan(temp.path(), "large.zip", &bytes);

    assert!(limitation_codes(&analysis).contains(&"ANALYSIS_BYTES_TRUNCATED".to_string()));
    assert_eq!(zip_check(&analysis)["status"], "ok");
    let meta = &analysis["metadata"]["zip"];
    assert_eq!(meta["listed"], true);
    assert_eq!(meta["entries"][0]["uncompressed_size"], payload.len());
    assert_eq!(meta["entries"][0]["verified"], true);
}
