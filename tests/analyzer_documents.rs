//! PDF, OLE, and OOXML analyzers and in-memory ZIP entry scanning
//! (spec 002 §5.7–§5.10). Every fixture is synthetic and built at runtime;
//! the VBA and PDF content is inert text that is never executed.

mod common;

use std::io::{Cursor, Write};
use std::path::Path;

use common::*;
use serde_json::Value;
use zip::write::{SimpleFileOptions, ZipWriter};

fn scan(home: &Path, sample: &Path, extra: &[&str]) -> Value {
    let mut args = vec!["--format", "json", "scan", "--no-store"];
    args.extend_from_slice(extra);
    let sample = path_str(sample);
    args.push(&sample);
    let out = nethr(home, &args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    parse_stdout(&out)["data"]["analyses"][0].clone()
}

fn keys(analysis: &Value) -> Vec<String> {
    analysis["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["finding_key"].as_str().unwrap().to_string())
        .collect()
}

fn finding<'a>(analysis: &'a Value, key: &str) -> &'a Value {
    analysis["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["finding_key"] == key)
        .unwrap_or_else(|| panic!("missing {key}: {analysis}"))
}

fn check<'a>(analysis: &'a Value, name: &str) -> Option<&'a Value> {
    analysis["coverage"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
}

fn limitation_codes(analysis: &Value) -> Vec<String> {
    analysis["coverage"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["code"].as_str().unwrap().to_string())
        .collect()
}

// ---------- Builders ----------

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// MS-OVBA container made of literal-only compressed chunks.
fn ovba(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x01];
    for chunk in data.chunks(4096) {
        let mut body = Vec::new();
        for group in chunk.chunks(8) {
            body.push(0x00);
            body.extend_from_slice(group);
        }
        let header = 0xB000u16 | ((body.len() + 2 - 3) as u16 & 0x0FFF);
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(&body);
    }
    out
}

fn dir_record(dir: &mut Vec<u8>, id: u16, data: &[u8]) {
    dir.extend_from_slice(&id.to_le_bytes());
    dir.extend_from_slice(&(data.len() as u32).to_le_bytes());
    dir.extend_from_slice(data);
}

/// A compound file with a VBA project holding one module, plus optional
/// extra streams at the root.
fn vba_cfb(source: &str, extra_streams: &[(&str, &[u8])]) -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    file.create_storage("/Macros").unwrap();
    file.create_storage("/Macros/VBA").unwrap();
    let mut dir = Vec::new();
    dir.extend_from_slice(&0x0009u16.to_le_bytes());
    dir.extend_from_slice(&4u32.to_le_bytes());
    dir.extend_from_slice(&[0; 6]);
    dir_record(&mut dir, 0x0019, b"Module1");
    dir_record(&mut dir, 0x001A, b"Module1");
    dir_record(&mut dir, 0x0031, &16u32.to_le_bytes());
    dir_record(&mut dir, 0x002B, &[]);
    dir_record(&mut dir, 0x0010, &[]);
    file.create_stream("/Macros/VBA/dir")
        .unwrap()
        .write_all(&ovba(&dir))
        .unwrap();
    let mut module = vec![0xAA; 16]; // performance cache before the source
    module.extend_from_slice(&ovba(source.as_bytes()));
    file.create_stream("/Macros/VBA/Module1")
        .unwrap()
        .write_all(&module)
        .unwrap();
    for (name, data) in extra_streams {
        file.create_stream(format!("/{name}"))
            .unwrap()
            .write_all(data)
            .unwrap();
    }
    file.flush().unwrap();
    file.into_inner().into_inner()
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

const MACRO_SOURCE: &str = "Attribute VB_Name = \"Module1\"\r\n\
' Shell(\"in a comment\") is ignored\r\n\
Sub AutoOpen()\r\n\
    CreateObject(\"WScript.Shell\").Run \"powershell -nop -w hidden\"\r\n\
End Sub\r\n";

// ---------- PDF ----------

#[test]
fn pdf_names_raw_obfuscated_and_in_object_streams() {
    let temp = tempfile::tempdir().unwrap();
    let hidden = zlib(b"<</S/Launch/F(x.exe)>> <</Type/EmbeddedFile>>");
    let mut pdf = b"%PDF-1.7\n1 0 obj <</Type/Catalog/OpenAction 2 0 R/Names<</J#61vaScript 3 0 R>>>> endobj\n".to_vec();
    pdf.extend_from_slice(
        format!(
            "4 0 obj <</Type/ObjStm/N 2/First 8/Filter/FlateDecode/Length {}>>\nstream\n",
            hidden.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&hidden);
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer <</Root 1 0 R>>\n%%EOF\n");
    let sample = write_bytes(temp.path(), "doc.pdf", &pdf);
    let analysis = scan(temp.path(), &sample, &[]);
    assert_eq!(analysis["sample"]["format"]["id"], "pdf");
    assert_eq!(check(&analysis, "pdf").unwrap()["status"], "ok");
    let found = keys(&analysis);
    for key in [
        "document:pdf.auto_action",
        "document:pdf.embedded_file",
        "document:pdf.javascript",
        "document:pdf.launch_action",
        "document:pdf.name_obfuscation",
    ] {
        assert!(found.contains(&key.to_string()), "{key}: {found:?}");
    }
    let js = finding(&analysis, "document:pdf.javascript");
    assert_eq!(js["source"]["type"], "document");
    assert_eq!(js["source"]["name"], "pdf");
    assert_eq!(js["evidence"][0]["value"], "/J#61vaScript");
    assert!(js["evidence"][0]["offset"].is_u64());
    let launch = finding(&analysis, "document:pdf.launch_action");
    assert!(
        launch["evidence"][0]["offset"].is_null(),
        "inside an object stream"
    );
    assert_eq!(analysis["verdict"]["value"], "suspicious");
    assert!(analysis["coverage"]["complete"].as_bool().unwrap());
    assert!(!limitation_codes(&analysis).contains(&"FORMAT_ANALYZER_UNAVAILABLE".to_string()));
}

#[test]
fn pdf_benign_and_undecodable_object_stream() {
    let temp = tempfile::tempdir().unwrap();
    let benign = write_bytes(
        temp.path(),
        "plain.pdf",
        b"%PDF-1.4\n1 0 obj <</Type/Catalog/Pages 2 0 R>> endobj\n%%EOF\n",
    );
    let analysis = scan(temp.path(), &benign, &[]);
    assert!(keys(&analysis).is_empty());
    assert_eq!(analysis["verdict"]["value"], "clean");

    let odd = write_bytes(
        temp.path(),
        "hex.pdf",
        b"%PDF-1.4\n4 0 obj <</Type/ObjStm/Filter/ASCIIHexDecode/Length 4>>\nstream\n2F4A\nendstream endobj\n",
    );
    let analysis = scan(temp.path(), &odd, &[]);
    assert!(limitation_codes(&analysis).contains(&"PDF_STREAM_LIMIT".to_string()));
    assert_eq!(analysis["coverage"]["complete"], false);
    assert_eq!(analysis["verdict"]["value"], "inconclusive");

    let corrupt = write_bytes(
        temp.path(),
        "bad.pdf",
        b"%PDF-1.4\n4 0 obj <</Type/ObjStm/Filter/FlateDecode/Length 4>>\nstream\nnope\nendstream endobj\n",
    );
    let analysis = scan(temp.path(), &corrupt, &[]);
    assert!(limitation_codes(&analysis).contains(&"PDF_STREAM_LIMIT".to_string()));
}

// ---------- OLE ----------

#[test]
fn ole_vba_macros_autoexec_and_package() {
    let temp = tempfile::tempdir().unwrap();
    let bytes = vba_cfb(MACRO_SOURCE, &[("\u{1}Ole10Native", b"embedded")]);
    let sample = write_bytes(temp.path(), "legacy.doc", &bytes);
    let analysis = scan(temp.path(), &sample, &[]);
    assert_eq!(analysis["sample"]["format"]["id"], "ole");
    assert_eq!(check(&analysis, "ole").unwrap()["status"], "ok");
    let mut found = keys(&analysis);
    found.sort();
    assert_eq!(
        found,
        [
            "document:ole.embedded_package",
            "document:vba.autoexec",
            "document:vba.macros",
            "document:vba.suspicious_call",
        ]
    );
    let autoexec = finding(&analysis, "document:vba.autoexec");
    assert_eq!(autoexec["severity"], "medium");
    assert_eq!(autoexec["evidence"][0]["value"], "Module1: Sub AutoOpen()");
    let calls = finding(&analysis, "document:vba.suspicious_call");
    assert_eq!(
        calls["evidence"].as_array().unwrap().len(),
        1,
        "comment line ignored"
    );
    assert_eq!(analysis["verdict"]["value"], "suspicious");
    assert!(analysis["coverage"]["complete"].as_bool().unwrap());
}

#[test]
fn ole_encrypted_malformed_and_broken_vba() {
    let temp = tempfile::tempdir().unwrap();
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    file.create_stream("/EncryptedPackage")
        .unwrap()
        .write_all(b"x")
        .unwrap();
    file.flush().unwrap();
    let encrypted = write_bytes(temp.path(), "enc.docx", &file.into_inner().into_inner());
    let analysis = scan(temp.path(), &encrypted, &[]);
    assert_eq!(keys(&analysis), ["document:ole.encrypted_package"]);
    assert_eq!(analysis["verdict"]["value"], "clean");

    let mut junk = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    junk.extend_from_slice(&[0x41; 600]);
    let malformed = write_bytes(temp.path(), "bad.xls", &junk);
    let analysis = scan(temp.path(), &malformed, &[]);
    assert_eq!(keys(&analysis), ["document:ole.malformed"]);
    assert_eq!(check(&analysis, "ole").unwrap()["status"], "error");
    assert!(limitation_codes(&analysis).contains(&"FORMAT_MALFORMED".to_string()));

    // A module stream whose source is not a valid MS-OVBA container.
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    file.create_storage("/VBA").unwrap();
    let mut dir = Vec::new();
    dir_record(&mut dir, 0x0019, b"M");
    dir_record(&mut dir, 0x001A, b"M");
    dir_record(&mut dir, 0x0031, &0u32.to_le_bytes());
    file.create_stream("/VBA/dir")
        .unwrap()
        .write_all(&ovba(&dir))
        .unwrap();
    file.create_stream("/VBA/M")
        .unwrap()
        .write_all(b"\x07garbage")
        .unwrap();
    file.flush().unwrap();
    let broken = write_bytes(temp.path(), "broken.doc", &file.into_inner().into_inner());
    let analysis = scan(temp.path(), &broken, &[]);
    assert_eq!(keys(&analysis), ["document:vba.macros"]);
    assert!(limitation_codes(&analysis).contains(&"VBA_SOURCE_UNREADABLE".to_string()));
    assert_eq!(analysis["verdict"]["value"], "inconclusive");
}

// ---------- OOXML ----------

#[test]
fn ooxml_macros_remote_template_dde_activex_embeddings() {
    let temp = tempfile::tempdir().unwrap();
    let vba = vba_cfb(MACRO_SOURCE, &[]);
    let rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="http://templates.invalid/t.dotm" TargetMode="External"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.invalid/" TargetMode="External"/></Relationships>"#;
    let document = br#"<w:document><w:body><w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> DDEAUTO nethr-inert "placeholder" </w:instrText></w:r></w:p></w:body></w:document>"#;
    let bytes = zip_bytes(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", document),
        ("word/_rels/settings.xml.rels", rels),
        ("word/vbaProject.bin", &vba),
        ("word/activeX/activeX1.xml", b"<ax/>"),
        ("word/embeddings/oleObject1.bin", b"ole"),
    ]);
    let sample = write_bytes(temp.path(), "report.docm", &bytes);
    let analysis = scan(temp.path(), &sample, &[]);
    assert_eq!(analysis["sample"]["format"]["id"], "zip");
    assert_eq!(check(&analysis, "ooxml").unwrap()["status"], "ok");
    let found = keys(&analysis);
    for key in [
        "document:ooxml.activex",
        "document:ooxml.dde_field",
        "document:ooxml.external_relationship",
        "document:ooxml.ole_embedding",
        "document:vba.autoexec",
        "document:vba.macros",
        "document:vba.suspicious_call",
    ] {
        assert!(found.contains(&key.to_string()), "{key}: {found:?}");
    }
    let external = finding(&analysis, "document:ooxml.external_relationship");
    assert_eq!(
        external["evidence"].as_array().unwrap().len(),
        1,
        "hyperlink not reported"
    );
    assert!(
        external["evidence"][0]["value"]
            .as_str()
            .unwrap()
            .contains("http://templates.invalid/t.dotm")
    );
    assert_eq!(
        finding(&analysis, "document:vba.autoexec")["source"]["name"],
        "ooxml"
    );
    assert_eq!(analysis["verdict"]["value"], "suspicious");

    // A plain ZIP has no ooxml check.
    let plain = write_bytes(temp.path(), "plain.zip", &zip_bytes(&[("a.txt", b"hello")]));
    let analysis = scan(temp.path(), &plain, &[]);
    assert!(check(&analysis, "ooxml").is_none());
    assert!(check(&analysis, "zip-entries").is_some());
}

// ---------- ZIP entries ----------

#[test]
fn zip_entries_are_scanned_in_memory() {
    let temp = tempfile::tempdir().unwrap();
    write_rule(
        temp.path(),
        "entry.yar",
        "rule entry_marker { meta: nethr_severity = \"critical\" strings: $a = \"nethr-entry-marker\" condition: $a }\n",
    );
    let list = write_text(
        temp.path(),
        "hashes.txt",
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9\n",
    );
    write_config(
        temp.path(),
        &format!(
            "[engines.hashdb]\nenabled = true\npaths = ['{}']\n",
            path_str(&list).replace('\\', "/")
        ),
    );
    let encoded = "powershell -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA";
    let bytes = zip_bytes(&[
        ("docs/", b""),
        ("readme.txt", b"nothing"),
        ("payload.bin", b"xx nethr-entry-marker xx"),
        ("run.ps1", encoded.as_bytes()),
        ("hello.txt", b"hello world"),
    ]);
    let sample = write_bytes(temp.path(), "bundle.zip", &bytes);
    let analysis = scan(temp.path(), &sample, &[]);
    let entries = check(&analysis, "zip-entries").unwrap();
    assert_eq!(entries["status"], "ok");
    assert_eq!(entries["detail"], "4 entry(ies) scanned in memory");
    let found = keys(&analysis);
    assert!(
        found.contains(&"yara:entry_marker#entry:2".to_string()),
        "{found:?}"
    );
    assert!(
        found.contains(&"script:powershell.encoded_command#entry:3".to_string()),
        "{found:?}"
    );
    assert!(
        found.contains(
            &"hashdb:sha256:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9#entry:4"
                .to_string()
        ),
        "{found:?}"
    );
    let yara = finding(&analysis, "yara:entry_marker#entry:2");
    assert_eq!(yara["severity"], "critical");
    assert_eq!(yara["evidence"][0]["kind"], "archive_entry");
    assert_eq!(yara["evidence"][0]["value"], "payload.bin");
    assert_eq!(yara["evidence"][1]["offset"], 3, "offset inside the entry");
    assert_eq!(analysis["verdict"]["value"], "malicious");
    assert!(analysis["coverage"]["complete"].as_bool().unwrap());

    // Nothing was written next to the sample.
    let names: Vec<String> = std::fs::read_dir(temp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        !names.iter().any(|n| n == "payload.bin" || n == "run.ps1"),
        "{names:?}"
    );

    // Engines that are not selected do not run per entry either.
    let analysis = scan(temp.path(), &sample, &["--engines", "none"]);
    let found = keys(&analysis);
    assert!(
        !found
            .iter()
            .any(|k| k.starts_with("yara:") || k.starts_with("hashdb:")),
        "{found:?}"
    );
    assert!(found.contains(&"script:powershell.encoded_command#entry:3".to_string()));
}

#[test]
fn zip_entry_budget_and_guards() {
    let temp = tempfile::tempdir().unwrap();
    write_config(temp.path(), "[limits]\nmax_analysis_bytes = 4096\n");
    let big = vec![b'a'; 3000];
    let bytes = zip_bytes(&[
        ("one.txt", &big),
        ("two.txt", &big),
        ("three.txt", b"small"),
    ]);
    let sample = write_bytes(temp.path(), "budget.zip", &bytes);
    let analysis = scan(temp.path(), &sample, &[]);
    assert_eq!(
        check(&analysis, "zip-entries").unwrap()["detail"],
        "2 entry(ies) scanned in memory"
    );
    assert!(limitation_codes(&analysis).contains(&"ARCHIVE_ENTRIES_NOT_SCANNED".to_string()));
    assert_eq!(analysis["coverage"]["complete"], false);

    // A LIM-009 guard trip disables entry scanning entirely.
    write_config(temp.path(), "[archive]\nmax_entries = 1\n");
    let analysis = scan(temp.path(), &sample, &[]);
    assert!(check(&analysis, "zip-entries").is_none());
    assert!(limitation_codes(&analysis).contains(&"ARCHIVE_LIMIT".to_string()));
}
