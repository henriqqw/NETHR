#![allow(dead_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nethr")
}

pub fn nethr(home: &Path, args: &[&str]) -> Output {
    nethr_env(home, args, &[], &[])
}

pub fn nethr_env(home: &Path, args: &[&str], envs: &[(&str, &str)], remove: &[&str]) -> Output {
    let mut command = Command::new(bin());
    command.arg("--home").arg(home).args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    for key in remove {
        command.env_remove(key);
    }
    command.output().expect("failed to run nethr")
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

pub fn parse_stdout(output: &Output) -> Value {
    let text = stdout(output);
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "stdout is not valid JSON: {err}\nstdout:\n{text}\nstderr:\n{}",
            stderr(output)
        )
    })
}

pub fn write_bytes(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(bytes).unwrap();
    path
}

pub fn write_text(dir: &Path, name: &str, text: &str) -> PathBuf {
    write_bytes(dir, name, text.as_bytes())
}

pub fn write_config(home: &Path, toml: &str) -> PathBuf {
    write_text(home, "config.toml", toml)
}

pub fn write_rule(home: &Path, name: &str, rule: &str) -> PathBuf {
    write_text(&home.join("rules"), name, rule)
}

pub fn path_str(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

pub fn normalize_deterministic(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for key in [
                "analysis_id",
                "created_at",
                "duration_ms",
                "input_path",
                "id",
            ] {
                if map.contains_key(key) {
                    match key {
                        "analysis_id" | "created_at" => {
                            map.insert(key.to_string(), Value::String("<normalized>".to_string()));
                        }
                        "duration_ms" => {
                            map.insert(key.to_string(), Value::Number(0.into()));
                        }
                        "input_path" | "id" => {
                            map.insert(key.to_string(), Value::String("<normalized>".to_string()));
                        }
                        _ => {}
                    }
                }
            }
            for child in map.values_mut() {
                normalize_deterministic(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                normalize_deterministic(item);
            }
        }
        _ => {}
    }
}
