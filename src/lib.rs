//! NETHR — static malware analysis engine (library).
//!
//! The library contains the synchronous analysis core: format identification,
//! strings/indicators, PE/ELF metadata, YARA-X scanning, verdict policy, SQLite
//! persistence, and reporting. The CLI and MCP adapters are thin layers.

#![forbid(unsafe_code)]

pub mod analyze;
pub mod app;
pub mod cli;
pub mod config;
pub mod domain;
pub mod engines;
pub mod error;
pub mod mcp;
pub mod pipeline;
pub mod quarantine;
pub mod report;
pub mod rules;
pub mod sandbox;
pub mod security;
pub mod storage;
pub mod verdict;
