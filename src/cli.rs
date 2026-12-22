//! Thin CLI adapter: argument parsing, output writing, and exit codes.

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{ArgAction, Args, Parser, Subcommand};
use serde_json::json;

use crate::app::{self, FailOn, HashParams, ScanParams};
use crate::config::{Config, load_config, parse_engine_selection, resolve_home};
use crate::domain::{TOOL_NAME, TOOL_VERSION, VerdictValue};
use crate::error::{self, NethrError, Result};
use crate::quarantine;
use crate::report;
use crate::security::{sanitize_inline, validate_input_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Text,
    Json,
    Markdown,
    Html,
}

#[derive(Parser)]
#[command(
    name = "nethr",
    version = TOOL_VERSION,
    disable_version_flag = true,
    about = "NETHR - static malware analysis engine",
    long_about = None
)]
struct Cli {
    /// Configuration file (default: NETHR_CONFIG or <home>/config.toml)
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Data directory (default: NETHR_HOME or the platform local data directory)
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    /// Output format (valid values depend on the command)
    #[arg(long, global = true, value_name = "FORMAT")]
    format: Option<String>,
    /// Disable color output (no color is emitted in this build)
    #[arg(long = "no-color", global = true, action = ArgAction::SetTrue)]
    no_color: bool,
    /// Suppress non-error informational output
    #[arg(long, global = true, action = ArgAction::SetTrue)]
    quiet: bool,
    /// Enable verbose diagnostics on stderr
    #[arg(long, global = true, action = ArgAction::SetTrue)]
    verbose: bool,
    /// Print the version (text, or JSON with --format json)
    #[arg(long, action = ArgAction::SetTrue)]
    version: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Analyze files and directories without executing samples
    Scan(ScanArgs),
    /// Compute file hashes
    Hash(HashArgs),
    /// List persisted analyses
    History(HistoryArgs),
    /// Re-render a persisted analysis
    Report(ReportArgs),
    /// Engine status and configuration
    Engines(EnginesArgs),
    /// Manage the installed YARA rule sets
    Rules(RulesArgs),
    /// Local quarantine store (copies are never executed)
    Quarantine(QuarantineArgs),
    /// Opt-in dynamic analysis on an operator-run CAPE sandbox
    Sandbox(SandboxArgs),
    /// Model Context Protocol server
    Mcp(McpArgs),
}

#[derive(Args)]
struct McpArgs {
    #[command(subcommand)]
    command: McpCommand,
}

#[derive(Subcommand)]
enum McpCommand {
    /// Serve MCP over stdio (stdout is the protocol; logs go to stderr)
    Serve {
        /// Transport; only "stdio" exists (HTTP needs its own ADR)
        #[arg(long, value_name = "TRANSPORT", default_value = "stdio")]
        transport: String,
        /// Directory the tools may read; required, repeatable
        #[arg(long = "allow-root", value_name = "DIR", action = ArgAction::Append)]
        allow_root: Vec<PathBuf>,
        /// Enable mutating tools (nethr_rules_update)
        #[arg(long = "allow-mutations", action = ArgAction::SetTrue)]
        allow_mutations: bool,
    },
}

#[derive(Args)]
struct SandboxArgs {
    #[command(subcommand)]
    command: SandboxCommand,
}

#[derive(Subcommand)]
enum SandboxCommand {
    /// Submit one file to the configured CAPE instance (needs --confirm)
    Submit {
        #[arg(required_unless_present = "quarantined", value_name = "PATH")]
        path: Option<PathBuf>,
        /// Submit a quarantined object by SHA-256 instead of PATH
        #[arg(long, value_name = "SHA256", conflicts_with = "path")]
        quarantined: Option<String>,
        /// Required on every run: the sample will be detonated by the backend
        #[arg(long, action = ArgAction::SetTrue)]
        confirm: bool,
        /// Guest network: none | simulated | internet
        #[arg(long, value_name = "MODE")]
        network: Option<String>,
        /// Allow network mode internet for this run
        #[arg(long = "allow-network", action = ArgAction::SetTrue)]
        allow_network: bool,
        /// CAPE analysis timeout in seconds (1..=1800)
        #[arg(long, value_name = "SECONDS")]
        timeout: Option<u64>,
        #[arg(long, value_name = "LIST", default_value = "auto")]
        engines: String,
        #[arg(long = "rules-dir", value_name = "DIR", action = ArgAction::Append)]
        rules_dir: Vec<PathBuf>,
        #[arg(long = "no-store", action = ArgAction::SetTrue)]
        no_store: bool,
        #[arg(long = "fail-on", value_name = "VERDICT", default_value = "never")]
        fail_on: String,
    },
}

#[derive(Args)]
struct QuarantineArgs {
    #[command(subcommand)]
    command: QuarantineCommand,
}

#[derive(Subcommand)]
enum QuarantineCommand {
    /// Copy a file into the quarantine store
    Add {
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Delete the original after a verified copy (re-hashed first)
        #[arg(long = "move", action = ArgAction::SetTrue)]
        move_original: bool,
        /// Free-text note stored with the entry (max 1024 bytes)
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
    /// List quarantined objects
    List,
    /// Show one quarantined object
    Show {
        #[arg(value_name = "SHA256")]
        sha256: String,
    },
    /// Copy a quarantined object to a new path (never overwrites)
    Restore {
        #[arg(value_name = "SHA256")]
        sha256: String,
        #[arg(long, value_name = "PATH")]
        to: PathBuf,
    },
    /// Delete a quarantined object and its metadata
    Delete {
        #[arg(value_name = "SHA256")]
        sha256: String,
        /// Confirm the deletion
        #[arg(long, action = ArgAction::SetTrue)]
        yes: bool,
    },
}

#[derive(Args)]
struct RulesArgs {
    #[command(subcommand)]
    command: RulesCommand,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Validate and atomically install a YARA rule set from a directory or URL
    Update {
        /// Source: a local directory, or an https:// URL (requires --sha256)
        #[arg(long, value_name = "DIR|URL")]
        from: String,
        /// Expected SHA-256 of the downloaded file (URL sources only)
        #[arg(long, value_name = "HEX")]
        sha256: Option<String>,
        /// Install into this base directory instead of <home>/rules
        #[arg(long = "rules-dir", value_name = "DIR")]
        rules_dir: Option<PathBuf>,
    },
}

#[derive(Args)]
struct ScanArgs {
    #[arg(required_unless_present = "quarantined", value_name = "PATH")]
    paths: Vec<PathBuf>,
    /// Scan a quarantined object by SHA-256 instead of PATH arguments
    #[arg(long, value_name = "SHA256", conflicts_with = "paths")]
    quarantined: Option<String>,
    #[arg(short = 'r', long, action = ArgAction::SetTrue)]
    recursive: bool,
    #[arg(long = "ignore-glob", value_name = "PATTERN", action = ArgAction::Append)]
    ignore_glob: Vec<String>,
    #[arg(long, value_name = "LIST", default_value = "auto")]
    engines: String,
    #[arg(long = "rules-dir", value_name = "DIR", action = ArgAction::Append)]
    rules_dir: Vec<PathBuf>,
    #[arg(long = "no-store", action = ArgAction::SetTrue)]
    no_store: bool,
    #[arg(long = "fail-on", value_name = "VERDICT", default_value = "never")]
    fail_on: String,
    #[arg(long = "max-file-bytes", value_name = "N")]
    max_file_bytes: Option<u64>,
    #[arg(long = "max-files", value_name = "N")]
    max_files: Option<usize>,
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output: Option<PathBuf>,
    #[arg(long, action = ArgAction::SetTrue)]
    force: bool,
}

#[derive(Args)]
struct HashArgs {
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,
    #[arg(long, action = ArgAction::SetTrue)]
    recursive: bool,
    #[arg(long = "ignore-glob", value_name = "PATTERN", action = ArgAction::Append)]
    ignore_glob: Vec<String>,
    #[arg(long, value_name = "LIST", default_value = "sha256")]
    algorithms: String,
    #[arg(long = "max-file-bytes", value_name = "N")]
    max_file_bytes: Option<u64>,
    #[arg(long = "max-files", value_name = "N")]
    max_files: Option<usize>,
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output: Option<PathBuf>,
    #[arg(long, action = ArgAction::SetTrue)]
    force: bool,
}

#[derive(Args)]
struct HistoryArgs {
    #[arg(long, value_name = "N", default_value_t = 20)]
    limit: usize,
    #[arg(long, value_name = "N", default_value_t = 0)]
    offset: usize,
    #[arg(long, value_name = "VERDICT")]
    verdict: Option<String>,
}

#[derive(Args)]
struct ReportArgs {
    #[arg(value_name = "ANALYSIS_ID")]
    analysis_id: String,
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output: Option<PathBuf>,
    #[arg(long, action = ArgAction::SetTrue)]
    force: bool,
}

#[derive(Args)]
struct EnginesArgs {
    #[command(subcommand)]
    command: EnginesCommand,
}

#[derive(Subcommand)]
enum EnginesCommand {
    /// Show engine availability and configuration
    Status {
        /// Probe ClamAV availability and discover its version
        #[arg(long = "check-clamav", action = ArgAction::SetTrue)]
        check_clamav: bool,
    },
}

fn raw_format_is_json(raw: &[String]) -> bool {
    let mut iter = raw.iter();
    while let Some(arg) = iter.next() {
        if arg == "--format=json" {
            return true;
        }
        if arg == "--format"
            && let Some(value) = iter.next()
            && value.eq_ignore_ascii_case("json")
        {
            return true;
        }
    }
    false
}

fn init_logging(verbose: bool) {
    if !verbose {
        return;
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("nethr=debug"));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}

fn emit_error(err: &NethrError, json_mode: bool) -> i32 {
    if json_mode {
        let doc = err.document();
        let mut text = serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string());
        text.push('\n');
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(text.as_bytes());
        let _ = stdout.flush();
    } else {
        eprintln!(
            "nethr: error[{}]: {}",
            err.code,
            sanitize_inline(&err.message)
        );
    }
    err.exit_code
}

fn parse_format(
    value: Option<&str>,
    allow_json: bool,
    allow_markdown: bool,
    allow_html: bool,
    default: Format,
) -> Result<Format> {
    let Some(raw) = value else {
        return Ok(default);
    };
    match raw {
        "text" => Ok(Format::Text),
        "json" if allow_json => Ok(Format::Json),
        "markdown" if allow_markdown => Ok(Format::Markdown),
        "html" if allow_html => Ok(Format::Html),
        "html" => Err(NethrError::usage(
            "HTML output is available only for scan and report",
        )),
        other => Err(NethrError::usage_with(
            "invalid value for --format",
            json!({ "value": other }),
        )),
    }
}

fn prepare(cli: &Cli) -> Result<(Config, PathBuf)> {
    let home = resolve_home(cli.home.as_deref())?;
    let config = load_config(cli.config.as_deref(), &home)?;
    Ok((config, home))
}

fn atomic_write(path: &Path, content: &str, force: bool) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(NethrError::usage("--output must not be empty"));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        NethrError::usage_with(
            "invalid --output path",
            json!({ "path": path.display().to_string() }),
        )
    })?;
    let tmp_path = parent.join(format!(
        ".{}.nethr-{}.tmp",
        file_name.to_string_lossy(),
        uuid::Uuid::now_v7()
    ));
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
    {
        Ok(file) => file,
        Err(err) => {
            return Err(NethrError::io_path(
                "create temporary output file",
                tmp_path.display().to_string(),
                &err,
            ));
        }
    };
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(NethrError::io_path(
            "write temporary output file",
            tmp_path.display().to_string(),
            &err,
        ));
    }
    drop(file);
    if path.exists() {
        if !force {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(NethrError::usage_with(
                "output file already exists; pass --force to overwrite",
                json!({ "path": path.display().to_string() }),
            ));
        }
        if let Err(err) = std::fs::remove_file(path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(NethrError::io_path(
                "replace output file",
                path.display().to_string(),
                &err,
            ));
        }
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(NethrError::io_path(
            "rename temporary output file",
            path.display().to_string(),
            &err,
        ));
    }
    Ok(())
}

fn emit_output(content: &str, output: Option<&Path>, force: bool, _quiet: bool) -> Result<()> {
    if let Some(path) = output {
        validate_input_path(path)?;
        return atomic_write(path, content, force);
    }
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(content.as_bytes()).map_err(|err| {
        NethrError::io(
            "could not write to stdout",
            json!({ "error": err.to_string() }),
        )
    })?;
    stdout.flush().map_err(|err| {
        NethrError::io(
            "could not flush stdout",
            json!({ "error": err.to_string() }),
        )
    })?;
    Ok(())
}

fn run_version(cli: &Cli) -> i32 {
    let json_requested = matches!(cli.format.as_deref(), Some("json"));
    let format = match parse_format(cli.format.as_deref(), true, false, false, Format::Text) {
        Ok(format) => format,
        Err(err) => return emit_error(&err, json_requested),
    };
    if cli.command.is_some() {
        let err = NethrError::usage("--version cannot be combined with a command");
        return emit_error(&err, json_requested);
    }
    let content = match format {
        Format::Json => match report::render_version_json(None) {
            Ok(text) => text,
            Err(err) => return emit_error(&err, true),
        },
        _ => format!("{TOOL_NAME} {TOOL_VERSION}\n"),
    };
    match emit_output(&content, None, false, cli.quiet) {
        Ok(()) => 0,
        Err(err) => emit_error(&err, format == Format::Json),
    }
}

fn execute(cli: &Cli, command: &Command) -> Result<i32> {
    match command {
        Command::Scan(args) => {
            let format = parse_format(cli.format.as_deref(), true, false, true, Format::Text)?;
            let (config, home) = prepare(cli)?;
            let engine_selection = parse_engine_selection(&args.engines)?;
            let fail_on = FailOn::parse(&args.fail_on).ok_or_else(|| {
                NethrError::usage_with(
                    "invalid value for --fail-on",
                    json!({ "value": args.fail_on }),
                )
            })?;
            let paths = match &args.quarantined {
                Some(digest) => vec![quarantine::object_path(&home, digest)?],
                None => args.paths.clone(),
            };
            let params = ScanParams {
                paths,
                recursive: args.recursive,
                ignore_globs: args.ignore_glob.clone(),
                engine_selection,
                rules_dirs: args.rules_dir.clone(),
                no_store: args.no_store,
                fail_on,
                max_file_bytes: args.max_file_bytes,
                max_files: args.max_files,
            };
            let outcome = app::scan(params, &config, &home)?;
            if let (Some(digest), false) = (&args.quarantined, args.no_store)
                && let Some(crate::domain::ScanJsonItem::Analysis(analysis)) =
                    outcome.data.analyses.first()
            {
                quarantine::record_analysis(&home, digest, &analysis.analysis_id)?;
            }
            let content = match format {
                Format::Json => report::render_scan_json(&outcome.data)?,
                Format::Text => report::render_scan_text(&outcome.data),
                Format::Html => report::html::render_scan_html(&outcome.data),
                _ => return Err(NethrError::usage("unsupported output format")),
            };
            emit_output(&content, args.output.as_deref(), args.force, cli.quiet)?;
            Ok(outcome.exit_code)
        }
        Command::Hash(args) => {
            let format = parse_format(cli.format.as_deref(), true, false, false, Format::Text)?;
            let (config, _home) = prepare(cli)?;
            let algorithms = app::parse_algorithms(&args.algorithms)?;
            let params = HashParams {
                paths: args.paths.clone(),
                recursive: args.recursive,
                ignore_globs: args.ignore_glob.clone(),
                algorithms,
                max_file_bytes: args.max_file_bytes,
                max_files: args.max_files,
            };
            let outcome = app::hash(params, &config)?;
            let content = match format {
                Format::Json => report::render_hash_json(&outcome.data)?,
                Format::Text => report::render_hash_text(&outcome.data),
                _ => return Err(NethrError::usage("unsupported output format")),
            };
            emit_output(&content, args.output.as_deref(), args.force, cli.quiet)?;
            Ok(outcome.exit_code)
        }
        Command::History(args) => {
            let format = parse_format(cli.format.as_deref(), true, false, false, Format::Text)?;
            if args.limit == 0 || args.limit > 200 {
                return Err(NethrError::usage_with(
                    "--limit must be between 1 and 200",
                    json!({ "value": args.limit }),
                ));
            }
            let verdict = match args.verdict.as_deref() {
                None => None,
                Some(value) => Some(VerdictValue::from_db(value).ok_or_else(|| {
                    NethrError::usage_with("invalid value for --verdict", json!({ "value": value }))
                })?),
            };
            let (_config, home) = prepare(cli)?;
            let data = app::history(&home, args.limit, args.offset, verdict)?;
            let content = match format {
                Format::Json => report::render_history_json(&data)?,
                Format::Text => report::render_history_text(&data),
                _ => return Err(NethrError::usage("unsupported output format")),
            };
            emit_output(&content, None, false, cli.quiet)?;
            Ok(0)
        }
        Command::Report(args) => {
            let format = parse_format(cli.format.as_deref(), true, true, true, Format::Markdown)?;
            let (_config, home) = prepare(cli)?;
            let analysis = app::report(&home, &args.analysis_id)?;
            let content = match format {
                Format::Json => report::render_analysis_json(&analysis)?,
                Format::Markdown => report::render_analysis_markdown(&analysis),
                Format::Html => report::html::render_analysis_html(&analysis),
                _ => return Err(NethrError::usage("unsupported output format")),
            };
            emit_output(&content, args.output.as_deref(), args.force, cli.quiet)?;
            Ok(0)
        }
        Command::Engines(engines) => match &engines.command {
            EnginesCommand::Status { check_clamav } => {
                let format = parse_format(cli.format.as_deref(), true, false, false, Format::Text)?;
                let (config, home) = prepare(cli)?;
                let entries = app::engines_status(&config, &home, *check_clamav)?;
                let content = match format {
                    Format::Json => report::render_engines_json(&entries)?,
                    Format::Text => report::render_engines_text(&entries),
                    _ => return Err(NethrError::usage("unsupported output format")),
                };
                emit_output(&content, None, false, cli.quiet)?;
                Ok(0)
            }
        },
        Command::Mcp(mcp) => match &mcp.command {
            McpCommand::Serve {
                transport,
                allow_root,
                allow_mutations,
            } => {
                if transport != "stdio" {
                    return Err(NethrError::usage_with(
                        "only the stdio transport is available",
                        json!({ "value": sanitize_inline(transport) }),
                    ));
                }
                if cli.format.is_some() {
                    return Err(NethrError::usage(
                        "--format is not accepted by mcp serve; stdout is the MCP protocol",
                    ));
                }
                if allow_root.is_empty() {
                    return Err(NethrError::usage(
                        "at least one --allow-root is required for mcp serve",
                    ));
                }
                let home = resolve_home(cli.home.as_deref())?;
                crate::mcp::serve(crate::mcp::ServeOptions {
                    roots: allow_root.clone(),
                    allow_mutations: *allow_mutations,
                    home,
                    config_path: cli.config.clone(),
                })
            }
        },
        Command::Rules(rules) => match &rules.command {
            RulesCommand::Update {
                from,
                sha256,
                rules_dir,
            } => {
                let format = parse_format(cli.format.as_deref(), true, false, false, Format::Text)?;
                let (config, home) = prepare(cli)?;
                let base = rules_dir.clone().unwrap_or_else(|| home.join("rules"));
                let data = app::rules_update(from, sha256.as_deref(), &base, &config)?;
                let content = match format {
                    Format::Json => report::render_rules_update_json(&data)?,
                    Format::Text => report::render_rules_update_text(&data),
                    _ => return Err(NethrError::usage("unsupported output format")),
                };
                emit_output(&content, None, false, cli.quiet)?;
                Ok(0)
            }
        },
        Command::Sandbox(sandbox) => match &sandbox.command {
            SandboxCommand::Submit {
                path,
                quarantined,
                confirm,
                network,
                allow_network,
                timeout,
                engines,
                rules_dir,
                no_store,
                fail_on,
            } => {
                let format = parse_format(cli.format.as_deref(), true, false, true, Format::Text)?;
                if !confirm {
                    return Err(NethrError::usage_with(
                        "sandbox submit requires --confirm: the backend will execute the sample",
                        json!({ "reason": "confirm_required" }),
                    ));
                }
                let (config, home) = prepare(cli)?;
                let fail_on_value = FailOn::parse(fail_on).ok_or_else(|| {
                    NethrError::usage_with(
                        "invalid value for --fail-on",
                        json!({ "value": fail_on }),
                    )
                })?;
                let target = match (path, quarantined) {
                    (_, Some(digest)) => quarantine::object_path(&home, digest)?,
                    (Some(path), None) => path.clone(),
                    (None, None) => {
                        return Err(NethrError::usage("a PATH or --quarantined is required"));
                    }
                };
                let params = app::SandboxParams {
                    path: target,
                    engine_selection: parse_engine_selection(engines)?,
                    rules_dirs: rules_dir.clone(),
                    no_store: *no_store,
                    fail_on: fail_on_value,
                    network: network.clone(),
                    allow_network: *allow_network,
                    timeout_seconds: *timeout,
                };
                let outcome = app::sandbox_submit(params, &config, &home)?;
                if let (Some(digest), false) = (quarantined, *no_store)
                    && let Some(crate::domain::ScanJsonItem::Analysis(analysis)) =
                        outcome.data.analyses.first()
                {
                    quarantine::record_analysis(&home, digest, &analysis.analysis_id)?;
                }
                let content = match format {
                    Format::Json => report::render_scan_json(&outcome.data)?,
                    Format::Text => report::render_scan_text(&outcome.data),
                    Format::Html => report::html::render_scan_html(&outcome.data),
                    _ => return Err(NethrError::usage("unsupported output format")),
                };
                emit_output(&content, None, false, cli.quiet)?;
                Ok(outcome.exit_code)
            }
        },
        Command::Quarantine(q) => {
            let format = parse_format(cli.format.as_deref(), true, false, false, Format::Text)?;
            let (config, home) = prepare(cli)?;
            let content = match &q.command {
                QuarantineCommand::Add {
                    path,
                    move_original,
                    note,
                } => {
                    let data = quarantine::add(
                        &home,
                        path,
                        *move_original,
                        note.as_deref(),
                        config.limits.max_file_bytes,
                    )?;
                    match format {
                        Format::Json => report::envelope_json("quarantine_add", &data)?,
                        _ => report::render_quarantine_add_text(&data),
                    }
                }
                QuarantineCommand::List => {
                    let data = quarantine::list(&home)?;
                    match format {
                        Format::Json => report::envelope_json("quarantine_list", &data)?,
                        _ => report::render_quarantine_list_text(&data),
                    }
                }
                QuarantineCommand::Show { sha256 } => {
                    let data = quarantine::show(&home, sha256)?;
                    match format {
                        Format::Json => report::envelope_json("quarantine_entry", &data)?,
                        _ => report::render_quarantine_entry_text(&data.entry),
                    }
                }
                QuarantineCommand::Restore { sha256, to } => {
                    let data = quarantine::restore(&home, sha256, to)?;
                    match format {
                        Format::Json => report::envelope_json("quarantine_restore", &data)?,
                        _ => format!(
                            "restored: {}\nsha256: {}\nsize: {}\n",
                            sanitize_inline(&data.path),
                            data.sha256,
                            data.size
                        ),
                    }
                }
                QuarantineCommand::Delete { sha256, yes } => {
                    if !yes {
                        return Err(NethrError::usage("quarantine delete requires --yes"));
                    }
                    let data = quarantine::delete(&home, sha256)?;
                    match format {
                        Format::Json => report::envelope_json("quarantine_delete", &data)?,
                        _ => format!("deleted: {}\n", data.sha256),
                    }
                }
            };
            emit_output(&content, None, false, cli.quiet)?;
            Ok(0)
        }
    }
}

fn handle_parse_error(err: clap::Error, raw: &[String]) -> i32 {
    use clap::error::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        let _ = err.print();
        return 0;
    }
    let exit = err.exit_code();
    if raw_format_is_json(raw) {
        let nethr = NethrError::new(
            error::E_USAGE,
            err.to_string().trim().to_string(),
            json!({}),
            2,
        );
        return emit_error(&nethr, true);
    }
    let _ = err.print();
    exit
}

/// Entry point returning the process exit code.
pub fn run() -> i32 {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut argv = Vec::with_capacity(raw.len() + 1);
    argv.push("nethr".to_string());
    argv.extend(raw.iter().cloned());
    let cli = match Cli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(err) => return handle_parse_error(err, &raw),
    };
    let _ = cli.no_color;
    init_logging(cli.verbose);
    if cli.version {
        return run_version(&cli);
    }
    let Some(command) = cli.command.as_ref() else {
        let json_requested = raw_format_is_json(&raw);
        let err = NethrError::usage("a subcommand is required");
        return emit_error(&err, json_requested);
    };
    // mcp serve keeps stdout for the protocol: its errors always go to stderr.
    let json_requested =
        matches!(cli.format.as_deref(), Some("json")) && !matches!(command, Command::Mcp(_));
    match execute(&cli, command) {
        Ok(code) => code,
        Err(err) => emit_error(&err, json_requested),
    }
}
