//! ClamAV external engine: clamd protocol client and clamscan subprocess.
//!
//! ClamAV is never linked into NETHR. The sample is streamed to clamd or
//! written to clamscan's stdin; the sample path is never passed as an argument.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::ClamavConfig;
use crate::domain::{
    Category, Confidence, EngineState, Evidence, Finding, Severity, Source, SourceType,
};
use crate::security::{sanitize_inline, truncate_bytes};

pub const MAX_RESPONSE_BYTES: usize = 4096;
pub const MAX_PROCESS_OUTPUT_BYTES: usize = 64 * 1024;
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClamBackend {
    Clamd,
    Clamscan,
}

impl ClamBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            ClamBackend::Clamd => "clamd",
            ClamBackend::Clamscan => "clamscan",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamError {
    Timeout,
    Unavailable(String),
    Error(String),
}

impl ClamError {
    pub fn detail(&self) -> String {
        match self {
            ClamError::Timeout => "timed out".to_string(),
            ClamError::Unavailable(message) | ClamError::Error(message) => message.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClamavProbe {
    pub state: EngineState,
    pub backend: Option<ClamBackend>,
    pub version: Option<String>,
    pub detail: Option<String>,
    pub timed_out: bool,
}

impl ClamavProbe {
    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            state: EngineState::Unavailable,
            backend: None,
            version: None,
            detail: Some(message.into()),
            timed_out: false,
        }
    }

    fn error(message: impl Into<String>, timed_out: bool) -> Self {
        Self {
            state: EngineState::Error,
            backend: None,
            version: None,
            detail: Some(message.into()),
            timed_out,
        }
    }

    fn from_error(error: ClamError) -> Self {
        match error {
            ClamError::Timeout => Self::error("ClamAV probe timed out", true),
            ClamError::Unavailable(message) => Self::unavailable(message),
            ClamError::Error(message) => Self::error(message, false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamOutcome {
    Clean,
    Found(String),
}

#[derive(Debug, Clone)]
pub struct ClamScanResult {
    pub outcome: ClamOutcome,
    pub backend: ClamBackend,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClamdEndpoint {
    Tcp {
        host: String,
        port: u16,
    },
    #[cfg(unix)]
    Unix(PathBuf),
}

/// Validates `engines.clamav.clamd_endpoint` without connecting.
pub fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    parse_endpoint(endpoint)
        .map(|_| ())
        .map_err(|error| error.detail())
}

fn parse_endpoint(raw: &str) -> Result<ClamdEndpoint, ClamError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(ClamError::Error(
            "clamd endpoint must not be empty".to_string(),
        ));
    }
    if let Some(rest) = value.strip_prefix("tcp://") {
        if rest.is_empty() || rest.contains('/') {
            return Err(ClamError::Error(
                "tcp endpoint must be tcp://host:port".to_string(),
            ));
        }
        let (host, port_text) = if let Some(after_bracket) = rest.strip_prefix('[') {
            let close = after_bracket.find(']').ok_or_else(|| {
                ClamError::Error("tcp endpoint has an invalid bracketed host".to_string())
            })?;
            let host = &after_bracket[..close];
            let remainder = &after_bracket[close + 1..];
            let port = remainder
                .strip_prefix(':')
                .ok_or_else(|| ClamError::Error("tcp endpoint must include a port".to_string()))?;
            (host, port)
        } else {
            rest.rsplit_once(':')
                .ok_or_else(|| ClamError::Error("tcp endpoint must include a port".to_string()))?
        };
        if host.is_empty() || host.chars().any(char::is_whitespace) {
            return Err(ClamError::Error(
                "tcp endpoint must include a valid host".to_string(),
            ));
        }
        let port = port_text.parse::<u16>().map_err(|_| {
            ClamError::Error("tcp endpoint port must be a number from 1 to 65535".to_string())
        })?;
        if port == 0 {
            return Err(ClamError::Error(
                "tcp endpoint port must be greater than zero".to_string(),
            ));
        }
        return Ok(ClamdEndpoint::Tcp {
            host: host.to_string(),
            port,
        });
    }
    if let Some(path) = value.strip_prefix("unix://") {
        if path.is_empty() || !path.starts_with('/') {
            return Err(ClamError::Error(
                "unix endpoint must be unix:///absolute/path".to_string(),
            ));
        }
        #[cfg(unix)]
        {
            Ok(ClamdEndpoint::Unix(PathBuf::from(path)))
        }
        #[cfg(not(unix))]
        {
            Err(ClamError::Error(
                "unix sockets are not supported on this platform".to_string(),
            ))
        }
    } else {
        Err(ClamError::Error(
            "clamd endpoint must start with tcp:// or unix://".to_string(),
        ))
    }
}

enum Conn {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl Conn {
    fn set_timeout(&self, timeout: Duration) -> Result<(), ClamError> {
        let result = match self {
            Conn::Tcp(stream) => stream
                .set_read_timeout(Some(timeout))
                .and_then(|()| stream.set_write_timeout(Some(timeout))),
            #[cfg(unix)]
            Conn::Unix(stream) => stream
                .set_read_timeout(Some(timeout))
                .and_then(|()| stream.set_write_timeout(Some(timeout))),
        };
        result.map_err(|error| ClamError::Error(format!("failed to set timeout: {error}")))
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Tcp(stream) => stream.read(buf),
            #[cfg(unix)]
            Conn::Unix(stream) => stream.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Tcp(stream) => stream.write(buf),
            #[cfg(unix)]
            Conn::Unix(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Tcp(stream) => stream.flush(),
            #[cfg(unix)]
            Conn::Unix(stream) => stream.flush(),
        }
    }
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn map_io_error(error: io::Error, context: &str) -> ClamError {
    if is_timeout(&error) {
        ClamError::Timeout
    } else {
        ClamError::Error(format!("{context}: {error}"))
    }
}

fn map_connect_error(error: io::Error, context: &str) -> ClamError {
    if is_timeout(&error) {
        ClamError::Timeout
    } else if matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NotFound
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::PermissionDenied
    ) {
        ClamError::Unavailable(format!("{context}: {error}"))
    } else {
        ClamError::Error(format!("{context}: {error}"))
    }
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let duration = deadline.checked_duration_since(Instant::now())?;
    if duration.is_zero() {
        None
    } else {
        Some(duration)
    }
}

fn connect_endpoint(
    endpoint: &ClamdEndpoint,
    connect_deadline: Instant,
    io_timeout: Duration,
) -> Result<Conn, ClamError> {
    let connect_timeout = remaining(connect_deadline).ok_or(ClamError::Timeout)?;
    let connection = match endpoint {
        ClamdEndpoint::Tcp { host, port } => {
            let addresses = (host.as_str(), *port)
                .to_socket_addrs()
                .map_err(|error| {
                    ClamError::Unavailable(format!("cannot resolve clamd endpoint: {error}"))
                })?
                .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Err(ClamError::Unavailable(
                    "clamd endpoint did not resolve to any address".to_string(),
                ));
            }
            let mut last_error: Option<io::Error> = None;
            let mut connected = None;
            for address in addresses {
                match TcpStream::connect_timeout(&address, connect_timeout) {
                    Ok(stream) => {
                        connected = Some(Conn::Tcp(stream));
                        break;
                    }
                    Err(error) => {
                        if is_timeout(&error) {
                            return Err(ClamError::Timeout);
                        }
                        last_error = Some(error);
                    }
                }
            }
            match connected {
                Some(connection) => connection,
                None => {
                    let error =
                        last_error.unwrap_or_else(|| io::Error::other("clamd connection failed"));
                    return Err(map_connect_error(error, "clamd connection failed"));
                }
            }
        }
        #[cfg(unix)]
        ClamdEndpoint::Unix(path) => {
            use std::os::unix::net::UnixStream;
            let stream = UnixStream::connect(path)
                .map_err(|error| map_connect_error(error, "clamd unix socket"))?;
            Conn::Unix(stream)
        }
    };
    connection.set_timeout(io_timeout)?;
    Ok(connection)
}

fn write_bytes(connection: &mut Conn, bytes: &[u8]) -> Result<(), ClamError> {
    connection
        .write_all(bytes)
        .map_err(|error| map_io_error(error, "writing to clamd"))
}

fn read_response_line(connection: &mut Conn, limit: usize) -> Result<String, ClamError> {
    let mut buffer = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match connection.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                let value = byte[0];
                if value == b'\n' || value == 0 {
                    break;
                }
                if buffer.len() >= limit {
                    return Err(ClamError::Error(format!(
                        "clamd response exceeds {limit} bytes"
                    )));
                }
                buffer.push(value);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(map_io_error(error, "reading from clamd")),
        }
    }
    if buffer.is_empty() {
        return Err(ClamError::Error(
            "clamd closed the connection without a response".to_string(),
        ));
    }
    Ok(String::from_utf8_lossy(&buffer).trim().to_string())
}

fn safe_detail(value: &str) -> String {
    truncate_bytes(&sanitize_inline(value), 256).0
}

fn clamd_ping(connection: &mut Conn) -> Result<(), ClamError> {
    write_bytes(connection, b"zPING\0")?;
    let response = read_response_line(connection, MAX_RESPONSE_BYTES)?;
    if response == "PONG" {
        Ok(())
    } else {
        Err(ClamError::Error(format!(
            "unexpected clamd PING response: {}",
            safe_detail(&response)
        )))
    }
}

fn clamd_version(connection: &mut Conn) -> Result<String, ClamError> {
    write_bytes(connection, b"zVERSION\0")?;
    let response = read_response_line(connection, MAX_RESPONSE_BYTES)?;
    if response.starts_with("ClamAV ") && response.len() > "ClamAV ".len() {
        Ok(safe_detail(&response))
    } else {
        Err(ClamError::Error(format!(
            "unexpected clamd VERSION response: {}",
            safe_detail(&response)
        )))
    }
}

fn probe_clamd(config: &ClamavConfig, full: bool) -> ClamavProbe {
    let endpoint = match parse_endpoint(&config.clamd_endpoint) {
        Ok(endpoint) => endpoint,
        Err(error) => return ClamavProbe::from_error(error),
    };
    let deadline = match Instant::now().checked_add(PROBE_TIMEOUT) {
        Some(deadline) => deadline,
        None => return ClamavProbe::error("clamd probe timeout overflow", false),
    };
    let mut connection = match connect_endpoint(&endpoint, deadline, PROBE_TIMEOUT) {
        Ok(connection) => connection,
        Err(error) => return ClamavProbe::from_error(error),
    };
    match remaining(deadline).ok_or(ClamError::Timeout) {
        Ok(timeout) => {
            if let Err(error) = connection.set_timeout(timeout) {
                return ClamavProbe::from_error(error);
            }
        }
        Err(error) => return ClamavProbe::from_error(error),
    }
    if let Err(error) = clamd_ping(&mut connection) {
        return ClamavProbe::from_error(error);
    }
    let version = if full {
        match remaining(deadline).ok_or(ClamError::Timeout) {
            Ok(timeout) => {
                if let Err(error) = connection.set_timeout(timeout) {
                    return ClamavProbe::from_error(error);
                }
                match clamd_version(&mut connection) {
                    Ok(version) => Some(version),
                    Err(error) => return ClamavProbe::from_error(error),
                }
            }
            Err(error) => return ClamavProbe::from_error(error),
        }
    } else {
        None
    };
    ClamavProbe {
        state: EngineState::Ready,
        backend: Some(ClamBackend::Clamd),
        version,
        detail: Some(if full {
            "clamd PING and VERSION succeeded".to_string()
        } else {
            "clamd PING succeeded".to_string()
        }),
        timed_out: false,
    }
}

fn is_executable_file(path: &Path) -> bool {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn executable_candidates(path: &Path) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut candidates = vec![path.to_path_buf()];
        if path.extension().is_none() {
            candidates.push(path.with_extension("exe"));
        }
        candidates
    }
    #[cfg(not(windows))]
    {
        vec![path.to_path_buf()]
    }
}

fn resolve_executable(configured: &str) -> Option<PathBuf> {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = Path::new(trimmed);
    let has_separator = trimmed.contains('/') || trimmed.contains('\\');
    if path.is_absolute() || has_separator {
        return executable_candidates(path)
            .into_iter()
            .find(|candidate| is_executable_file(candidate));
    }
    let paths = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&paths) {
        let candidate = directory.join(path);
        if let Some(found) = executable_candidates(&candidate)
            .into_iter()
            .find(|candidate| is_executable_file(candidate))
        {
            return Some(found);
        }
    }
    None
}

struct ProcessOutput {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn read_bounded(reader: &mut impl Read) -> Vec<u8> {
    let mut stored = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if stored.len() < MAX_PROCESS_OUTPUT_BYTES {
                    let remaining_capacity = MAX_PROCESS_OUTPUT_BYTES - stored.len();
                    let take = remaining_capacity.min(count);
                    stored.extend_from_slice(&buffer[..take]);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    stored
}

fn spawn_output_reader<R: Read + Send + 'static>(
    reader: Option<R>,
) -> Option<thread::JoinHandle<Vec<u8>>> {
    reader.map(|mut reader| thread::spawn(move || read_bounded(&mut reader)))
}

fn run_process(
    program: &Path,
    args: &[&str],
    stdin_file: Option<File>,
    timeout: Duration,
) -> Result<ProcessOutput, ClamError> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| ClamError::Error("process timeout is too large".to_string()))?;
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(if stdin_file.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ClamError::Unavailable(format!(
                "clamscan executable not found: {}",
                program.display()
            ))
        } else {
            ClamError::Error(format!("failed to spawn clamscan: {error}"))
        }
    })?;
    let writer = match (child.stdin.take(), stdin_file) {
        (Some(mut pipe), Some(mut file)) => Some(thread::spawn(move || {
            let _ = io::copy(&mut file, &mut pipe);
            let _ = pipe.flush();
        })),
        (Some(pipe), None) => {
            drop(pipe);
            None
        }
        (None, _) => None,
    };
    let stdout_reader = spawn_output_reader(child.stdout.take());
    let stderr_reader = spawn_output_reader(child.stderr.take());

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(handle) = writer {
                        let _ = handle.join();
                    }
                    if let Some(handle) = stdout_reader {
                        let _ = handle.join();
                    }
                    if let Some(handle) = stderr_reader {
                        let _ = handle.join();
                    }
                    return Err(ClamError::Timeout);
                }
                thread::sleep(PROCESS_POLL_INTERVAL);
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ClamError::Error(format!(
                    "failed to wait for clamscan: {error}"
                )));
            }
        }
    };
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    let stdout = stdout_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    Ok(ProcessOutput {
        code: status.code(),
        stdout,
        stderr,
    })
}

fn output_summary(output: &ProcessOutput) -> String {
    let bytes = if output.stderr.iter().any(|byte| !byte.is_ascii_whitespace()) {
        &output.stderr
    } else {
        &output.stdout
    };
    let text = String::from_utf8_lossy(bytes);
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("no output");
    safe_detail(line)
}

fn run_version(program: &Path) -> Result<String, ClamError> {
    let output = run_process(program, &["--version"], None, VERSION_TIMEOUT)?;
    if output.code != Some(0) {
        return Err(ClamError::Error(format!(
            "clamscan --version failed: {}",
            output_summary(&output)
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().map(str::trim).find(|line| !line.is_empty());
    match line {
        Some(line) => Ok(safe_detail(line)),
        None => Err(ClamError::Error(
            "clamscan --version returned no version".to_string(),
        )),
    }
}

fn probe_clamscan(config: &ClamavConfig, full: bool) -> ClamavProbe {
    let program = match resolve_executable(&config.clamscan_path) {
        Some(program) => program,
        None => {
            return ClamavProbe::unavailable(format!(
                "clamscan executable not found: {}",
                safe_detail(&config.clamscan_path)
            ));
        }
    };
    if !full {
        return ClamavProbe {
            state: EngineState::Ready,
            backend: Some(ClamBackend::Clamscan),
            version: None,
            detail: Some(format!(
                "clamscan executable found: {}",
                safe_detail(&program.display().to_string())
            )),
            timed_out: false,
        };
    }
    match run_version(&program) {
        Ok(version) => ClamavProbe {
            state: EngineState::Ready,
            backend: Some(ClamBackend::Clamscan),
            version: Some(version),
            detail: Some("clamscan --version succeeded".to_string()),
            timed_out: false,
        },
        Err(error) => ClamavProbe::from_error(error),
    }
}

/// Probes ClamAV without sending a sample. `full` asks for version discovery.
pub fn probe(config: &ClamavConfig, full: bool) -> ClamavProbe {
    if !config.enabled {
        return ClamavProbe::unavailable("disabled by configuration");
    }
    match config.mode.as_str() {
        "clamd" => probe_clamd(config, full),
        "clamscan" => probe_clamscan(config, full),
        "auto" => {
            let clamd = probe_clamd(config, full);
            if clamd.state == EngineState::Unavailable {
                let clamscan = probe_clamscan(config, full);
                if clamscan.state == EngineState::Unavailable {
                    let clamd_detail = clamd.detail.unwrap_or_else(|| "unavailable".to_string());
                    let scan_detail = clamscan.detail.unwrap_or_else(|| "unavailable".to_string());
                    return ClamavProbe::unavailable(format!(
                        "clamd and clamscan unavailable ({clamd_detail}; {scan_detail})"
                    ));
                }
                return clamscan;
            }
            clamd
        }
        other => ClamavProbe::error(
            format!("invalid ClamAV mode: {}", safe_detail(other)),
            false,
        ),
    }
}

fn parse_clamd_stream_response(response: &str) -> Result<ClamOutcome, ClamError> {
    let response = response.trim();
    if response == "stream: OK" {
        return Ok(ClamOutcome::Clean);
    }
    if let Some(rest) = response.strip_prefix("stream: ")
        && let Some(signature) = rest.strip_suffix(" FOUND")
    {
        let signature = signature.trim();
        if !signature.is_empty() {
            return Ok(ClamOutcome::Found(safe_detail(signature)));
        }
    }
    Err(ClamError::Error(format!(
        "unexpected clamd response: {}",
        safe_detail(response)
    )))
}

fn scan_clamd(config: &ClamavConfig, path: &Path) -> Result<ClamOutcome, ClamError> {
    let endpoint = parse_endpoint(&config.clamd_endpoint)?;
    let connect_deadline = match Instant::now().checked_add(CONNECT_TIMEOUT) {
        Some(deadline) => deadline,
        None => return Err(ClamError::Error("connect timeout overflow".to_string())),
    };
    let io_timeout = Duration::from_secs(config.timeout_seconds);
    let mut connection = connect_endpoint(&endpoint, connect_deadline, io_timeout)?;
    write_bytes(&mut connection, b"zINSTREAM\0")?;
    let mut file = File::open(path)
        .map_err(|error| ClamError::Error(format!("failed to open sample for clamd: {error}")))?;
    let mut buffer = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        let count = file.read(&mut buffer).map_err(|error| {
            ClamError::Error(format!("failed to read sample for clamd: {error}"))
        })?;
        if count == 0 {
            break;
        }
        let length = u32::try_from(count)
            .map_err(|_| ClamError::Error("clamd stream chunk is too large".to_string()))?
            .to_be_bytes();
        write_bytes(&mut connection, &length)?;
        write_bytes(&mut connection, &buffer[..count])?;
    }
    write_bytes(&mut connection, &[0u8; 4])?;
    let response = read_response_line(&mut connection, MAX_RESPONSE_BYTES)?;
    parse_clamd_stream_response(&response)
}

fn parse_clamscan_found(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(candidate) = line.strip_suffix(" FOUND") {
            let signature = candidate.strip_prefix("stdin:").unwrap_or(candidate).trim();
            if !signature.is_empty() {
                return Some(safe_detail(signature));
            }
        }
    }
    None
}

fn scan_clamscan(config: &ClamavConfig, path: &Path) -> Result<ClamOutcome, ClamError> {
    let program = resolve_executable(&config.clamscan_path).ok_or_else(|| {
        ClamError::Unavailable(format!(
            "clamscan executable not found: {}",
            safe_detail(&config.clamscan_path)
        ))
    })?;
    let file = File::open(path).map_err(|error| {
        ClamError::Error(format!("failed to open sample for clamscan: {error}"))
    })?;
    let output = run_process(
        &program,
        &["--no-summary", "-"],
        Some(file),
        Duration::from_secs(config.timeout_seconds),
    )?;
    match output.code {
        Some(0) => Ok(ClamOutcome::Clean),
        Some(1) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            match parse_clamscan_found(&stdout) {
                Some(signature) => Ok(ClamOutcome::Found(signature)),
                None => Err(ClamError::Error(format!(
                    "clamscan reported a detection with an invalid response: {}",
                    output_summary(&output)
                ))),
            }
        }
        Some(2) => Err(ClamError::Error(format!(
            "clamscan error: {}",
            output_summary(&output)
        ))),
        Some(code) => Err(ClamError::Error(format!(
            "clamscan exited with unexpected code {code}: {}",
            output_summary(&output)
        ))),
        None => Err(ClamError::Error(format!(
            "clamscan terminated without an exit code: {}",
            output_summary(&output)
        ))),
    }
}

/// Scans a file with an already-probed backend. The sample is streamed.
pub fn scan_file(
    config: &ClamavConfig,
    path: &Path,
    backend: ClamBackend,
) -> Result<ClamScanResult, ClamError> {
    let outcome = match backend {
        ClamBackend::Clamd => scan_clamd(config, path)?,
        ClamBackend::Clamscan => scan_clamscan(config, path)?,
    };
    Ok(ClamScanResult { outcome, backend })
}

/// Maps a ClamAV `FOUND` signature to the critical finding contract.
pub fn finding_from_detection(
    signature: &str,
    version: Option<&str>,
    max_evidence_bytes: usize,
) -> Finding {
    let signature = safe_detail(signature);
    let (evidence, truncated) = truncate_bytes(&signature, max_evidence_bytes);
    Finding {
        finding_key: format!("clamav:{signature}"),
        category: Category::Signature,
        severity: Severity::Critical,
        confidence: Confidence::High,
        title: "ClamAV detected a signature".to_string(),
        description: format!(
            "ClamAV reported a detection for this sample matching the signature \"{signature}\"."
        ),
        source: Source {
            kind: SourceType::Clamav,
            name: "clamav".to_string(),
            version: version.map(str::to_string),
            rule: Some(signature.clone()),
            rule_namespace: None,
        },
        tags: Vec::new(),
        evidence: vec![Evidence {
            kind: "signature".to_string(),
            label: "clamav".to_string(),
            value: evidence,
            offset: None,
            truncated,
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(mode: &str, endpoint: &str, scan_path: &str) -> ClamavConfig {
        ClamavConfig {
            enabled: true,
            mode: mode.to_string(),
            clamd_endpoint: endpoint.to_string(),
            clamscan_path: scan_path.to_string(),
            timeout_seconds: 5,
        }
    }

    #[test]
    fn endpoint_validation_accepts_tcp_and_rejects_invalid_values() {
        assert!(validate_endpoint("tcp://127.0.0.1:3310").is_ok());
        assert!(validate_endpoint("tcp://[::1]:3310").is_ok());
        assert!(validate_endpoint("").is_err());
        assert!(validate_endpoint("http://127.0.0.1:3310").is_err());
        assert!(validate_endpoint("tcp://127.0.0.1").is_err());
        assert!(validate_endpoint("tcp://:3310").is_err());
        assert!(validate_endpoint("tcp://127.0.0.1:0").is_err());
        assert!(validate_endpoint("tcp://127.0.0.1:notaport").is_err());
        assert!(validate_endpoint("tcp://127.0.0.1:3310/path").is_err());
        assert!(validate_endpoint("unix://relative.sock").is_err());
        #[cfg(unix)]
        assert!(validate_endpoint("unix:///tmp/clamd.sock").is_ok());
        #[cfg(not(unix))]
        assert!(validate_endpoint("unix:///tmp/clamd.sock").is_err());
    }

    #[test]
    fn clamd_stream_response_mapping() {
        assert_eq!(
            parse_clamd_stream_response("stream: OK").unwrap(),
            ClamOutcome::Clean
        );
        assert_eq!(
            parse_clamd_stream_response("stream: Test.Signature FOUND").unwrap(),
            ClamOutcome::Found("Test.Signature".to_string())
        );
        assert!(matches!(
            parse_clamd_stream_response("stream: ERROR"),
            Err(ClamError::Error(_))
        ));
        assert!(matches!(
            parse_clamd_stream_response(""),
            Err(ClamError::Error(_))
        ));
    }

    #[test]
    fn clamscan_found_parses_real_and_documented_shapes() {
        assert_eq!(
            parse_clamscan_found("Eicar-Test-Signature FOUND").unwrap(),
            "Eicar-Test-Signature"
        );
        assert_eq!(
            parse_clamscan_found("stdin: Eicar-Test-Signature FOUND\n").unwrap(),
            "Eicar-Test-Signature"
        );
        assert!(parse_clamscan_found("stdin: OK").is_none());
    }

    #[test]
    fn finding_mapping_is_critical_and_bounded() {
        let finding = finding_from_detection("Test.Signature", Some("ClamAV 1.4.0"), 8);
        assert_eq!(finding.finding_key, "clamav:Test.Signature");
        assert_eq!(finding.category, Category::Signature);
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.confidence, Confidence::High);
        assert_eq!(finding.source.kind, SourceType::Clamav);
        assert_eq!(finding.source.name, "clamav");
        assert_eq!(finding.source.rule.as_deref(), Some("Test.Signature"));
        assert_eq!(finding.source.version.as_deref(), Some("ClamAV 1.4.0"));
        assert_eq!(finding.evidence[0].kind, "signature");
        assert_eq!(finding.evidence[0].value, "Test.Sig");
        assert!(finding.evidence[0].truncated);
    }

    #[test]
    fn disabled_and_auto_unavailable_are_reported() {
        let mut disabled = config("auto", "tcp://127.0.0.1:1", "missing-clamscan");
        disabled.enabled = false;
        let disabled_probe = probe(&disabled, true);
        assert_eq!(disabled_probe.state, EngineState::Unavailable);
        assert!(disabled_probe.detail.unwrap().contains("disabled"));

        let missing = config("clamscan", "tcp://127.0.0.1:1", "missing-clamscan");
        let missing_probe = probe(&missing, true);
        assert_eq!(missing_probe.state, EngineState::Unavailable);
    }
}
