//! Controlled Nmap adapter.
//!
//! Safety properties:
//! - Arguments are built as a typed array; no shell is ever invoked.
//! - Only two fixed profiles exist. No NSE scripts, no `-A`, no exploit or
//!   vulnerability categories, no OS detection.
//! - Ports must be explicit and are capped at 1024 unique ports.
//! - The target string is validated again here and must not start with `-`.
//! - XML is written to a per-run temporary file (mode 0600) and read back
//!   with a hard size cap. Stdout/stderr are not used for scan data.
//! - Timeouts and cancellation drop the child process, and
//!   `kill_on_drop(true)` terminates it.
//! - Scope approval is NOT checked here; the scan runner must call
//!   `scope::evaluate_scannability` immediately before calling `run_nmap`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::models::ScanProfile;

pub const DEFAULT_PORTS: &str = "80,443";
pub const MAX_PORTS: usize = 1024;
pub const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
pub const MIN_TIMEOUT_SECS: i64 = 5;
pub const MAX_TIMEOUT_SECS: i64 = 600;
pub const MAX_RATE_LIMIT: i64 = 1000;

// ---------------------------------------------------------------------------
// Port specification
// ---------------------------------------------------------------------------

/// Validate and canonicalise an explicit port list or range list.
/// Example: "443,80,8000-8002" -> "80,443,8000-8002".
pub fn parse_ports(spec: &str) -> Result<String, String> {
    let raw = spec.trim();
    if raw.is_empty() {
        return Err("ports must not be empty".to_string());
    }
    if raw.len() > 4096 {
        return Err("ports specification is too long".to_string());
    }
    if raw
        .chars()
        .any(|c| !(c.is_ascii_digit() || c == ',' || c == '-'))
    {
        return Err("ports may contain only digits, ',' and '-'".to_string());
    }
    let mut ports: Vec<u16> = Vec::new();
    for token in raw.split(',') {
        if token.is_empty() {
            return Err("ports contains an empty entry".to_string());
        }
        let mut parts = token.split('-');
        let start = parse_port(parts.next().unwrap_or(""))?;
        let end = match parts.next() {
            Some(high) => parse_port(high)?,
            None => start,
        };
        if parts.next().is_some() {
            return Err(format!("invalid port range {token:?}"));
        }
        if end < start {
            return Err(format!("invalid port range {token:?}: end is below start"));
        }
        for p in start..=end {
            if ports.len() >= MAX_PORTS && !ports.contains(&p) {
                return Err(format!(
                    "port list expands beyond the {MAX_PORTS}-port limit"
                ));
            }
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    if ports.is_empty() {
        return Err("ports must not be empty".to_string());
    }
    ports.sort_unstable();
    let mut out: Vec<String> = Vec::new();
    let mut idx = 0;
    while idx < ports.len() {
        let start = ports[idx];
        let mut end = start;
        while idx + 1 < ports.len() && ports[idx + 1] == end + 1 {
            idx += 1;
            end = ports[idx];
        }
        if start == end {
            out.push(start.to_string());
        } else {
            out.push(format!("{start}-{end}"));
        }
        idx += 1;
    }
    Ok(out.join(","))
}

fn parse_port(s: &str) -> Result<u16, String> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid port {s:?}"));
    }
    let p: u32 = s.parse().map_err(|_| format!("invalid port {s:?}"))?;
    if p == 0 || p > 65535 {
        return Err(format!("port {p} is outside 1-65535"));
    }
    Ok(p as u16)
}

// ---------------------------------------------------------------------------
// Argument construction
// ---------------------------------------------------------------------------

/// Build the complete Nmap argument vector (without the executable path).
/// The caller passes this to `Command::new(program).args(args)`.
pub fn safe_args(
    profile: ScanProfile,
    target_value: &str,
    ports: &str,
    rate_limit: i64,
    timeout_secs: i64,
    output_path: &Path,
) -> Result<Vec<String>, String> {
    if target_value.is_empty()
        || target_value.starts_with('-')
        || target_value
            .chars()
            .any(|c| c.is_whitespace() || c == '\0' || c.is_control())
    {
        return Err("target value is not safe to pass to Nmap".to_string());
    }
    if !(1..=MAX_RATE_LIMIT).contains(&rate_limit) {
        return Err(format!("rate_limit must be between 1 and {MAX_RATE_LIMIT}"));
    }
    if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(format!(
            "timeout_secs must be between {MIN_TIMEOUT_SECS} and {MAX_TIMEOUT_SECS}"
        ));
    }
    let ports = parse_ports(ports)?;
    let output_path = output_path
        .to_str()
        .ok_or_else(|| "output path is not valid UTF-8".to_string())?;
    if output_path.is_empty() || output_path.chars().any(|c| c.is_control()) {
        return Err("invalid output path".to_string());
    }

    let mut args: Vec<String> = vec![
        // TCP connect scan: no raw sockets, works unprivileged.
        "-sT".to_string(),
        "-T3".to_string(),
        "--max-rate".to_string(),
        rate_limit.to_string(),
        "--max-retries".to_string(),
        "2".to_string(),
        "--host-timeout".to_string(),
        format!("{timeout_secs}s"),
        "--open".to_string(),
        "-p".to_string(),
        ports,
    ];
    if profile == ScanProfile::Service {
        // Light version detection only; no NSE scripts and no -A.
        args.push("-sV".to_string());
        args.push("--version-light".to_string());
    }
    args.push("-oX".to_string());
    args.push(output_path.to_string());
    // End of options protects against a target that looks like a flag.
    args.push("--".to_string());
    args.push(target_value.to_string());
    Ok(args)
}

// ---------------------------------------------------------------------------
// XML parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NmapAddress {
    pub addr: String,
    pub addrtype: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NmapPort {
    pub protocol: String,
    pub port: u16,
    pub state: String,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extrainfo: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NmapHost {
    pub status: String,
    pub addresses: Vec<NmapAddress>,
    pub hostnames: Vec<String>,
    pub ports: Vec<NmapPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NmapResult {
    pub scanner: String,
    pub scanner_version: String,
    pub args: String,
    pub start_time: Option<i64>,
    pub elapsed_secs: Option<String>,
    pub hosts: Vec<NmapHost>,
}

fn attr<'a>(node: &roxmltree::Node<'a, 'a>, name: &str) -> Option<&'a str> {
    node.attribute(name)
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

/// Parse Nmap XML output. Rejects non-Nmap XML and malformed documents.
pub fn parse_xml(xml: &str) -> Result<NmapResult, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("invalid XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "nmaprun" {
        return Err("XML root element is not <nmaprun>".to_string());
    }
    let mut hosts = Vec::new();
    for host_node in root.children().filter(|n| n.has_tag_name("host")) {
        let status = host_node
            .children()
            .find(|n| n.has_tag_name("status"))
            .and_then(|n| attr(&n, "state"))
            .unwrap_or("unknown")
            .to_string();
        let mut addresses = Vec::new();
        for addr_node in host_node.children().filter(|n| n.has_tag_name("address")) {
            if let (Some(addr), Some(addrtype)) =
                (attr(&addr_node, "addr"), attr(&addr_node, "addrtype"))
            {
                addresses.push(NmapAddress {
                    addr: addr.to_string(),
                    addrtype: addrtype.to_string(),
                });
            }
        }
        let mut hostnames = Vec::new();
        if let Some(hostnames_node) = host_node.children().find(|n| n.has_tag_name("hostnames")) {
            for name_node in hostnames_node
                .children()
                .filter(|n| n.has_tag_name("hostname"))
            {
                if let Some(name) = non_empty(attr(&name_node, "name")) {
                    if !hostnames.contains(&name) {
                        hostnames.push(name);
                    }
                }
            }
        }
        let mut ports = Vec::new();
        if let Some(ports_node) = host_node.children().find(|n| n.has_tag_name("ports")) {
            for port_node in ports_node.children().filter(|n| n.has_tag_name("port")) {
                let port: u16 = match attr(&port_node, "portid").and_then(|v| v.parse().ok()) {
                    Some(p) => p,
                    None => continue,
                };
                let protocol = attr(&port_node, "protocol").unwrap_or("").to_string();
                let state = port_node
                    .children()
                    .find(|n| n.has_tag_name("state"))
                    .and_then(|n| attr(&n, "state"))
                    .unwrap_or("unknown")
                    .to_string();
                let service_node = port_node.children().find(|n| n.has_tag_name("service"));
                let (service, product, version, extrainfo) = match service_node {
                    Some(node) => (
                        non_empty(attr(&node, "name")),
                        non_empty(attr(&node, "product")),
                        non_empty(attr(&node, "version")),
                        non_empty(attr(&node, "extrainfo")),
                    ),
                    None => (None, None, None, None),
                };
                ports.push(NmapPort {
                    protocol,
                    port,
                    state,
                    service,
                    product,
                    version,
                    extrainfo,
                });
            }
        }
        hosts.push(NmapHost {
            status,
            addresses,
            hostnames,
            ports,
        });
    }
    let elapsed_secs = root
        .children()
        .find(|n| n.has_tag_name("finished"))
        .and_then(|n| non_empty(attr(&n, "elapsed")));
    Ok(NmapResult {
        scanner: attr(&root, "scanner").unwrap_or("nmap").to_string(),
        scanner_version: attr(&root, "version").unwrap_or("").to_string(),
        args: attr(&root, "args").unwrap_or("").to_string(),
        start_time: attr(&root, "start").and_then(|v| v.parse().ok()),
        elapsed_secs,
        hosts,
    })
}

// ---------------------------------------------------------------------------
// Process execution
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("failed to start Nmap: {0}")]
    Spawn(String),
    #[error("Nmap execution timed out")]
    Timeout,
    #[error("Nmap execution was cancelled")]
    Cancelled,
    #[error("Nmap output exceeded the {MAX_OUTPUT_BYTES}-byte limit")]
    OutputTooLarge,
    #[error("Nmap exited with status {status:?}: {stderr}")]
    Exit { status: Option<i32>, stderr: String },
    #[error("failed to read Nmap output: {0}")]
    Io(String),
    #[error("invalid Nmap output: {0}")]
    InvalidOutput(String),
}

struct TempOutputFile(PathBuf);

impl Drop for TempOutputFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn create_temp_output() -> Result<TempOutputFile, RunError> {
    let path = std::env::temp_dir().join(format!("redteam-nmap-{}.xml", Uuid::new_v4()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&path)
        .map_err(|e| RunError::Io(format!("cannot create temporary output file: {e}")))?;
    Ok(TempOutputFile(path))
}

/// Run Nmap with a hard timeout and cancellation. The raw XML is returned
/// together with the parsed result. Temporary files are removed on all paths.
pub async fn run_nmap(
    program: &str,
    profile: ScanProfile,
    target_value: &str,
    ports: &str,
    rate_limit: i64,
    timeout_secs: i64,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(NmapResult, String), RunError> {
    if *cancel_rx.borrow() {
        return Err(RunError::Cancelled);
    }
    let output = create_temp_output()?;
    let args = safe_args(
        profile,
        target_value,
        ports,
        rate_limit,
        timeout_secs,
        &output.0,
    )
    .map_err(RunError::InvalidOutput)?;

    let mut command = tokio::process::Command::new(program);
    command
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = command
        .spawn()
        .map_err(|e| RunError::Spawn(format!("{program}: {e}")))?;

    let wait_fut = child.wait_with_output();
    tokio::pin!(wait_fut);
    let deadline = tokio::time::sleep(Duration::from_secs(timeout_secs as u64));
    tokio::pin!(deadline);

    let process_output = tokio::select! {
        res = &mut wait_fut => {
            res.map_err(|e| RunError::Io(e.to_string()))?
        }
        _ = async {
            loop {
                match cancel_rx.changed().await {
                    Ok(()) if *cancel_rx.borrow() => break,
                    Ok(()) => continue,
                    Err(_) => break,
                }
            }
        } => {
            // Dropping wait_fut drops the Child; kill_on_drop terminates it.
            return Err(RunError::Cancelled);
        }
        _ = &mut deadline => {
            return Err(RunError::Timeout);
        }
    };

    if !process_output.status.success() {
        let stderr = String::from_utf8_lossy(&process_output.stderr);
        let stderr: String = stderr.chars().take(500).collect();
        return Err(RunError::Exit {
            status: process_output.status.code(),
            stderr: stderr.trim().to_string(),
        });
    }

    let meta = std::fs::metadata(&output.0)
        .map_err(|e| RunError::InvalidOutput(format!("Nmap did not write XML output: {e}")))?;
    if meta.len() as usize > MAX_OUTPUT_BYTES {
        return Err(RunError::OutputTooLarge);
    }
    let xml = std::fs::read_to_string(&output.0).map_err(|e| {
        RunError::InvalidOutput(format!("Nmap XML output is not readable text: {e}"))
    })?;
    if xml.len() > MAX_OUTPUT_BYTES {
        return Err(RunError::OutputTooLarge);
    }
    let result = parse_xml(&xml).map_err(RunError::InvalidOutput)?;
    Ok((result, xml))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_validated_and_canonicalised() {
        assert_eq!(parse_ports("443,80,8000-8002").unwrap(), "80,443,8000-8002");
        assert!(parse_ports("80, 443").is_err());
        assert_eq!(parse_ports("80,80,80").unwrap(), "80");
        assert!(parse_ports("").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("65536").is_err());
        assert!(parse_ports("80-70").is_err());
        assert!(parse_ports("80;rm -rf /").is_err());
        assert!(
            parse_ports("1-1025").is_err(),
            "expansion above the port cap must fail"
        );
        assert_eq!(parse_ports("1-1024").unwrap(), "1-1024");
    }

    #[test]
    fn args_are_safe_and_profile_bounded() {
        let path = Path::new("/tmp/out.xml");
        let args = safe_args(
            ScanProfile::Discovery,
            "example.com",
            "80,443",
            100,
            30,
            path,
        )
        .unwrap();
        assert!(args.contains(&"-sT".to_string()));
        assert!(!args.iter().any(|a| a == "-A" || a == "--script"));
        assert_eq!(args[args.len() - 2], "--");
        assert_eq!(args[args.len() - 1], "example.com");

        let service = safe_args(ScanProfile::Service, "example.com", "80", 100, 30, path).unwrap();
        assert!(service.contains(&"-sV".to_string()));
        assert!(!service.iter().any(|a| a == "-A" || a == "--script"));

        assert!(
            safe_args(ScanProfile::Discovery, "-oN/tmp/x", "80", 100, 30, path).is_err(),
            "leading-dash target must be rejected"
        );
        assert!(safe_args(ScanProfile::Discovery, "example.com", "80", 0, 30, path).is_err());
        assert!(safe_args(ScanProfile::Discovery, "example.com", "80", 100, 601, path).is_err());
    }

    #[test]
    fn xml_parses_hosts_ports_and_versions() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sT -p 22,8080 127.0.0.1" start="1700000000" version="7.99">
  <host>
    <status state="up" reason="conn-refused"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6" extrainfo="protocol 2.0"/></port>
      <port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>
    </ports>
  </host>
  <finished elapsed="1.23"/>
</nmaprun>"#;
        let parsed = parse_xml(xml).unwrap();
        assert_eq!(parsed.scanner, "nmap");
        assert_eq!(parsed.scanner_version, "7.99");
        assert_eq!(parsed.start_time, Some(1_700_000_000));
        assert_eq!(parsed.elapsed_secs.as_deref(), Some("1.23"));
        assert_eq!(parsed.hosts.len(), 1);
        let host = &parsed.hosts[0];
        assert_eq!(host.status, "up");
        assert_eq!(host.addresses[0].addr, "127.0.0.1");
        assert_eq!(host.hostnames, vec!["localhost".to_string()]);
        assert_eq!(host.ports.len(), 2);
        assert_eq!(host.ports[0].port, 22);
        assert_eq!(host.ports[0].service.as_deref(), Some("ssh"));
        assert_eq!(host.ports[0].version.as_deref(), Some("9.6"));
        assert_eq!(host.ports[1].product.as_deref(), Some("nginx"));
    }

    #[test]
    fn xml_rejects_other_documents() {
        assert!(parse_xml("<html></html>").is_err());
        assert!(parse_xml("not xml").is_err());
    }
}
