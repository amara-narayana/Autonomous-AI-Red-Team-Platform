//! Target kinds, syntactic scope validation, and the pure scannability
//! evaluation used to enforce "no approved scope, no scan".
//!
//! Syntactic validation only: this module deliberately performs **no DNS
//! resolution and no network I/O**. DNS answers are untrusted, change over
//! time (rebinding/TOCTOU), and must be re-checked by a future scanner
//! adapter at execution time against the approved scope. Registration
//! validates form; approval validates intent; execution (future phase)
//! must still re-validate the resolved address.

use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::models::{AuthzStatus, TargetRecord};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Domain,
    Ip,
    Cidr,
    Url,
}

impl TargetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetKind::Domain => "domain",
            TargetKind::Ip => "ip",
            TargetKind::Cidr => "cidr",
            TargetKind::Url => "url",
        }
    }

    pub fn parse(s: &str) -> Option<TargetKind> {
        match s {
            "domain" => Some(TargetKind::Domain),
            "ip" => Some(TargetKind::Ip),
            "cidr" => Some(TargetKind::Cidr),
            "url" => Some(TargetKind::Url),
            _ => None,
        }
    }
}

impl std::fmt::Display for TargetKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validate and canonicalise a target value for its kind.
/// Returns the canonical string that is stored and shown in scope previews.
pub fn normalize_target_value(kind: TargetKind, value: &str) -> Result<String, String> {
    match kind {
        TargetKind::Domain => validate_domain(value),
        TargetKind::Ip => validate_ip(value),
        TargetKind::Cidr => validate_cidr(value),
        TargetKind::Url => validate_url(value),
    }
}

/// Validate/canonicalise an exclusion entry. Exclusions are host-oriented:
/// a domain, an IP address, or a CIDR range (never a URL).
pub fn normalize_exclusion(value: &str) -> Result<String, String> {
    let v = value.trim();
    if v.is_empty() {
        return Err("exclusion must not be empty".to_string());
    }
    if v.contains("://") {
        return Err("exclusions must be a domain, IP, or CIDR, not a URL".to_string());
    }
    if v.contains('/') {
        validate_cidr(v)
    } else if let Ok(ip) = IpAddr::from_str(v) {
        Ok(ip.to_string())
    } else {
        validate_domain(v)
    }
}

pub fn normalize_exclusions(values: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        let n = normalize_exclusion(v)?;
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

pub fn validate_domain(value: &str) -> Result<String, String> {
    let raw = value.trim();
    if raw.is_empty() {
        return Err("domain must not be empty".to_string());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("domain must not contain whitespace or control characters".to_string());
    }
    if raw.len() > 253 {
        return Err("domain exceeds 253 characters".to_string());
    }
    // One trailing root dot is canonical DNS form; strip it.
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    let lower = stripped.to_ascii_lowercase();
    if lower.starts_with('.') || lower.contains("..") {
        return Err("domain contains an empty label".to_string());
    }
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid domain label {label:?} (1-63 chars)"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "domain label {label:?} must not start or end with '-'"
            ));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!(
                "domain label {label:?} contains invalid characters"
            ));
        }
    }
    Ok(lower)
}

pub fn validate_ip(value: &str) -> Result<String, String> {
    let raw = value.trim();
    match IpAddr::from_str(raw) {
        Ok(ip) => Ok(ip.to_string()),
        Err(_) => Err(format!("{raw:?} is not a valid IP address")),
    }
}

pub fn validate_cidr(value: &str) -> Result<String, String> {
    let raw = value.trim();
    let net: IpNet = raw
        .parse()
        .map_err(|_| format!("{raw:?} is not a valid CIDR range (expected e.g. 10.0.0.0/24)"))?;
    if net.prefix_len() == 0 {
        return Err("CIDR /0 (the entire address space) is not an approvable target".to_string());
    }
    if net.addr() != net.network() {
        return Err(format!(
            "{raw:?} has host bits set; register the network address {}/{} instead",
            net.network(),
            net.prefix_len()
        ));
    }
    Ok(net.to_string())
}

/// Strict URL validation without pulling a full URL/IDNA stack into the
/// binary: scheme http/https only, no userinfo, no fragment, validated host.
pub fn validate_url(value: &str) -> Result<String, String> {
    let raw = value.trim();
    if raw.is_empty() || raw.len() > 2048 {
        return Err("url must be 1-2048 characters".to_string());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("url must not contain whitespace or control characters".to_string());
    }
    if raw.contains('#') {
        return Err("url fragments (#...) are not sent to a server and are rejected".to_string());
    }
    let (scheme_raw, rest) = raw
        .split_once("://")
        .ok_or_else(|| "url must include a scheme (http:// or https://)".to_string())?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "unsupported url scheme {scheme_raw:?} (http/https only)"
        ));
    }
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("url must contain a host".to_string());
    }
    if authority.contains('@') {
        return Err("urls with embedded credentials (userinfo@host) are rejected".to_string());
    }

    let (host_canonical, port_suffix) = parse_authority(authority, &scheme)?;
    Ok(format!(
        "{scheme}://{host_canonical}{port_suffix}{path_and_query}"
    ))
}

/// Returns (canonical host incl. brackets for IPv6, ":port" suffix or "").
fn parse_authority(authority: &str, scheme: &str) -> Result<(String, String), String> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (inside, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| "ipv6 url host is missing closing ']'".to_string())?;
        let ip: IpAddr = inside
            .parse()
            .map_err(|_| format!("{inside:?} is not a valid IPv6 literal"))?;
        if ip.is_ipv4() {
            return Err("bracketed url host must be an IPv6 literal".to_string());
        }
        let port = parse_port_tail(tail, scheme)?;
        return Ok((format!("[{ip}]"), port));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err("misplaced brackets in url host".to_string());
    }
    let (host_raw, port_suffix) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h, p),
        Some((_, "")) => (authority.strip_suffix(':').unwrap_or(authority), ""),
        _ => {
            if authority.contains(':') {
                return Err("url port must be numeric".to_string());
            }
            (authority, "")
        }
    };
    let port_suffix = parse_port_str(port_suffix, scheme)?;
    let host_canonical = match IpAddr::from_str(host_raw) {
        Ok(ip) => ip.to_string(),
        Err(_) => validate_domain(host_raw)?,
    };
    Ok((host_canonical, port_suffix))
}

fn parse_port_tail(tail: &str, scheme: &str) -> Result<String, String> {
    if tail.is_empty() {
        return Ok(String::new());
    }
    let port_str = tail
        .strip_prefix(':')
        .ok_or_else(|| "unexpected characters after ipv6 host".to_string())?;
    parse_port_str(port_str, scheme)
}

fn parse_port_str(port_str: &str, scheme: &str) -> Result<String, String> {
    if port_str.is_empty() {
        return Ok(String::new());
    }
    if !port_str.chars().all(|c| c.is_ascii_digit()) {
        return Err("url port must be numeric".to_string());
    }
    let port: u32 = port_str
        .parse()
        .map_err(|_| "url port is out of range".to_string())?;
    if port == 0 || port > 65535 {
        return Err("url port must be between 1 and 65535".to_string());
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    if port == default_port {
        Ok(String::new()) // canonical: drop the default port
    } else {
        Ok(format!(":{port}"))
    }
}

/// Host portion of a canonical URL produced by validate_url (for exclusion matching).
pub fn url_host(canonical_url: &str) -> Option<String> {
    let rest = canonical_url.split_once("://").map(|(_, r)| r)?;
    let authority = rest.split(['/', '?']).next()?;
    if let Some(inside) = authority.strip_prefix('[') {
        return inside.split(']').next().map(|s| s.to_string());
    }
    let host = authority
        .rsplit_once(':')
        .map(|(h, p)| {
            if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
                h
            } else {
                authority
            }
        })
        .unwrap_or(authority);
    Some(host.to_ascii_lowercase())
}

enum Exclusion {
    Domain(String),
    Ip(IpAddr),
    Net(IpNet),
}

fn classify_exclusion(exclusion: &str) -> Option<Exclusion> {
    if let Ok(net) = exclusion.parse::<IpNet>() {
        Some(Exclusion::Net(net))
    } else if let Ok(ip) = exclusion.parse::<IpAddr>() {
        Some(Exclusion::Ip(ip))
    } else {
        Some(Exclusion::Domain(exclusion.to_ascii_lowercase()))
    }
}

fn domain_matches(host: &str, excluded_domain: &str) -> bool {
    host == excluded_domain || host.ends_with(&format!(".{excluded_domain}"))
}

/// Does any exclusion match this target? Conservative: any overlap blocks.
pub fn exclusion_matches_target(exclusion: &str, target: &TargetRecord) -> bool {
    let Some(excl) = classify_exclusion(exclusion) else {
        return false;
    };
    match target.kind {
        TargetKind::Domain => match excl {
            Exclusion::Domain(d) => domain_matches(&target.value, &d),
            _ => false,
        },
        TargetKind::Ip => {
            let Ok(ip) = target.value.parse::<IpAddr>() else {
                return false;
            };
            match excl {
                Exclusion::Ip(e) => e == ip,
                Exclusion::Net(n) => n.contains(&ip),
                Exclusion::Domain(_) => false,
            }
        }
        TargetKind::Cidr => {
            let Ok(net) = target.value.parse::<IpNet>() else {
                return false;
            };
            match excl {
                Exclusion::Net(e) => e.contains(&net.network()) || net.contains(&e.network()),
                Exclusion::Ip(e) => net.contains(&e),
                Exclusion::Domain(_) => false,
            }
        }
        TargetKind::Url => {
            let Some(host) = url_host(&target.value) else {
                return false;
            };
            match excl {
                Exclusion::Domain(d) => domain_matches(&host, &d),
                Exclusion::Ip(e) => host.parse::<IpAddr>().map(|h| h == e).unwrap_or(false),
                Exclusion::Net(n) => host
                    .parse::<IpAddr>()
                    .map(|h| n.contains(&h))
                    .unwrap_or(false),
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScopeEvaluation {
    pub scannable: bool,
    /// Stable machine-readable reason codes; empty iff scannable.
    pub reasons: Vec<String>,
    pub matched_exclusions: Vec<String>,
}

/// Pure evaluation of whether a target may be scanned *right now*.
pub fn evaluate_scannability(target: &TargetRecord, now: DateTime<Utc>) -> ScopeEvaluation {
    let mut reasons: Vec<String> = Vec::new();
    match target.authz_status {
        AuthzStatus::Pending => reasons.push("scope_not_approved".to_string()),
        AuthzStatus::Rejected => {
            reasons.push("scope_not_approved".to_string());
            reasons.push("scope_rejected".to_string());
        }
        AuthzStatus::Approved => match target.expires_at {
            None => reasons.push("scope_expiry_missing".to_string()),
            Some(exp) if exp <= now => reasons.push("scope_expired".to_string()),
            _ => {}
        },
    }
    let matched_exclusions: Vec<String> = target
        .exclusions
        .iter()
        .filter(|e| exclusion_matches_target(e, target))
        .cloned()
        .collect();
    if !matched_exclusions.is_empty() {
        reasons.push("excluded_by_active_exclusion".to_string());
    }
    ScopeEvaluation {
        scannable: reasons.is_empty(),
        reasons,
        matched_exclusions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn target(kind: TargetKind, value: &str) -> TargetRecord {
        let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        TargetRecord {
            id: uuid::Uuid::nil(),
            workspace_id: uuid::Uuid::nil(),
            owner_id: uuid::Uuid::nil(),
            name: "t".into(),
            kind,
            value: value.into(),
            description: None,
            authz_status: AuthzStatus::Approved,
            approved_by: Some(uuid::Uuid::nil()),
            approved_at: Some(now),
            expires_at: Some(now + chrono::Duration::days(30)),
            exclusions: vec![],
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn domain_normalization_and_rejection() {
        assert_eq!(validate_domain("Example.COM.").unwrap(), "example.com");
        assert_eq!(validate_domain("lab-host").unwrap(), "lab-host");
        assert!(validate_domain("").is_err());
        assert!(validate_domain("bad_domain!.com").is_err());
        assert!(validate_domain("-lead.com").is_err());
        assert!(validate_domain("a..b").is_err());
        assert!(validate_domain("white space.com").is_err());
    }

    #[test]
    fn ip_and_cidr_validation() {
        assert_eq!(validate_ip("127.0.0.1").unwrap(), "127.0.0.1");
        assert!(validate_ip("999.1.1.1").is_err());
        assert_eq!(validate_cidr("10.0.0.0/24").unwrap(), "10.0.0.0/24");
        assert!(
            validate_cidr("10.0.0.1/24").is_err(),
            "host bits set must be rejected"
        );
        assert!(validate_cidr("0.0.0.0/0").is_err(), "/0 must be rejected");
        assert!(validate_cidr("10.0.0.0/33").is_err());
    }

    #[test]
    fn url_validation() {
        assert_eq!(
            validate_url("http://Example.COM:80/a?b=1").unwrap(),
            "http://example.com/a?b=1"
        );
        assert_eq!(
            validate_url("https://example.com:8443").unwrap(),
            "https://example.com:8443"
        );
        assert_eq!(
            validate_url("http://[::1]:8080/x").unwrap(),
            "http://[::1]:8080/x"
        );
        assert!(validate_url("ftp://example.com").is_err());
        assert!(
            validate_url("https://user:pass@example.com/").is_err(),
            "userinfo rejected"
        );
        assert!(validate_url("https://example.com/#frag").is_err());
        assert!(validate_url("example.com/path").is_err(), "scheme required");
        assert!(validate_url("https://example.com:99999/").is_err());
    }

    #[test]
    fn approved_unexpired_target_is_scannable() {
        let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let t = target(TargetKind::Domain, "example.com");
        let ev = evaluate_scannability(&t, now);
        assert!(ev.scannable, "{ev:?}");
        assert!(ev.reasons.is_empty());
    }

    #[test]
    fn pending_rejected_expired_are_not_scannable() {
        let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let mut t = target(TargetKind::Domain, "example.com");
        t.authz_status = AuthzStatus::Pending;
        assert!(!evaluate_scannability(&t, now).scannable);
        t.authz_status = AuthzStatus::Rejected;
        let ev = evaluate_scannability(&t, now);
        assert!(!ev.scannable && ev.reasons.iter().any(|r| r == "scope_rejected"));
        t.authz_status = AuthzStatus::Approved;
        t.expires_at = Some(now - chrono::Duration::seconds(1));
        assert!(evaluate_scannability(&t, now)
            .reasons
            .iter()
            .any(|r| r == "scope_expired"));
        t.expires_at = None;
        assert!(evaluate_scannability(&t, now)
            .reasons
            .iter()
            .any(|r| r == "scope_expiry_missing"));
    }

    #[test]
    fn exclusions_match_conservatively() {
        let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let mut t = target(TargetKind::Domain, "sub.example.com");
        t.exclusions = vec!["example.com".into()];
        let ev = evaluate_scannability(&t, now);
        assert!(!ev.scannable && ev.matched_exclusions.len() == 1);

        let mut t2 = target(TargetKind::Cidr, "10.0.0.0/24");
        t2.exclusions = vec!["10.0.0.128/25".into()];
        assert!(
            !evaluate_scannability(&t2, now).scannable,
            "overlapping CIDR must block"
        );

        let mut t3 = target(TargetKind::Ip, "10.0.0.5");
        t3.exclusions = vec!["10.0.0.0/24".into()];
        assert!(!evaluate_scannability(&t3, now).scannable);

        let mut t4 = target(TargetKind::Url, "http://internal.example.com:8080/admin");
        t4.exclusions = vec!["internal.example.com".into()];
        assert!(!evaluate_scannability(&t4, now).scannable);

        let mut t5 = target(TargetKind::Domain, "other.example.org");
        t5.exclusions = vec!["example.com".into()];
        assert!(
            evaluate_scannability(&t5, now).scannable,
            "unrelated exclusion must not block"
        );
    }
}
