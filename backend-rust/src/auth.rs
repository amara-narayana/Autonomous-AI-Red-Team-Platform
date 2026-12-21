//! Authentication primitives: Argon2id password hashing, HS256 bearer
//! tokens, the Axum `AuthUser` extractor, password policy, and a simple
//! in-memory login-failure guard.
//!
//! Token design (no `alg` negotiation, ever):
//! - header is the exact constant `{"alg":"HS256","typ":"JWT"}`;
//! - signature is HMAC-SHA256 over `base64url(header).base64url(payload)`;
//! - verification recomputes the MAC and compares in constant time, then
//!   checks `exp`/`iat`;
//! - claims carry user id, workspace id, role, iat, exp, jti. The database
//!   record is authoritative: after signature verification the extractor
//!   reloads the user and uses the *stored* role/workspace/is_active, so a
//!   stale token cannot retain revoked privileges.

use std::collections::HashMap;
use std::sync::Mutex;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::{Role, UserRecord};
use crate::AppState;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Password hashing (Argon2id, OWASP-consistent parameters for a small VM:
// 19 MiB, t=2, p=1 - one hash is tens of ms and ~19 MiB transiently.)
// ---------------------------------------------------------------------------

fn argon2id() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(19 * 1024, 2, 1, Some(32)).expect("static valid argon2 params"),
    )
}

pub fn hash_password(password: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    argon2id()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::internal(anyhow::anyhow!("password hashing failed: {e}")))
}

pub fn verify_password(password: &str, stored_phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_phc) else {
        return false;
    };
    argon2id()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// PHC hash of a throwaway password, computed once, used to spend comparable
/// time when a login names an unknown account (reduces user enumeration).
pub fn dummy_password_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| {
        hash_password("dummy-password-for-login-timing-only")
            .expect("argon2 hashing must work for the dummy hash")
    })
}

// ---------------------------------------------------------------------------
// Password policy
// ---------------------------------------------------------------------------

const WEAK_PASSWORDS: &[&str] = &[
    "password1234",
    "password12345",
    "123456789012",
    "qwerty123456",
    "letmein12345",
    "admin1234567",
    "changeme1234",
];

pub fn validate_password(password: &str, username: &str, email: &str) -> Result<(), AppError> {
    let validation = |msg: &str| AppError::Validation(msg.to_string());
    if password.chars().count() < 12 {
        return Err(validation("password must be at least 12 characters"));
    }
    if password.len() > 128 {
        return Err(validation("password must be at most 128 bytes"));
    }
    if !password.chars().any(|c| c.is_ascii_alphabetic()) {
        return Err(validation("password must contain at least one letter"));
    }
    if !password.chars().any(|c| c.is_ascii_digit()) {
        return Err(validation("password must contain at least one digit"));
    }
    let lower = password.to_ascii_lowercase();
    if WEAK_PASSWORDS.contains(&lower.as_str()) {
        return Err(validation("password is too common"));
    }
    if username.len() >= 3 && lower.contains(&username.to_ascii_lowercase()) {
        return Err(validation("password must not contain the username"));
    }
    let email_local = email.split('@').next().unwrap_or(email);
    if email_local.len() >= 3 && lower == email_local.to_ascii_lowercase() {
        return Err(validation("password must not equal the email name"));
    }
    Ok(())
}

pub fn validate_email(email: &str) -> Result<String, AppError> {
    let e = email.trim().to_ascii_lowercase();
    let parts: Vec<&str> = e.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[0].len() > 64 {
        return Err(AppError::Validation("invalid email address".to_string()));
    }
    // Domain part must pass the same strict domain validation as targets.
    crate::scope::validate_domain(parts[1])
        .map_err(|_| AppError::Validation("invalid email address".to_string()))?;
    if e.len() > 254 {
        return Err(AppError::Validation(
            "email exceeds 254 characters".to_string(),
        ));
    }
    Ok(e)
}

pub fn validate_username(username: &str) -> Result<String, AppError> {
    let u = username.trim();
    if !(3..=64).contains(&u.len())
        || !u
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AppError::Validation(
            "username must be 3-64 characters of letters, digits, '.', '_' or '-'".to_string(),
        ));
    }
    Ok(u.to_string())
}

// ---------------------------------------------------------------------------
// HS256 tokens
// ---------------------------------------------------------------------------

const TOKEN_HEADER_JSON: &str = r#"{"alg":"HS256","typ":"JWT"}"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub wid: Uuid,
    pub role: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
}

#[derive(Clone)]
pub struct TokenService {
    secret: Vec<u8>,
    ttl_minutes: i64,
}

impl TokenService {
    pub fn new(secret: &str, ttl_minutes: i64) -> Self {
        TokenService {
            secret: secret.as_bytes().to_vec(),
            ttl_minutes,
        }
    }

    pub fn issue(&self, user: &UserRecord, now: DateTime<Utc>) -> (String, DateTime<Utc>) {
        let exp_time = now + Duration::minutes(self.ttl_minutes);
        let claims = Claims {
            sub: user.id,
            wid: user.workspace_id,
            role: user.role.as_str().to_string(),
            iat: now.timestamp(),
            exp: exp_time.timestamp(),
            jti: Uuid::new_v4(),
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(TOKEN_HEADER_JSON.as_bytes());
        let payload_json = serde_json::to_string(&claims).expect("claims serialise");
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = self.sign(signing_input.as_bytes());
        (
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)),
            exp_time,
        )
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("hmac accepts any key length");
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }

    pub fn verify(&self, token: &str, now: DateTime<Utc>) -> Result<Claims, AppError> {
        let unauthorized = |m: &str| AppError::Unauthorized(m.to_string());
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(unauthorized("malformed token"));
        }
        let header_json = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| unauthorized("malformed token header"))?;
        if header_json != TOKEN_HEADER_JSON.as_bytes() {
            // Pinning the exact header rejects alg=none / alg confusion outright.
            return Err(unauthorized("unexpected token header"));
        }
        let signature = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| unauthorized("malformed token signature"))?;
        let expected = self.sign(format!("{}.{}", parts[0], parts[1]).as_bytes());
        if !constant_time_eq(&signature, &expected) {
            return Err(unauthorized("invalid token signature"));
        }
        let payload_json = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| unauthorized("malformed token payload"))?;
        let claims: Claims = serde_json::from_slice(&payload_json)
            .map_err(|_| unauthorized("malformed token payload"))?;
        let now_ts = now.timestamp();
        if claims.exp <= now_ts {
            return Err(unauthorized("token expired"));
        }
        if claims.iat > now_ts + 60 {
            return Err(unauthorized("token issued in the future"));
        }
        Ok(claims)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Authenticated user extractor
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub email: String,
    pub username: String,
    pub role: Role,
}

impl From<&UserRecord> for AuthUser {
    fn from(u: &UserRecord) -> Self {
        AuthUser {
            id: u.id,
            workspace_id: u.workspace_id,
            email: u.email.clone(),
            username: u.username.clone(),
            role: u.role,
        }
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .ok_or_else(|| AppError::Unauthorized("missing Authorization header".to_string()))?
            .to_str()
            .map_err(|_| AppError::Unauthorized("malformed Authorization header".to_string()))?;
        let token = header.strip_prefix("Bearer ").ok_or_else(|| {
            AppError::Unauthorized("Authorization must be a Bearer token".to_string())
        })?;
        if token.is_empty() || token.chars().any(|c| c.is_whitespace()) {
            return Err(AppError::Unauthorized("malformed Bearer token".to_string()));
        }
        let claims = state.token_service.verify(token, Utc::now())?;
        // Database is authoritative for role/workspace/active (see module docs).
        let user = state
            .store
            .user_by_id(claims.sub)
            .await?
            .ok_or_else(|| AppError::Unauthorized("account no longer exists".to_string()))?;
        if !user.is_active {
            return Err(AppError::Unauthorized("account is inactive".to_string()));
        }
        if user.workspace_id != claims.wid {
            return Err(AppError::Unauthorized(
                "token workspace mismatch".to_string(),
            ));
        }
        Ok(AuthUser::from(&user))
    }
}

// ---------------------------------------------------------------------------
// Login failure guard (per-process; documented limitation for multi-instance
// deployments - a shared store/Redis limiter would replace this later).
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FailState {
    failures: u32,
    first_failure_at: Option<DateTime<Utc>>,
    locked_until: Option<DateTime<Utc>>,
}

pub struct LoginGuard {
    state: Mutex<HashMap<String, FailState>>,
    max_failures: u32,
    window_minutes: i64,
    lockout_minutes: i64,
}

impl Default for LoginGuard {
    fn default() -> Self {
        LoginGuard {
            state: Mutex::new(HashMap::new()),
            max_failures: 5,
            window_minutes: 15,
            lockout_minutes: 15,
        }
    }
}

impl LoginGuard {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(identifier: &str) -> String {
        identifier.trim().to_ascii_lowercase()
    }

    /// Ok(()) if an attempt may proceed; Err(retry_after) if locked out.
    pub fn check(&self, identifier: &str, now: DateTime<Utc>) -> Result<(), Duration> {
        let key = Self::key(identifier);
        let mut guard = self.state.lock().expect("login guard mutex poisoned");
        let Some(entry) = guard.get_mut(&key) else {
            return Ok(());
        };
        if let Some(until) = entry.locked_until {
            if now < until {
                return Err(until - now);
            }
            entry.failures = 0;
            entry.locked_until = None;
            entry.first_failure_at = None;
        }
        Ok(())
    }

    pub fn record_failure(&self, identifier: &str, now: DateTime<Utc>) {
        let key = Self::key(identifier);
        let mut guard = self.state.lock().expect("login guard mutex poisoned");
        let entry = guard.entry(key).or_default();
        match entry.first_failure_at {
            Some(first) if now - first > Duration::minutes(self.window_minutes) => {
                entry.failures = 1;
                entry.first_failure_at = Some(now);
            }
            Some(_) => entry.failures += 1,
            None => {
                entry.failures = 1;
                entry.first_failure_at = Some(now);
            }
        }
        if entry.failures >= self.max_failures {
            entry.locked_until = Some(now + Duration::minutes(self.lockout_minutes));
        }
    }

    pub fn record_success(&self, identifier: &str) {
        let key = Self::key(identifier);
        if let Ok(mut guard) = self.state.lock() {
            guard.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_user() -> UserRecord {
        UserRecord {
            id: Uuid::new_v4(),
            workspace_id: Uuid::new_v4(),
            email: "a@example.com".into(),
            username: "alice".into(),
            password_hash: "unused".into(),
            role: Role::Analyst,
            is_active: true,
            created_at: Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
        }
    }

    #[test]
    fn password_roundtrip_and_wrong_password() {
        let hash = hash_password("correct horse battery staple 9").unwrap();
        assert!(
            hash.starts_with("$argon2id$"),
            "argon2id PHC expected: {hash}"
        );
        assert!(verify_password("correct horse battery staple 9", &hash));
        assert!(!verify_password("wrong password 12345", &hash));
        assert!(!verify_password("anything12345", "not-a-phc-string"));
    }

    #[test]
    fn password_policy_rejects_weak() {
        assert!(validate_password("short1", "alice", "a@example.com").is_err());
        assert!(validate_password("alllettersnodigits", "alice", "a@example.com").is_err());
        assert!(validate_password("123456789012", "alice", "a@example.com").is_err());
        assert!(validate_password("alice2024password", "alice", "a@example.com").is_err());
        assert!(validate_password("Str0ng-and-unique-pw", "alice", "a@example.com").is_ok());
    }

    #[test]
    fn token_roundtrip_tamper_expiry_and_alg_none() {
        let svc = TokenService::new("test-secret-at-least-32-chars-long!!", 30);
        let user = sample_user();
        let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let (token, _) = svc.issue(&user, now);
        let claims = svc.verify(&token, now).unwrap();
        assert_eq!(claims.sub, user.id);
        assert_eq!(claims.wid, user.workspace_id);

        // Tampered payload.
        let mut parts: Vec<&str> = token.split('.').collect();
        let payload = parts[1].to_string();
        let tampered_payload = format!(
            "{}{}",
            &payload[..4],
            if payload.as_bytes()[4] == b'A' {
                "B"
            } else {
                "A"
            }
        );
        let mut owned = tampered_payload;
        owned.push_str(&payload[5..]);
        parts[1] = &owned;
        assert!(
            svc.verify(&parts.join("."), now).is_err(),
            "tampered payload must fail"
        );

        // alg=none style header with real payload and empty signature.
        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let real_payload = token.split('.').nth(1).unwrap();
        let forged = format!("{none_header}.{real_payload}.");
        assert!(svc.verify(&forged, now).is_err(), "alg=none must fail");
        assert!(
            svc.verify(&token, now + Duration::minutes(31)).is_err(),
            "expired must fail"
        );
    }

    #[test]
    fn login_guard_locks_and_resets() {
        let guard = LoginGuard::new();
        let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        for _ in 0..5 {
            assert!(guard.check("alice", now).is_ok());
            guard.record_failure("Alice", now);
        }
        assert!(
            guard.check("alice", now).is_err(),
            "locked after 5 failures"
        );
        assert!(
            guard.check("bob", now).is_ok(),
            "other identifiers unaffected"
        );
        guard.record_success("alice");
        assert!(guard.check("alice", now).is_ok(), "success resets");
        // Lockout expires.
        for _ in 0..5 {
            guard.record_failure("carol", now);
        }
        assert!(guard.check("carol", now + Duration::minutes(16)).is_ok());
    }
}
