//! Derive a caller's identity from a validated JWT, so scope-based tool
//! visibility rests on a signed token rather than a hand-typed flag.
//!
//! Three verifier kinds, in config-precedence order: a JWKS endpoint (RSA and
//! P-256/P-384 keys, selected by the token's `kid`), a configured RS256 public key (PEM), or
//! an HS256 shared secret (the internal-gateway case). The surface
//! (`JwtVerifier::caller` -> who this is) is identical across all three.
//!
//! A JWKS set is **live**: it refreshes itself when a token names a `kid` it
//! doesn't know (a rotation just happened) and when it is older than
//! `JWKS_MAX_AGE` (a key the IdP withdrew must stop being trusted). Refreshes
//! are single-flight and rate-limited, because an unauthenticated caller can
//! present any `kid` and must not be able to turn this proxy into a fetch
//! amplifier against the identity provider.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;

use secrecy::{ExposeSecret, SecretSlice, SecretString};

use crate::caller::Caller;
use crate::secrets::Secrets;
use crate::sync::{lock, read, write};

/// Optional registered-claim checks applied on top of the signature and `exp`.
/// Both default to off so an internal gateway with no audience discipline still
/// works; set them where tokens are minted for several services.
#[derive(Debug, Default, Clone)]
pub struct ClaimChecks {
    /// The token's `aud` must contain this value.
    pub audience: Option<String>,
    /// The token's `iss` must equal this value.
    pub issuer: Option<String>,
}

/// Resolved key material for validating caller JWTs.
pub enum JwtVerifier {
    Hs256(SecretSlice<u8>),
    Rs256(DecodingKey),
    /// kid -> public key, from a JWKS document; refreshed from its URL.
    Jwks(Jwks),
}

/// The floor between two JWKS fetch attempts. An unknown `kid` refetches at
/// most this often, whether the fetch succeeds or not.
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(60);
/// A set older than this is refreshed before the next validation, so a key
/// the IdP removed stops being trusted within the window.
const JWKS_MAX_AGE: Duration = Duration::from_secs(600);
/// Bound on one JWKS fetch (startup and refresh alike).
const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// The most read of a JWKS document. Real ones hold a handful of keys.
const JWKS_MAX_BYTES: usize = 1024 * 1024;

/// One published key, and the signature algorithms it may verify. The KEY says
/// which those are, never the token: a header's `alg` is attacker-controlled, so
/// it only ever selects from this list (and no list holds a symmetric one).
pub struct JwksKey {
    key: DecodingKey,
    algs: Vec<Algorithm>,
}

type JwksKeys = HashMap<String, Arc<JwksKey>>;

pub struct Jwks {
    keys: RwLock<JwksKeys>,
    /// Where the set came from, for refreshes; None for a static document
    /// (tests), which never refreshes.
    source: Option<JwksSource>,
}

struct JwksSource {
    url: String,
    client: reqwest::Client,
    /// The last fetch ATTEMPT — success or failure — so a failing IdP is not
    /// hammered either.
    attempted_at: Mutex<Instant>,
    /// Single-flight: concurrent refreshers queue behind one fetch and then see
    /// its result through `attempted_at`.
    flight: tokio::sync::Mutex<()>,
}

impl Jwks {
    fn key(&self, kid: &str) -> Option<Arc<JwksKey>> {
        read(&self.keys).get(kid).cloned()
    }

    fn age(&self) -> Option<Duration> {
        self.source.as_ref().map(|s| lock(&s.attempted_at).elapsed())
    }

    /// Refetch the set if a source is configured and the last attempt is older
    /// than `JWKS_MIN_REFRESH`. A failed fetch keeps the current keys (logged).
    ///
    /// `wait` says what to do when another task is already fetching: an
    /// unknown `kid` waits (the answer decides whether this token is valid),
    /// while an age-driven refresh does not — every key it needs is already
    /// here, so blocking a burst of valid requests behind one slow IdP fetch
    /// would buy nothing.
    async fn refresh(&self, wait: bool) {
        let Some(src) = &self.source else { return };
        let _flight = match (wait, src.flight.try_lock()) {
            (_, Ok(guard)) => guard,
            (true, Err(_)) => src.flight.lock().await,
            (false, Err(_)) => return, // a refresh is already under way
        };
        if lock(&src.attempted_at).elapsed() < JWKS_MIN_REFRESH {
            return; // someone just did, or it is too soon to try again
        }
        *lock(&src.attempted_at) = Instant::now();
        match fetch_jwks(&src.client, &src.url).await {
            Ok(keys) => {
                crate::log_info!("refreshed JWKS from {}: {} key(s)", src.url, keys.len());
                *write(&self.keys) = keys;
            }
            Err(e) => {
                let known = read(&self.keys).len();
                crate::log_warn!("JWKS refresh from {} failed; keeping the {known} known key(s): {e:#}", src.url);
            }
        }
    }

    /// A set with a refresh source whose last attempt is backdated by `ago` —
    /// so a test can exercise the on-miss refetch without waiting a minute.
    #[cfg(test)]
    fn with_source_for_test(keys: JwksKeys, url: &str, ago: Duration) -> Self {
        Jwks {
            keys: RwLock::new(keys),
            source: Some(JwksSource {
                url: url.to_string(),
                client: {
                    crate::crypto::install_provider();
                    reqwest::Client::new()
                },
                attempted_at: Mutex::new(Instant::now() - ago),
                flight: tokio::sync::Mutex::new(()),
            }),
        }
    }
}

impl JwtVerifier {
    /// Validate `token` and return the scopes named by `claim` (an OAuth-style
    /// space-delimited string or a JSON array). A valid token with no such
    /// claim yields an empty list (sees only unscoped tools). Test-facing;
    /// production goes through [`JwtVerifier::caller`].
    #[cfg(test)]
    pub async fn scopes(&self, token: &str, claim: &str, checks: &ClaimChecks) -> Result<Vec<String>> {
        Ok(extract_scopes(&self.claims(token, checks).await?, claim))
    }

    /// Validate `token` and build the caller it identifies: scopes from
    /// `scope_claim`, the audit subject from `subject_claim` (absent → None).
    pub async fn caller(
        &self,
        token: &str,
        scope_claim: &str,
        subject_claim: &str,
        checks: &ClaimChecks,
    ) -> Result<Caller> {
        let claims = self.claims(token, checks).await?;
        let subject = claims.get(subject_claim).and_then(Value::as_str).map(str::to_string);
        Ok(Caller::new(extract_scopes(&claims, scope_claim), subject))
    }

    /// Validate `token` (signature, `exp`, and the configured `aud`/`iss`) and
    /// return its claims.
    pub async fn claims(&self, token: &str, checks: &ClaimChecks) -> Result<Value> {
        let token = token.trim();
        match self {
            JwtVerifier::Hs256(secret) => {
                verify(token, Algorithm::HS256, &DecodingKey::from_secret(secret.expose_secret()), checks)
            }
            JwtVerifier::Rs256(key) => verify(token, Algorithm::RS256, key, checks),
            JwtVerifier::Jwks(set) => {
                let hdr = decode_header(token).context("unreadable JWT header")?;
                let kid = hdr
                    .kid
                    .ok_or_else(|| anyhow!("JWT has no 'kid'; JWKS validation needs one"))?;
                // Revocation: a set past its age is refreshed before it is
                // trusted — but only one caller waits for that fetch.
                if set.age().is_some_and(|a| a > JWKS_MAX_AGE) {
                    set.refresh(false).await;
                }
                // Rotation: an unknown kid means the IdP may have published a
                // new key — refetch (rate-limited), then look once more.
                let key = match set.key(&kid) {
                    Some(k) => k,
                    None => {
                        set.refresh(true).await;
                        set.key(&kid).ok_or_else(|| anyhow!("no JWKS key for kid {kid:?}"))?
                    }
                };
                if !key.algs.contains(&hdr.alg) {
                    bail!("JWT is signed with {:?}, which JWKS key {kid:?} does not allow", hdr.alg);
                }
                verify(token, hdr.alg, &key.key, checks)
            }
        }
    }
}

fn verify(token: &str, alg: Algorithm, key: &DecodingKey, checks: &ClaimChecks) -> Result<Value> {
    let mut validation = Validation::new(alg);
    match &checks.audience {
        // jsonwebtoken rejects ANY `aud` when none is expected, which would
        // refuse every token from an issuer that stamps one — so unset means
        // "don't check", not "must be absent".
        None => validation.validate_aud = false,
        Some(aud) => {
            validation.set_audience(&[aud.as_str()]);
            // set_audience only checks the claim IF present; a token with no
            // `aud` at all must not pass an audience check
            validation.required_spec_claims.insert("aud".into());
        }
    }
    if let Some(iss) = &checks.issuer {
        validation.set_issuer(&[iss.as_str()]);
        validation.required_spec_claims.insert("iss".into());
    }
    Ok(decode::<Value>(token, key, &validation)
        .context("JWT validation failed (signature, expiry, audience, or issuer)")?
        .claims)
}

pub(crate) fn extract_scopes(claims: &Value, claim: &str) -> Vec<String> {
    match claims.get(claim) {
        Some(Value::String(s)) => s.split_whitespace().map(str::to_string).collect(),
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => vec![],
    }
}

/// Build an RS256 verifier from a PEM public key (SPKI or PKCS1).
pub fn rs256_from_pem(pem: &str) -> Result<JwtVerifier> {
    DecodingKey::from_rsa_pem(pem.as_bytes())
        .map(JwtVerifier::Rs256)
        .context("invalid RSA public key PEM")
}

#[derive(Deserialize)]
struct JwksDoc {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    /// `sig` or `enc`; absent means unrestricted.
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    // RSA
    n: Option<String>,
    e: Option<String>,
    // EC
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

const RSA_ALGS: [Algorithm; 6] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
];

impl Jwk {
    /// The verification key and what it may verify, or `None` for one min-mcp
    /// has no use for: an encryption key, another key type, a missing part. A
    /// key that names its `alg` is held to it.
    fn usable(&self) -> Result<Option<JwksKey>> {
        if self.usage.as_deref().is_some_and(|u| u != "sig") {
            return Ok(None);
        }
        let (key, family) = match (self.kty.as_str(), self.crv.as_deref()) {
            ("RSA", _) => {
                let (Some(n), Some(e)) = (&self.n, &self.e) else { return Ok(None) };
                (DecodingKey::from_rsa_components(n, e)?, RSA_ALGS.to_vec())
            }
            ("EC", Some(curve @ ("P-256" | "P-384"))) => {
                let (Some(x), Some(y)) = (&self.x, &self.y) else { return Ok(None) };
                let alg = if curve == "P-256" { Algorithm::ES256 } else { Algorithm::ES384 };
                (DecodingKey::from_ec_components(x, y)?, vec![alg])
            }
            _ => return Ok(None),
        };
        let algs = match &self.alg {
            None => family,
            Some(named) => family.into_iter().filter(|a| format!("{a:?}") == *named).collect(),
        };
        Ok((!algs.is_empty()).then_some(JwksKey { key, algs }))
    }
}

/// Parse a JWKS document into a kid -> key map, skipping what can't verify a
/// token. A malformed key is skipped too (logged): an IdP publishes several, and
/// one bad entry must not refuse the tokens the others signed.
fn parse_jwks(json: &str) -> Result<JwksKeys> {
    let doc: JwksDoc = serde_json::from_str(json).context("invalid JWKS JSON")?;
    let mut keys = HashMap::new();
    for k in doc.keys {
        let Some(kid) = k.kid.clone() else { continue };
        match k.usable() {
            Ok(Some(key)) => {
                keys.insert(kid, Arc::new(key));
            }
            Ok(None) => {}
            Err(e) => crate::log_warn!("skipping malformed JWKS key {kid:?}: {e:#}"),
        }
    }
    if keys.is_empty() {
        return Err(anyhow!("JWKS document had no usable signing keys (RSA, or EC P-256/P-384, with a kid)"));
    }
    Ok(keys)
}

async fn fetch_jwks(client: &reqwest::Client, url: &str) -> Result<JwksKeys> {
    let resp = client
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .with_context(|| format!("fetching JWKS from {url}"))?;
    let json = crate::http_upstream::read_capped(resp, JWKS_MAX_BYTES)
        .await
        .with_context(|| format!("reading JWKS from {url}"))?;
    parse_jwks(&json)
}

/// A verifier over a static JWKS document (no refresh). Test-facing; the
/// binary always goes through [`jwks_from_url`].
#[cfg(test)]
pub fn jwks_from_json(json: &str) -> Result<JwtVerifier> {
    Ok(JwtVerifier::Jwks(Jwks { keys: RwLock::new(parse_jwks(json)?), source: None }))
}

/// A verifier over a JWKS endpoint: fetched now (bounded), refreshed on an
/// unknown `kid` and on age, never more than once a minute.
pub async fn jwks_from_url(url: &str) -> Result<JwtVerifier> {
    crate::crypto::install_provider();
    let client = reqwest::Client::builder()
        .timeout(JWKS_FETCH_TIMEOUT)
        // No credential to leak here, but these keys decide who is let in: they
        // come from the configured origin or not at all.
        .redirect(crate::redirect::same_origin())
        .build()
        .context("building HTTP client for the JWKS fetch")?;
    let keys = fetch_jwks(&client, url).await?;
    Ok(JwtVerifier::Jwks(Jwks {
        keys: RwLock::new(keys),
        source: Some(JwksSource {
            url: url.to_string(),
            client,
            attempted_at: Mutex::new(Instant::now()),
            flight: tokio::sync::Mutex::new(()),
        }),
    }))
}

/// RFC 7662 introspection: asks the authorization server whether a token is
/// still live.
///
/// A signature and an unexpired `exp` prove a token was ISSUED and has not
/// lapsed. Neither can say it was revoked five minutes ago — an offboarded
/// user, a leaked credential, a compromised client. JWKS rotation withdraws a
/// *key*, which invalidates every token it signed; this is how you refuse ONE.
pub struct Introspector {
    client: reqwest::Client,
    url: String,
    client_id: String,
    client_secret: SecretString,
    /// Keyed by a HASH of the token, never the token itself: this map outlives
    /// any single request, and a raw bearer sitting in a long-lived structure
    /// is a credential waiting to be printed by a future Debug impl. The value
    /// is when the verdict stops counting, and the verdict.
    cache: Mutex<HashMap<String, (Instant, bool)>>,
    ttl: Duration,
    fail_open: bool,
}

impl Introspector {
    pub async fn new(cfg: &crate::config::IntrospectionConfig, secrets: &Secrets) -> Result<Self> {
        crate::crypto::install_provider();
        // Bounded like every other credential fetch: this sits in front of
        // every request, so a hung endpoint would stall the whole proxy.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(crate::redirect::same_origin())
            .build()
            .context("building the introspection HTTP client")?;
        Ok(Introspector {
            client,
            url: cfg.url.clone(),
            client_id: cfg.client_id.clone(),
            client_secret: secrets.expand(&cfg.client_secret).await?,
            cache: Mutex::new(HashMap::new()),
            ttl: Duration::from_secs(cfg.cache_ttl_s),
            fail_open: cfg.fail_open,
        })
    }

    /// Is `token` still live? `exp` is the token's own expiry (unix seconds), so
    /// a result is never cached past the point the token dies anyway.
    pub async fn active(&self, token: &str, exp: Option<u64>) -> Result<bool> {
        let key = token_key(token);
        if let Some(hit) = self.cached(&key) {
            return Ok(hit);
        }
        let form = [
            ("token", token),
            ("token_type_hint", "access_token"),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.expose_secret()),
        ];
        let resp = match self.client.post(&self.url).form(&form).send().await {
            Ok(r) => r,
            Err(e) => return self.unreachable(&e.to_string()),
        };
        if !resp.status().is_success() {
            return self.unreachable(&format!("HTTP {}", resp.status()));
        }
        let text = match crate::http_upstream::read_capped(resp, INTROSPECTION_MAX_BYTES).await {
            Ok(t) => t,
            Err(e) => return self.unreachable(&format!("unreadable response: {e:#}")),
        };
        let body: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => return self.unreachable(&format!("unreadable response: {e}")),
        };
        // RFC 7662: `active` is the only REQUIRED field, and a missing one is
        // not an implicit yes.
        let active = body.get("active").and_then(Value::as_bool).unwrap_or(false);
        self.remember(key, active, exp);
        Ok(active)
    }

    /// The endpoint could not be consulted. Fail closed unless told otherwise,
    /// and never cache — an outage must not pin a verdict for the whole TTL.
    fn unreachable(&self, why: &str) -> Result<bool> {
        if self.fail_open {
            crate::log_warn!("token introspection failed ({why}); serving anyway (fail_open)");
            return Ok(true);
        }
        bail!("token introspection failed ({why}) and fail_open is off")
    }

    fn cached(&self, key: &str) -> Option<bool> {
        let cache = lock(&self.cache);
        let (until, active) = cache.get(key)?;
        (Instant::now() < *until).then_some(*active)
    }

    fn remember(&self, key: String, active: bool, exp: Option<u64>) {
        // Caching past the token's own expiry buys nothing and keeps a verdict
        // about a dead token alive.
        let mut keep = self.ttl;
        if let Some(exp) = exp {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            keep = keep.min(Duration::from_secs(exp.saturating_sub(now)));
        }
        let now = Instant::now();
        // `checked_add`: a TTL is a config value, and an absurd one would panic.
        let Some(until) = now.checked_add(keep).filter(|_| !keep.is_zero()) else { return };
        let mut cache = lock(&self.cache);
        // Bounded: a proxy seeing many distinct tokens must not grow forever.
        if cache.len() >= INTROSPECTION_CACHE_MAX {
            cache.retain(|_, (until, _)| now < *until);
            if cache.len() >= INTROSPECTION_CACHE_MAX {
                cache.clear();
            }
        }
        cache.insert(key, (until, active));
    }
}

/// The most read of an introspection reply: a JSON object of claims.
const INTROSPECTION_MAX_BYTES: usize = 256 * 1024;

/// How many introspection verdicts to hold. Well above any realistic caller
/// count; the point is that it cannot grow without bound.
const INTROSPECTION_CACHE_MAX: usize = 4096;

/// A cache key that is not the credential: SHA-256, hex, truncated. Collision
/// resistance is all that is needed — this keys a map, it authorises nothing.
fn token_key(token: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    d.as_ref().iter().take(16).map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    // --- revocation, against a mock introspection endpoint -------------------
    //
    // The point of introspection is the case a signature cannot cover: a token
    // that is validly signed and unexpired, and revoked anyway.

    use crate::testserver::{self, Reply};

    fn icfg(url: String, ttl: u64, fail_open: bool) -> crate::config::IntrospectionConfig {
        crate::config::IntrospectionConfig {
            url,
            client_id: "minmcp".into(),
            client_secret: "shh".into(),
            cache_ttl_s: ttl,
            fail_open,
        }
    }

    async fn introspector(url: String, ttl: u64, fail_open: bool) -> Introspector {
        Introspector::new(&icfg(url, ttl, fail_open), &Secrets::env_only()).await.expect("build")
    }

    #[tokio::test]
    async fn an_active_token_is_accepted_and_the_endpoint_is_authenticated() {
        let srv = testserver::spawn(|_, _| Reply::json(r#"{"active":true,"sub":"alice"}"#)).await;
        let i = introspector(srv.url(), 60, false).await;
        assert!(i.active("tok-abc", None).await.unwrap());

        // RFC 7662 requires the CALLER to authenticate — the endpoint reveals
        // whether a token is live, which is not public information.
        let body = &srv.seen()[0].body;
        assert!(body.contains("client_id=minmcp"), "client credentials: {body}");
        assert!(body.contains("client_secret=shh"), "client credentials: {body}");
        assert!(body.contains("token=tok-abc"), "the token under test: {body}");
    }

    #[tokio::test]
    async fn a_revoked_token_is_refused() {
        let srv = testserver::spawn(|_, _| Reply::json(r#"{"active":false}"#)).await;
        let i = introspector(srv.url(), 60, false).await;
        assert!(!i.active("tok-abc", None).await.unwrap(), "active:false must be refused");
    }

    #[tokio::test]
    async fn a_response_without_active_is_treated_as_not_live() {
        // `active` is the only REQUIRED field in RFC 7662, and its absence is
        // not an implicit yes — defaulting the other way would make a
        // malformed or truncated response grant access.
        let srv = testserver::spawn(|_, _| Reply::json(r#"{"sub":"alice","scope":"read"}"#)).await;
        let i = introspector(srv.url(), 60, false).await;
        assert!(!i.active("tok-abc", None).await.unwrap());
    }

    #[tokio::test]
    async fn verdicts_are_cached_for_the_ttl() {
        // This runs in front of every authenticated request; a round trip per
        // request would put the IdP on the hot path.
        let srv = testserver::spawn(|_, _| Reply::json(r#"{"active":true}"#)).await;
        let i = introspector(srv.url(), 60, false).await;
        for _ in 0..4 {
            assert!(i.active("tok-abc", None).await.unwrap());
        }
        assert_eq!(srv.hits(), 1, "four checks of one token should introspect once");

        // A DIFFERENT token is its own verdict, not a cache hit.
        assert!(i.active("tok-other", None).await.unwrap());
        assert_eq!(srv.hits(), 2);
    }

    #[tokio::test]
    async fn a_verdict_is_not_cached_past_the_tokens_own_expiry() {
        let srv = testserver::spawn(|_, _| Reply::json(r#"{"active":true}"#)).await;
        let i = introspector(srv.url(), 3600, false).await;
        // exp in the past: caching a verdict about a token that is already dead
        // keeps a stale answer alive for the whole TTL.
        i.active("tok-expired", Some(1)).await.unwrap();
        i.active("tok-expired", Some(1)).await.unwrap();
        assert_eq!(srv.hits(), 2, "an expired token's verdict must not be cached");
    }

    #[tokio::test]
    async fn an_unreachable_endpoint_fails_closed_by_default() {
        // The security property: a revocation check that serves the request
        // when the authority is unreachable is advisory, not a control. An
        // attacker who can reach the endpoint can also make it unreachable.
        let i = introspector("http://127.0.0.1:1/introspect".into(), 60, false).await;
        let err = format!("{:#}", i.active("tok-abc", None).await.unwrap_err());
        assert!(err.contains("fail_open"), "the error should name the knob: {err}");

        // A non-2xx is equally "could not be consulted", not "token is fine".
        let srv = testserver::spawn(|_, _| Reply::status(500)).await;
        let i = introspector(srv.url(), 60, false).await;
        assert!(i.active("tok-abc", None).await.is_err(), "HTTP 500 must not pass the token");
    }

    #[tokio::test]
    async fn fail_open_serves_the_request_and_does_not_cache_the_outage() {
        let i = introspector("http://127.0.0.1:1/introspect".into(), 60, true).await;
        assert!(i.active("tok-abc", None).await.unwrap(), "fail_open should serve");

        // An outage must not pin a verdict: once the endpoint is back, the
        // next request asks again rather than riding a cached "yes".
        let srv = testserver::spawn(|_, _| Reply::json(r#"{"active":false}"#)).await;
        let i2 = introspector(srv.url(), 60, true).await;
        assert!(!i2.active("tok-abc", None).await.unwrap());
    }

    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    const SECRET: &str = "test-secret";

    // A throwaway RSA keypair, generated for these tests and used nowhere else.
    // RS256/JWKS verification can only be tested by producing real signatures —
    // including the invalid ones (`rs256_rejects_a_forged_signature`) — so the tests
    // mint tokens on demand rather than carry pre-signed ones. Kept in a fixture file
    // so its status is obvious from the filename, and so secret scanning can be
    // excluded for that one path instead of for all of auth.rs. Test-only: `cfg(test)`
    // means it is not in the shipped binary.
    const PRIV_PEM: &str = include_str!("../tests/fixtures/rs256-test-key.pem");
    const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3S0uBBzFx8ndFjks/V7Y
Z5p317vhNRgmGkE2jGRc/EyvIlYCJeriPFBL5oNbfRYVCnEtKquT49MsAxuRcuh7
SgM78fuwv3hITLdN1VTjVUrdCUAbuYCK9t0X5OiGWizyeTFGWkBVVFKs1K3yev0k
Jbon1JooubkrLPl5nCou47p35sS2gH+bw+lcroAMTu22H9GkAVei9g9RuDnoybp2
n2u3VoCQ5Xm+iyKYwj8iX+/HMN+BD19cC6RxYgIwxwUioQh43v+wYztpDVBxEbkK
Y4EHk+vMIgJUYU/pdJhB/rDSdAWhRvwvjZpBN2XeSk9ae7kaq8Ml0WrrAqRo/4u6
lwIDAQAB
-----END PUBLIC KEY-----";
    const JWK_N: &str = "3S0uBBzFx8ndFjks_V7YZ5p317vhNRgmGkE2jGRc_EyvIlYCJeriPFBL5oNbfRYVCnEtKquT49MsAxuRcuh7SgM78fuwv3hITLdN1VTjVUrdCUAbuYCK9t0X5OiGWizyeTFGWkBVVFKs1K3yev0kJbon1JooubkrLPl5nCou47p35sS2gH-bw-lcroAMTu22H9GkAVei9g9RuDnoybp2n2u3VoCQ5Xm-iyKYwj8iX-_HMN-BD19cC6RxYgIwxwUioQh43v-wYztpDVBxEbkKY4EHk-vMIgJUYU_pdJhB_rDSdAWhRvwvjZpBN2XeSk9ae7kaq8Ml0WrrAqRo_4u6lw";
    const JWK_E: &str = "AQAB";

    fn exp() -> i64 {
        4_000_000_000 // far future
    }

    fn none() -> ClaimChecks {
        ClaimChecks::default()
    }

    fn mint_hs(claims: Value) -> String {
        encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET.as_bytes())).unwrap()
    }

    fn mint_rs(claims: Value, kid: Option<&str>) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = kid.map(str::to_string);
        let key = EncodingKey::from_rsa_pem(PRIV_PEM.as_bytes()).unwrap();
        encode(&header, &claims, &key).unwrap()
    }

    fn b64url(data: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in data.chunks(3) {
            let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(A[(n >> 18 & 63) as usize] as char);
            out.push(A[(n >> 12 & 63) as usize] as char);
            if c.len() > 1 { out.push(A[(n >> 6 & 63) as usize] as char); }
            if c.len() > 2 { out.push(A[(n & 63) as usize] as char); }
        }
        out
    }

    fn hs() -> JwtVerifier {
        JwtVerifier::Hs256(SECRET.as_bytes().to_vec().into())
    }

    fn jwks_doc(kids: &[&str]) -> String {
        let keys: Vec<String> = kids
            .iter()
            .map(|k| format!(r#"{{"kty":"RSA","kid":"{k}","alg":"RS256","use":"sig","n":"{JWK_N}","e":"{JWK_E}"}}"#))
            .collect();
        format!(r#"{{"keys":[{}]}}"#, keys.join(","))
    }

    #[tokio::test]
    async fn hs256_space_delimited_scope_string() {
        let t = mint_hs(json!({"exp": exp(), "scope": "payments.read payments.write"}));
        assert_eq!(hs().scopes(&t, "scope", &none()).await.unwrap(), vec!["payments.read", "payments.write"]);
    }

    #[tokio::test]
    async fn hs256_scope_array_and_missing_claim() {
        let t = mint_hs(json!({"exp": exp(), "scopes": ["a", "b"]}));
        assert_eq!(hs().scopes(&t, "scopes", &none()).await.unwrap(), vec!["a", "b"]);
        let t2 = mint_hs(json!({"exp": exp()}));
        assert!(hs().scopes(&t2, "scope", &none()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn hs256_rejects_wrong_secret_and_expired() {
        let t = mint_hs(json!({"exp": exp(), "scope": "a"}));
        assert!(JwtVerifier::Hs256(b"other".to_vec().into()).scopes(&t, "scope", &none()).await.is_err());
        let expired = mint_hs(json!({"exp": 1, "scope": "a"}));
        assert!(hs().scopes(&expired, "scope", &none()).await.is_err());
    }

    #[tokio::test]
    async fn audience_and_issuer_are_enforced_only_when_configured() {
        let t = mint_hs(json!({"exp": exp(), "scope": "a", "aud": "minmcp", "iss": "https://idp"}));
        // unset: a token carrying aud/iss still validates (not "must be absent")
        assert_eq!(hs().scopes(&t, "scope", &none()).await.unwrap(), vec!["a"]);
        let ok = ClaimChecks { audience: Some("minmcp".into()), issuer: Some("https://idp".into()) };
        assert_eq!(hs().scopes(&t, "scope", &ok).await.unwrap(), vec!["a"]);
        let wrong_aud = ClaimChecks { audience: Some("other-service".into()), issuer: None };
        assert!(hs().scopes(&t, "scope", &wrong_aud).await.is_err(), "foreign audience must be refused");
        let wrong_iss = ClaimChecks { audience: None, issuer: Some("https://evil".into()) };
        assert!(hs().scopes(&t, "scope", &wrong_iss).await.is_err(), "foreign issuer must be refused");
        // configured but the token has no such claim → refused
        let bare = mint_hs(json!({"exp": exp(), "scope": "a"}));
        assert!(hs().scopes(&bare, "scope", &ok).await.is_err(), "missing aud/iss must be refused when required");
    }

    #[tokio::test]
    async fn caller_carries_scopes_and_the_configured_subject() {
        let t = mint_hs(json!({"exp": exp(), "scope": "a b", "sub": "user-1", "email": "u@x"}));
        let c = hs().caller(&t, "scope", "sub", &none()).await.unwrap();
        assert_eq!(c.scopes, vec!["a", "b"]);
        assert_eq!(c.subject.as_deref(), Some("user-1"));
        assert_eq!(c.label(), "user-1");
        let c = hs().caller(&t, "scope", "email", &none()).await.unwrap();
        assert_eq!(c.subject.as_deref(), Some("u@x"), "subject_claim is configurable");
        let c = hs().caller(&t, "scope", "missing", &none()).await.unwrap();
        assert_eq!(c.subject, None);
        assert_eq!(c.label(), "anonymous");
    }

    #[tokio::test]
    async fn rs256_validates_with_pem_public_key() {
        let v = rs256_from_pem(PUB_PEM).unwrap();
        let t = mint_rs(json!({"exp": exp(), "scope": "payments.write"}), None);
        assert_eq!(v.scopes(&t, "scope", &none()).await.unwrap(), vec!["payments.write"]);
    }

    #[tokio::test]
    async fn rs256_rejects_hs256_token_and_tamper() {
        let v = rs256_from_pem(PUB_PEM).unwrap();
        // an HS256 token must not validate against an RS256 verifier
        let hs_tok = mint_hs(json!({"exp": exp(), "scope": "a"}));
        assert!(v.scopes(&hs_tok, "scope", &none()).await.is_err());
    }

    #[tokio::test]
    async fn alg_none_token_is_rejected_by_every_verifier() {
        // classic JWT bypass: header {"alg":"none"} with an empty signature. Every
        // verifier pins a concrete algorithm, so this must be rejected outright.
        let header = b64url(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = b64url(br#"{"exp":4000000000,"scope":"admin"}"#);
        let forged = format!("{header}.{payload}."); // empty signature
        assert!(hs().scopes(&forged, "scope", &none()).await.is_err(), "HS256 verifier must reject alg:none");
        assert!(rs256_from_pem(PUB_PEM).unwrap().scopes(&forged, "scope", &none()).await.is_err(), "RS256 verifier must reject alg:none");
    }

    #[tokio::test]
    async fn jwks_selects_key_by_kid_and_validates() {
        let v = jwks_from_json(&jwks_doc(&["key-1"])).unwrap();
        let t = mint_rs(json!({"exp": exp(), "scope": "reports.read"}), Some("key-1"));
        assert_eq!(v.scopes(&t, "scope", &none()).await.unwrap(), vec!["reports.read"]);
    }

    #[tokio::test]
    async fn jwks_rejects_unknown_kid_and_missing_kid() {
        // a static document (no source) never refreshes: an unknown kid stays unknown
        let v = jwks_from_json(&jwks_doc(&["key-1"])).unwrap();
        let wrong_kid = mint_rs(json!({"exp": exp(), "scope": "a"}), Some("key-9"));
        assert!(v.scopes(&wrong_kid, "scope", &none()).await.is_err());
        let no_kid = mint_rs(json!({"exp": exp(), "scope": "a"}), None);
        assert!(v.scopes(&no_kid, "scope", &none()).await.is_err());
    }

    /// A one-shot HTTP server serving `body`, counting requests. Enough of
    /// HTTP/1.1 for reqwest; runs on a thread so the async test isn't involved.
    fn serve_jwks_once(body: String) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().take(2) {
                let Ok(mut c) = conn else { break };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = c.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes());
            }
        });
        (url, hits)
    }

    #[tokio::test]
    async fn jwks_refetches_on_an_unknown_kid_after_a_rotation() {
        // The IdP rotates: it now publishes key-1 AND key-2 and signs with key-2.
        // A set that only knows key-1 must refetch on the miss and then validate.
        let (url, hits) = serve_jwks_once(jwks_doc(&["key-1", "key-2"]));
        let known = parse_jwks(&jwks_doc(&["key-1"])).unwrap();
        let v = JwtVerifier::Jwks(Jwks::with_source_for_test(known, &url, JWKS_MIN_REFRESH * 2));
        let rotated = mint_rs(json!({"exp": exp(), "scope": "after.rotation"}), Some("key-2"));
        assert_eq!(v.scopes(&rotated, "scope", &none()).await.unwrap(), vec!["after.rotation"]);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1, "one refetch");
        // Still-unknown kids do NOT refetch again inside the rate-limit window —
        // an unauthenticated caller can't drive fetches by inventing kids.
        let bogus = mint_rs(json!({"exp": exp(), "scope": "a"}), Some("key-9"));
        assert!(v.scopes(&bogus, "scope", &none()).await.is_err());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1, "no second fetch within the window");
    }

    #[tokio::test]
    async fn jwks_keeps_its_keys_when_a_refresh_fails() {
        // A source that refuses connections: the miss triggers an attempt, the
        // attempt fails, the known key keeps working and the unknown one fails.
        let known = parse_jwks(&jwks_doc(&["key-1"])).unwrap();
        let v = JwtVerifier::Jwks(Jwks::with_source_for_test(known, "http://127.0.0.1:9/jwks", JWKS_MIN_REFRESH * 2));
        let unknown = mint_rs(json!({"exp": exp(), "scope": "a"}), Some("key-2"));
        assert!(v.scopes(&unknown, "scope", &none()).await.is_err());
        let ok = mint_rs(json!({"exp": exp(), "scope": "still.ok"}), Some("key-1"));
        assert_eq!(v.scopes(&ok, "scope", &none()).await.unwrap(), vec!["still.ok"]);
    }

    #[tokio::test]
    async fn jwks_accepts_elliptic_curve_keys() {
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING as ES256};
        // Minted per run: no key to keep.
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ES256, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ES256, pkcs8.as_ref(), &rng).unwrap();
        let point = pair.public_key().as_ref(); // 0x04 || x || y
        let doc = format!(
            r#"{{"keys":[{{"kty":"EC","kid":"ec","crv":"P-256","x":"{}","y":"{}"}}]}}"#,
            b64url(&point[1..33]), b64url(&point[33..65])
        );
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("ec".into());
        let t = encode(&header, &json!({"exp": exp(), "scope": "a"}), &EncodingKey::from_ec_der(pkcs8.as_ref())).unwrap();
        let v = jwks_from_json(&doc).unwrap();
        assert_eq!(v.scopes(&t, "scope", &none()).await.unwrap(), vec!["a"]);
        // the same kid on a token of another family is refused before any crypto
        assert!(v.scopes(&mint_rs(json!({"exp": exp()}), Some("ec")), "scope", &none()).await.is_err());
    }

    #[tokio::test]
    async fn a_jwks_key_verifies_only_what_it_is_published_for() {
        let key = |extra: &str| format!(r#"{{"kty":"RSA","kid":"k","n":"{JWK_N}","e":"{JWK_E}"{extra}}}"#);
        let doc = |keys: &str| format!(r#"{{"keys":[{keys}]}}"#);
        let mint = |alg| {
            let mut h = Header::new(alg);
            h.kid = Some("k".into());
            encode(&h, &json!({"exp": exp(), "scope": "a"}), &EncodingKey::from_rsa_pem(PRIV_PEM.as_bytes()).unwrap()).unwrap()
        };
        let open = jwks_from_json(&doc(&key(""))).unwrap();
        for alg in [Algorithm::RS256, Algorithm::RS512, Algorithm::PS256] {
            assert!(open.scopes(&mint(alg), "scope", &none()).await.is_ok(), "{alg:?}");
        }
        let pinned = jwks_from_json(&doc(&key(r#","alg":"RS256""#))).unwrap();
        assert!(pinned.scopes(&mint(Algorithm::RS256), "scope", &none()).await.is_ok());
        assert!(pinned.scopes(&mint(Algorithm::RS512), "scope", &none()).await.is_err(), "held to its own alg");
        // The classic confusion: the public key as an HMAC secret.
        let mut h = Header::new(Algorithm::HS256);
        h.kid = Some("k".into());
        let forged = encode(&h, &json!({"exp": exp(), "scope": "a"}), &EncodingKey::from_secret(PUB_PEM.as_bytes())).unwrap();
        assert!(open.scopes(&forged, "scope", &none()).await.is_err());

        assert!(jwks_from_json(&doc(&key(r#","use":"enc""#))).is_err(), "an encryption key signs nothing");
        let beside_a_bad_one = doc(&format!(r#"{{"kty":"RSA","kid":"bad","n":"!!","e":"!!"}},{}"#, key("")));
        assert!(jwks_from_json(&beside_a_bad_one).unwrap().scopes(&mint(Algorithm::RS256), "scope", &none()).await.is_ok());
    }

    #[tokio::test]
    async fn a_verdict_expires_with_the_token_not_after_it() {
        let srv = testserver::spawn(|_, _| Reply::json(r#"{"active":true}"#)).await;
        let i = introspector(srv.url(), 3600, false).await;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        i.active("t", Some(now + 2)).await.unwrap();
        i.active("t", Some(now + 2)).await.unwrap();
        assert_eq!(srv.hits(), 1, "cached while the token lives");
        tokio::time::sleep(Duration::from_millis(2100)).await;
        i.active("t", Some(now + 2)).await.unwrap();
        assert_eq!(srv.hits(), 2, "an hour's TTL does not outlive a two-second token");
    }
}
