//! Fail-closed URL, IPv4/IPv6 SSRF validation, and DNS-pinning guard for OTLP egress.
//!
//! Enforces strict outbound network hygiene before any OTLP request reaches
//! [`oms_sdk::HttpCredentialBroker::execute_http_pinned`]:
//! - `https://` is required by default. Plaintext `http://` is permitted ONLY under an explicit
//!   test-only loopback opt-in and ONLY when the URL host itself is a direct loopback target
//!   (`127.0.0.0/8`, `::1`, or exact `localhost`).
//! - Blocks embedded URL userinfo (`user:pass@host`), URL `#fragment`s, port 0, metadata/internal
//!   hostnames, unspecified addresses, loopback, RFC 1918 private networks, link-local / cloud
//!   metadata (`169.254.0.0/16`, `fe80::/10`), `CGNAT` (`100.64.0.0/10`), `ULA` (`fc00::/7`),
//!   site-local (`fec0::/10`), multicast, documentation/benchmarking/reserved ranges, and
//!   IPv4-mapped, IPv4-translated, IPv4-compatible, `NAT64`, `6to4`, and `Teredo` IPv6 bypasses.
//! - Even under the explicit loopback opt-in, any non-loopback domain that resolves via DNS to a
//!   loopback address is unconditionally rejected to prevent DNS-rebinding into localhost.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{CapabilityEpoch, LeaseEpoch, PolicyEpoch};
use url::{Host, Url};

use crate::error::{OtlpError, SsrfViolationKind};

/// Hard upper bound on resolved socket addresses accepted per DNS lookup.
pub const MAX_RESOLVED_ADDRS: usize = 32;

/// Default DNS resolution timeout.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard upper bound on DNS resolution timeout.
pub const HARD_MAX_DNS_TIMEOUT: Duration = Duration::from_secs(30);

/// Typed fencing epochs forwarded with every brokered OTLP HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerFencingEpochs {
    /// Current session lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Current security policy epoch.
    pub policy_epoch: PolicyEpoch,
    /// Current capability grant epoch.
    pub capability_epoch: CapabilityEpoch,
}

impl Default for BrokerFencingEpochs {
    fn default() -> Self {
        Self {
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }
}

/// Fail-closed SSRF validation policy for outbound OTLP collector URLs.
///
/// [`SsrfPolicy::strict`] (the default) requires `https://` and blocks every non-global IPv4 and
/// IPv6 range. [`SsrfPolicy::loopback_for_tests`] explicitly opts into direct loopback targets
/// (`127.0.0.0/8`, `::1`, or exact `localhost`) for local testing while continuing to reject
/// private, metadata, `CGNAT`, `ULA`, IPv6-tunnel bypasses, plaintext non-loopback `http://`,
/// and any non-loopback domain resolving to loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsrfPolicy {
    allow_loopback_for_tests: bool,
    allow_http_on_loopback_for_tests: bool,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl SsrfPolicy {
    /// Strict production policy: HTTPS-only, blocking all loopback, private, link-local,
    /// metadata, `CGNAT`, `ULA`, multicast, unspecified, reserved, and IPv6-embedded IPv4 ranges.
    pub const fn strict() -> Self {
        Self {
            allow_loopback_for_tests: false,
            allow_http_on_loopback_for_tests: false,
        }
    }

    /// Explicit test-only opt-in permitting direct loopback collectors (`127.0.0.0/8`, `::1`,
    /// or exact `localhost`) over `http://` or `https://`.
    ///
    /// Non-loopback domains resolving to loopback, plaintext `http://` to non-loopback hosts,
    /// and all private/metadata/IPv6-tunnel bypasses remain unconditionally blocked.
    pub const fn loopback_for_tests() -> Self {
        Self {
            allow_loopback_for_tests: true,
            allow_http_on_loopback_for_tests: true,
        }
    }

    /// Explicitly toggle test-only direct loopback access (`127.0.0.0/8`, `::1`, exact `localhost`).
    ///
    /// Disabling loopback also disables loopback-only `http://`.
    pub const fn with_loopback_allowed_for_tests(mut self, allowed: bool) -> Self {
        self.allow_loopback_for_tests = allowed;
        if !allowed {
            self.allow_http_on_loopback_for_tests = false;
        }
        self
    }

    /// Explicitly toggle plaintext `http://` ONLY for direct loopback hosts when loopback is enabled.
    pub const fn with_http_on_loopback_for_tests(mut self, allowed: bool) -> Self {
        self.allow_http_on_loopback_for_tests = allowed && self.allow_loopback_for_tests;
        self
    }

    /// Whether direct loopback targets are permitted for tests.
    pub const fn allows_loopback_for_tests(&self) -> bool {
        self.allow_loopback_for_tests
    }

    /// Whether plaintext `http://` is permitted strictly for direct loopback targets.
    pub const fn allows_http_on_loopback_for_tests(&self) -> bool {
        self.allow_loopback_for_tests && self.allow_http_on_loopback_for_tests
    }
}

/// Async DNS resolver abstraction enabling deterministic offline SSRF and pinning tests.
#[async_trait]
pub trait DnsResolver: Send + Sync + fmt::Debug {
    /// Resolve `host:port` to a non-empty bounded list of socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, OtlpError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with a strict timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokioDnsResolver {
    timeout: Duration,
}

impl Default for TokioDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DNS_TIMEOUT,
        }
    }
}

impl TokioDnsResolver {
    /// Construct a resolver with a bounded timeout clamped to [`HARD_MAX_DNS_TIMEOUT`].
    pub fn with_timeout(timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_DNS_TIMEOUT
        } else {
            timeout.min(HARD_MAX_DNS_TIMEOUT)
        };
        Self { timeout: clamped }
    }

    /// Active DNS resolution timeout.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[async_trait]
impl DnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, OtlpError> {
        let lookup = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| {
                OtlpError::TimedOut(format!(
                    "DNS lookup timed out for `{host}` after {}ms",
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|err| {
                OtlpError::ssrf(
                    SsrfViolationKind::DnsResolutionFailed,
                    format!("DNS resolution failed for `{host}`: {err}"),
                )
            })?;
        let addrs: Vec<SocketAddr> = lookup.take(MAX_RESOLVED_ADDRS).collect();
        if addrs.is_empty() {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned no addresses for `{host}`"),
            ));
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory DNS table for offline testing and static pinning.
#[derive(Debug, Default, Clone)]
pub struct StaticDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

impl StaticDnsResolver {
    /// Construct an empty static DNS table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a hostname (lowercased without trailing dot) to one or more IP addresses.
    pub fn with_record(mut self, host: impl AsRef<str>, addrs: Vec<IpAddr>) -> Self {
        self.records
            .insert(normalize_hostname(host.as_ref()), addrs);
        self
    }
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, OtlpError> {
        let key = normalize_hostname(host);
        let Some(ips) = self.records.get(&key) else {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("static DNS resolver has no record for `{host}`"),
            ));
        };
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .take(MAX_RESOLVED_ADDRS)
            .map(|ip| SocketAddr::new(*ip, port))
            .collect();
        if addrs.is_empty() {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("static DNS record for `{host}` is empty"),
            ));
        }
        Ok(addrs)
    }
}

/// Validated OTLP endpoint paired with its SSRF-verified pinned socket addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    /// Validated destination URL without userinfo or `#fragment`.
    pub url: Url,
    /// Normalized hostname or IP literal.
    pub host: String,
    /// Effective TCP port.
    pub port: u16,
    /// Non-empty bounded list of validated socket addresses pinned for the broker.
    pub pinned_addrs: Vec<SocketAddr>,
}

/// Fail-closed URL and DNS SSRF guard producing pinned socket addresses for brokered HTTP.
#[derive(Debug, Clone)]
pub struct SsrfGuard {
    policy: SsrfPolicy,
    resolver: Arc<dyn DnsResolver>,
}

impl Default for SsrfGuard {
    fn default() -> Self {
        Self::new(SsrfPolicy::strict())
    }
}

impl SsrfGuard {
    /// Construct an [`SsrfGuard`] backed by [`TokioDnsResolver`].
    pub fn new(policy: SsrfPolicy) -> Self {
        Self {
            policy,
            resolver: Arc::new(TokioDnsResolver::default()),
        }
    }

    /// Construct an [`SsrfGuard`] backed by an explicit [`DnsResolver`].
    pub fn with_resolver(policy: SsrfPolicy, resolver: Arc<dyn DnsResolver>) -> Self {
        Self { policy, resolver }
    }

    /// Borrow the active [`SsrfPolicy`].
    pub const fn policy(&self) -> &SsrfPolicy {
        &self.policy
    }

    /// Parse and validate a raw collector URL without performing DNS lookup.
    pub fn validate_url_syntax(&self, raw: &str) -> Result<Url, OtlpError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(OtlpError::InvalidConfig(
                "OTLP endpoint URL must not be empty".to_owned(),
            ));
        }
        let parsed = Url::parse(trimmed)
            .map_err(|err| OtlpError::InvalidConfig(format!("invalid OTLP endpoint URL: {err}")))?;
        self.validate_parsed_url(&parsed)?;
        Ok(parsed)
    }

    /// Validate a parsed [`Url`] against scheme, userinfo, `#fragment`, authority, and IP rules.
    pub fn validate_parsed_url(&self, url: &Url) -> Result<(), OtlpError> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::EmbeddedUserinfo,
                "embedded URL userinfo (`user:pass@host`) is forbidden",
            ));
        }
        if url.fragment().is_some() {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::UnexpectedFragment,
                "URL fragment is forbidden on outbound OTLP collector URLs",
            ));
        }

        let Some(host) = url.host() else {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "OTLP endpoint URL is missing a host",
            ));
        };

        let Some(port) = url.port_or_known_default() else {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "OTLP endpoint URL is missing a resolvable port",
            ));
        };
        if port == 0 {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "OTLP endpoint URL port 0 is forbidden",
            ));
        }

        let host_is_direct_loopback = is_direct_loopback_host(&host);
        match url.scheme() {
            "https" => {}
            "http"
                if self.policy.allows_http_on_loopback_for_tests() && host_is_direct_loopback => {}
            "http" => {
                return Err(OtlpError::ssrf(
                    SsrfViolationKind::DisallowedScheme,
                    "plaintext `http://` OTLP endpoints require direct loopback with explicit test opt-in",
                ));
            }
            other => {
                return Err(OtlpError::ssrf(
                    SsrfViolationKind::DisallowedScheme,
                    format!("OTLP endpoint URL scheme `{other}` is forbidden"),
                ));
            }
        }

        match host {
            Host::Ipv4(addr) => validate_ip(IpAddr::V4(addr), &self.policy),
            Host::Ipv6(addr) => validate_ip(IpAddr::V6(addr), &self.policy),
            Host::Domain(domain) => validate_hostname(domain, &self.policy),
        }
    }

    /// Validate `url`, resolve DNS once if needed, and verify EVERY returned IP fail-closed.
    ///
    /// Even when [`SsrfPolicy::allows_loopback_for_tests`] is enabled, any non-loopback domain
    /// resolving to loopback (`127.0.0.0/8` or `::1`) is unconditionally rejected.
    pub async fn validate_and_resolve(&self, url: &Url) -> Result<ValidatedEndpoint, OtlpError> {
        self.validate_parsed_url(url)?;

        let port = url.port_or_known_default().ok_or_else(|| {
            OtlpError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "OTLP endpoint URL is missing a valid port",
            )
        })?;
        let Some(host) = url.host() else {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "OTLP endpoint URL is missing a host",
            ));
        };

        match host {
            Host::Ipv4(addr) => {
                let ip_addr = IpAddr::V4(addr);
                validate_ip(ip_addr, &self.policy)?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    pinned_addrs: vec![SocketAddr::new(ip_addr, port)],
                })
            }
            Host::Ipv6(addr) => {
                let ip_addr = IpAddr::V6(addr);
                validate_ip(ip_addr, &self.policy)?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    pinned_addrs: vec![SocketAddr::new(ip_addr, port)],
                })
            }
            Host::Domain(domain) => {
                let resolved = self.resolve_and_validate_host(domain, port).await?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: normalize_hostname(domain),
                    port,
                    pinned_addrs: resolved,
                })
            }
        }
    }

    /// Resolve a DNS hostname once and validate EVERY returned socket address and port.
    ///
    /// Non-loopback domains are ALWAYS validated with `allow_loopback_for_tests = false`, so a
    /// domain like `evil.example.com` resolving to `127.0.0.1` or `::1` is rejected even when the
    /// loopback test override is enabled.
    pub async fn resolve_and_validate_host(
        &self,
        domain: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, OtlpError> {
        validate_hostname(domain, &self.policy)?;
        let resolved = self.resolver.resolve(domain, port).await?;
        if resolved.is_empty() {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned zero addresses for `{domain}`"),
            ));
        }

        let normalized = normalize_hostname(domain);
        let resolved_ip_policy = if normalized == "localhost" {
            self.policy
        } else {
            self.policy.with_loopback_allowed_for_tests(false)
        };

        let bounded: Vec<SocketAddr> = resolved.into_iter().take(MAX_RESOLVED_ADDRS).collect();
        for addr in &bounded {
            if addr.port() != port {
                return Err(OtlpError::ssrf(
                    SsrfViolationKind::InvalidAuthority,
                    format!(
                        "DNS resolver returned mismatched port {} for `{domain}` (expected {port})",
                        addr.port()
                    ),
                ));
            }
            validate_ip(addr.ip(), &resolved_ip_policy)?;
        }
        Ok(bounded)
    }
}

fn is_direct_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(addr) => addr.is_loopback(),
        Host::Ipv6(addr) => addr.is_loopback(),
        Host::Domain(domain) => normalize_hostname(domain) == "localhost",
    }
}

pub(crate) fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Validate a DNS hostname before resolution.
pub fn validate_hostname(domain: &str, policy: &SsrfPolicy) -> Result<(), OtlpError> {
    let normalized = normalize_hostname(domain);
    if normalized.is_empty() {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            "hostname must not be empty",
        ));
    }
    if normalized
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b':'))
    {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains forbidden characters"),
        ));
    }

    if let Ok(ip_addr) = normalized.parse::<IpAddr>() {
        return validate_ip(ip_addr, policy);
    }

    if normalized == "localhost" || normalized.ends_with(".localhost") {
        if policy.allow_loopback_for_tests && normalized == "localhost" {
            return Ok(());
        }
        return Err(OtlpError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("loopback hostname `{normalized}` is blocked"),
        ));
    }

    if !normalized.contains('.') {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("single-label internal hostname `{normalized}` is blocked"),
        ));
    }

    if normalized.starts_with('.') || normalized.contains("..") {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains an empty DNS label"),
        ));
    }

    if matches!(
        normalized.as_str(),
        "localhost.localdomain" | "instance-data.ec2.internal"
    ) || normalized.starts_with("metadata.")
        || normalized.strip_suffix(".internal").is_some()
        || normalized.strip_suffix(".local").is_some()
        || normalized.strip_suffix(".localdomain").is_some()
        || normalized.strip_suffix(".arpa").is_some()
    {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("internal or metadata hostname `{normalized}` is blocked"),
        ));
    }

    Ok(())
}

/// Validate an [`IpAddr`] against [`SsrfPolicy`], blocking all non-global, private, loopback,
/// link-local/metadata, `CGNAT`, `ULA`, multicast, unspecified, reserved, and IPv6-embedded
/// IPv4 bypass encodings (`::ffff:0:0/96`, `NAT64`, `6to4`, `Teredo`).
pub fn validate_ip(ip_addr: IpAddr, policy: &SsrfPolicy) -> Result<(), OtlpError> {
    match ip_addr {
        IpAddr::V4(v4_addr) => validate_ipv4(v4_addr, policy.allow_loopback_for_tests),
        IpAddr::V6(v6_addr) => validate_ipv6(v6_addr, policy.allow_loopback_for_tests),
    }
}

fn validate_ipv4(addr: Ipv4Addr, allow_loopback: bool) -> Result<(), OtlpError> {
    let [oct0, oct1, oct2, _oct3] = addr.octets();

    if oct0 == 0 {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            format!("unspecified IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(OtlpError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            format!("loopback IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_private() {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("RFC 1918 private IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_link_local() {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local or metadata IPv4 address `{addr}` is blocked"),
        ));
    }
    if oct0 == 100 && (oct1 & 0b1100_0000) == 64 {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::CgnatAddress,
            format!("CGNAT IPv4 address `{addr}` (100.64.0.0/10) is blocked"),
        ));
    }
    if addr.is_multicast() {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv4 address `{addr}` is blocked"),
        ));
    }

    let is_ietf_protocol = oct0 == 192 && oct1 == 0 && oct2 == 0;
    let is_6to4_relay = oct0 == 192 && oct1 == 88 && oct2 == 99;
    let is_benchmarking = oct0 == 198 && (oct1 == 18 || oct1 == 19);
    let is_future_reserved = oct0 >= 240;
    if addr.is_broadcast()
        || addr.is_documentation()
        || is_ietf_protocol
        || is_6to4_relay
        || is_benchmarking
        || is_future_reserved
    {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved or non-global IPv4 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}

fn ipv4_from_two_segments(high: u16, low: u16) -> Ipv4Addr {
    let [byte0, byte1] = high.to_be_bytes();
    let [byte2, byte3] = low.to_be_bytes();
    Ipv4Addr::new(byte0, byte1, byte2, byte3)
}

fn validate_ipv6(addr: Ipv6Addr, allow_loopback: bool) -> Result<(), OtlpError> {
    let [seg0, seg1, seg2, seg3, seg4, seg5, seg6, seg7] = addr.segments();

    if addr.is_unspecified() {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            "unspecified IPv6 address `::` is blocked",
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(OtlpError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            "loopback IPv6 address `::1` is blocked",
        ));
    }

    // IPv4-mapped IPv6 (`::ffff:0:0/96`): never allow loopback or private bypass.
    if let Some(mapped) = addr.to_ipv4_mapped() {
        let reason = match validate_ipv4(mapped, false) {
            Err(inner) => {
                format!("IPv4-mapped IPv6 `{addr}` wraps blocked IPv4 `{mapped}`: {inner}")
            }
            Ok(()) => {
                format!("IPv4-mapped IPv6 `{addr}` (`{mapped}`) is blocked by strict IPv6 policy")
            }
        };
        return Err(OtlpError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            reason,
        ));
    }

    // IPv4-translated (`::ffff:0:0:0/96`) and deprecated IPv4-compatible (`::a.b.c.d`).
    if seg0 == 0
        && seg1 == 0
        && seg2 == 0
        && seg3 == 0
        && seg5 == 0
        && (seg4 == 0 || seg4 == 0xffff)
    {
        let embedded = ipv4_from_two_segments(seg6, seg7);
        return Err(OtlpError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("IPv4-embedded IPv6 address `{addr}` (`{embedded}`) is blocked"),
        ));
    }

    // NAT64 (`64:ff9b::/96` well-known and `64:ff9b:1::/48` local-use).
    if seg0 == 0x0064 && seg1 == 0xff9b {
        let embedded = ipv4_from_two_segments(seg6, seg7);
        return Err(OtlpError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("NAT64 IPv6 address `{addr}` targeting `{embedded}` is blocked"),
        ));
    }

    // 6to4 (`2002::/16`): embeds IPv4 in segments 1..=2.
    if seg0 == 0x2002 {
        let embedded = ipv4_from_two_segments(seg1, seg2);
        if validate_ipv4(embedded, false).is_err() {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("6to4 IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
        return Err(OtlpError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("deprecated 6to4 IPv6 address `{addr}` is blocked"),
        ));
    }

    // Teredo (`2001:0000::/32`): embeds Teredo server IPv4 in seg2..=seg3 and bitwise-inverted
    // client IPv4 in seg6..=seg7.
    if seg0 == 0x2001 && seg1 == 0x0000 {
        let client_ip = ipv4_from_two_segments(!seg6, !seg7);
        let server_ip = ipv4_from_two_segments(seg2, seg3);
        if validate_ipv4(client_ip, false).is_err() || validate_ipv4(server_ip, false).is_err() {
            return Err(OtlpError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!(
                    "Teredo IPv6 address `{addr}` embeds blocked IPv4 (client `{client_ip}`, server `{server_ip}`)"
                ),
            ));
        }
        return Err(OtlpError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("Teredo IPv6 address `{addr}` is blocked"),
        ));
    }

    if addr.is_multicast() {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv6 address `{addr}` is blocked"),
        ));
    }
    if (seg0 & 0xfe00) == 0xfc00 {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("unique-local IPv6 address `{addr}` (fc00::/7) is blocked"),
        ));
    }
    if (seg0 & 0xffc0) == 0xfe80 {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local IPv6 address `{addr}` (fe80::/10) is blocked"),
        ));
    }
    if (seg0 & 0xffc0) == 0xfec0 {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("site-local IPv6 address `{addr}` (fec0::/10) is blocked"),
        ));
    }

    // Only global unicast (`2000::/3`) excluding IETF protocol assignments (`2001:0000::/23`)
    // and documentation ranges (`2001:db8::/32`, `3fff::/20`) is permitted.
    if (seg0 & 0xe000) != 0x2000 {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("non-global IPv6 address `{addr}` outside 2000::/3 is blocked"),
        ));
    }
    let is_ietf_protocol = seg0 == 0x2001 && (seg1 & 0xfe00) == 0x0000;
    let is_doc_rfc3849 = seg0 == 0x2001 && seg1 == 0x0db8;
    let is_doc_rfc9637 = seg0 == 0x3fff && (seg1 & 0xf000) == 0x0000;
    if is_ietf_protocol || is_doc_rfc3849 || is_doc_rfc9637 {
        return Err(OtlpError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved or documentation IPv6 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}
