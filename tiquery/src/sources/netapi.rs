//! NetAPI compromised lists (IP addresses and URLs, no API key).
//!
//! NetAPI publishes two lists under CC BY 4.0: addresses that attacked its
//! own honeypot sensors (live list: the last 48 hours, history: 30 days), and
//! domains that are malware domains held by sinkhole name servers, phishing
//! domains found next to listed ones, or listed by CERT Polska. This source
//! asks NetAPI's `compromised-check` method whether the IP address, or the
//! URL's host name, is on them. A host also matches a listed parent domain,
//! and the result says which one matched.
//!
//! Only the IP address or the host name leaves the machine, never the URL's
//! path or query string.

use super::{SourceResult, SourceStatus, ThreatSource};
use async_trait::async_trait;
use reqwest::Url;
use serde_json::Value;
use std::collections::HashMap;

const API: &str = "https://netapi.com/api-json/";

/// Identifies this integration in NetAPI's logs.
const USER_AGENT: &str = concat!(
    "netapi-malchela/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/dwmetz/MalChela)"
);

pub struct NetApi;

impl NetApi {
    pub fn new() -> Self {
        NetApi
    }
}

#[async_trait]
impl ThreatSource for NetApi {
    fn name(&self) -> &str {
        "NetAPI"
    }

    fn short_name(&self) -> &str {
        "NETAPI"
    }

    async fn query(&self, input: &str) -> SourceResult {
        let value = match lookup_value(input) {
            Ok(v) => v,
            Err(reason) => return SourceResult::skipped(self.short_name(), reason),
        };

        let client = match reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(std::time::Duration::from_secs(20))
            .build()
        {
            Ok(c) => c,
            Err(e) => return SourceResult::error(self.short_name(), e.to_string()),
        };

        let resp = match client
            .get(API)
            .query(&[("method", "compromised-check"), ("value", value.as_str())])
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return SourceResult::error(self.short_name(), e.to_string()),
        };
        let status = resp.status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return SourceResult::error(
                self.short_name(),
                "rate limited (30 lookups a minute, 1,000 a day without a key)",
            );
        }
        if !status.is_success() {
            return SourceResult::error(self.short_name(), format!("HTTP {}", status.as_u16()));
        }
        let body: Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => return SourceResult::error(self.short_name(), format!("parse: {}", e)),
        };
        result_from(self.short_name(), &value, &body)
    }
}

/// What to send: the IP address itself, or the host name of a URL (without
/// a trailing dot, IPv6 brackets or the URL's path and query).
fn lookup_value(input: &str) -> Result<String, &'static str> {
    let input = input.trim();
    if let Ok(ip) = input.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    if !input.starts_with("http://") && !input.starts_with("https://") {
        return Err("IP address or URL input required");
    }
    let url = Url::parse(input).map_err(|_| "unparseable URL")?;
    // host_str() is already lowercase (punycode for IDNs); an IPv6 literal
    // comes bracketed.
    let host = url
        .host_str()
        .ok_or("URL has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    if !host.contains('.') && !host.contains(':') {
        return Err("not a public host name");
    }
    Ok(host)
}

/// Short label for the results table.
fn family_of(body: &Value) -> String {
    let reason = body.get("block_reason").and_then(Value::as_str).unwrap_or("");
    match body.get("threat_type").and_then(Value::as_str) {
        Some("cert-polska") => "phishing (CERT Polska)".to_string(),
        Some("related-phishing") => "related phishing domain".to_string(),
        Some("sinkhole-ns") => "sinkholed malware domain".to_string(),
        _ => match reason.strip_prefix("NetAPI network sensors: ") {
            // Honeypot attacker IPs: "NetAPI network sensors: web exploit".
            Some(kind) => format!("attacker: {}", kind),
            None if !reason.is_empty() => reason.trim_start_matches("NetAPI: ").to_string(),
            None => "listed".to_string(),
        },
    }
}

/// Build the result from a `compromised-check` answer (split out for tests).
fn result_from(short: &str, value: &str, body: &Value) -> SourceResult {
    let (now, ever) = match (
        body.get("listed_now").and_then(Value::as_bool),
        body.get("listed_ever").and_then(Value::as_bool),
    ) {
        (Some(n), Some(e)) => (n, e),
        _ => {
            let msg = body.get("error").and_then(Value::as_str).unwrap_or("unexpected answer");
            return SourceResult::error(short, msg.to_string());
        }
    };
    if !now && !ever {
        return SourceResult::not_found(short);
    }

    let str_of = |k: &str| body.get(k).and_then(Value::as_str).map(str::to_string);
    let matched = str_of("matched_value");
    let mut tags = Vec::new();
    if let Some(m) = matched.as_deref() {
        if !m.eq_ignore_ascii_case(value) {
            tags.push(format!("parent {}", m));
        }
    }
    let mut extra = HashMap::new();
    for k in ["last_seen", "matched_value", "threat_type", "block_reason"] {
        if let Some(v) = str_of(k) {
            extra.insert(k.to_string(), Value::String(v));
        }
    }
    extra.insert("listed_now".to_string(), Value::Bool(now));

    SourceResult {
        source: short.to_string(),
        status: Some(SourceStatus::Found),
        family: Some(family_of(body)),
        detections: Some(if now { "listed now" } else { "listed before" }.to_string()),
        first_seen: str_of("first_seen"),
        tags,
        link: body
            .get("lists")
            .and_then(|l| l.get("page"))
            .and_then(Value::as_str)
            .map(str::to_string),
        extra,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lookup_values() {
        assert_eq!(lookup_value("192.0.2.10").unwrap(), "192.0.2.10");
        assert_eq!(lookup_value("2001:db8::1").unwrap(), "2001:db8::1");
        assert_eq!(
            lookup_value("https://Login.Phish.Example/path?mail=a@b.example").unwrap(),
            "login.phish.example"
        );
        assert_eq!(lookup_value("http://phish.example./").unwrap(), "phish.example");
        assert_eq!(lookup_value("http://[2001:db8::1]:8080/x").unwrap(), "2001:db8::1");
        assert!(lookup_value("http://intranet/").is_err());
        assert!(lookup_value("d41d8cd98f00b204e9800998ecf8427e").is_err());
    }

    #[test]
    fn listed_ip() {
        let r = result_from("NETAPI", "192.0.2.10", &json!({
            "value": "192.0.2.10", "type": "ip", "listed_now": true, "listed_ever": true,
            "matched_value": "192.0.2.10", "first_seen": "2026-11-21",
            "last_seen": "2026-12-09 03:23:23 UTC",
            "block_reason": "NetAPI network sensors: web exploit", "threat_type": null,
            "lists": {"page": "https://netapi.com/compromised-ips/"}
        }));
        assert!(matches!(r.status, Some(SourceStatus::Found)));
        assert_eq!(r.family.as_deref(), Some("attacker: web exploit"));
        assert_eq!(r.detections.as_deref(), Some("listed now"));
        assert_eq!(r.first_seen.as_deref(), Some("2026-11-21"));
        assert!(r.tags.is_empty());
        assert_eq!(r.link.as_deref(), Some("https://netapi.com/compromised-ips/"));
        assert_eq!(r.extra.get("last_seen"), Some(&json!("2026-12-09 03:23:23 UTC")));
    }

    #[test]
    fn host_matched_by_parent() {
        let r = result_from("NETAPI", "login.phish.example", &json!({
            "listed_now": true, "listed_ever": true, "matched_value": "phish.example",
            "block_reason": "hole.cert.pl", "threat_type": "cert-polska",
            "lists": {"page": "https://netapi.com/compromised-urls/"}
        }));
        assert_eq!(r.family.as_deref(), Some("phishing (CERT Polska)"));
        assert_eq!(r.tags, vec!["parent phish.example".to_string()]);
    }

    #[test]
    fn families() {
        let f = |t: Value, reason: &str| family_of(&json!({"threat_type": t, "block_reason": reason}));
        assert_eq!(f(json!("sinkhole-ns"), "NetAPI: sinkholed malware domain"), "sinkholed malware domain");
        assert_eq!(f(json!("related-phishing"), "NetAPI: related to a listed phishing domain"), "related phishing domain");
        assert_eq!(f(json!("other"), "NetAPI: something new"), "something new");
        assert_eq!(f(json!(null), ""), "listed");
    }

    #[test]
    fn past_and_unlisted_and_bad_answers() {
        let past = result_from("NETAPI", "192.0.2.10", &json!({"listed_now": false, "listed_ever": true}));
        assert!(matches!(past.status, Some(SourceStatus::Found)));
        assert_eq!(past.detections.as_deref(), Some("listed before"));

        let none = result_from("NETAPI", "192.0.2.11", &json!({"listed_now": false, "listed_ever": false}));
        assert!(matches!(none.status, Some(SourceStatus::NotFound)));

        let err = result_from("NETAPI", "x", &json!({"error": "Invalid value"}));
        assert!(matches!(err.status, Some(SourceStatus::Error(ref m)) if m == "Invalid value"));
        let odd = result_from("NETAPI", "x", &json!([]));
        assert!(matches!(odd.status, Some(SourceStatus::Error(_))));
    }
}
