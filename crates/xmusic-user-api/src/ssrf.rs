use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;
use xmusic_protocol::{SdkError, SdkResult};

pub const MAX_DECOMPRESSED_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8,
    // 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, multicast/broadcast
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
}

pub fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    // fc00::/7 (ULA) or fe80::/10 (link-local)
    (seg0 & 0xFE00) == 0xFC00 || (seg0 & 0xFFC0) == 0xFE80
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

pub fn is_disallowed_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return true;
    }
    if clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_disallowed_ip(ip);
    }
    // Block numeric-looking malformed literals (e.g. hex/octal IPv4 tricks)
    let looks_numeric = clean.chars().all(|c| c.is_ascii_digit() || c == '.') || clean.contains(':');
    if looks_numeric {
        return true;
    }
    false
}

/// Validates a custom-script HTTP request URL against SSRF rules.
pub fn validate_script_url(raw_url: &str, allow_loopback: bool) -> SdkResult<Url> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|_| SdkError::SsrfBlocked {
            message: format!("Invalid HTTP(S) URL: {raw_url}"),
        })?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(SdkError::SsrfBlocked {
            message: format!("Unsupported URL scheme: {scheme}"),
        });
    }
    let host = parsed.host_str().unwrap_or("");
    if !allow_loopback && is_disallowed_host(host) {
        return Err(SdkError::SsrfBlocked {
            message: format!("Blocked local/private network request: {host}"),
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_validator_matches_android_and_macos() {
        assert!(validate_script_url("https://example.com/script.js", false).is_ok());
        assert!(validate_script_url("https://1.1.1.1/test", false).is_ok());

        let blocked = [
            "file:///etc/passwd",
            "ftp://example.com/file",
            "http://localhost/admin",
            "http://foo.local/",
            "http://service.internal/",
            "http://127.0.0.1:8787/",
            "http://10.0.0.1/",
            "http://100.64.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://172.16.5.4/",
            "http://192.168.1.1/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
        ];
        for raw in blocked {
            assert!(
                validate_script_url(raw, false).is_err(),
                "Expected SSRF block for {raw}"
            );
        }
        assert!(validate_script_url("http://127.0.0.1:8787/test", true).is_ok());
    }
}
