//! Validation of relying-party identifiers and origins.

const ANDROID_PREFIX: &str = "android:apk-key-hash:";

/// One DNS label: 1–63 of `[a-z0-9-]`, not starting or ending with `-`.
pub fn is_dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// A lowercase registrable domain (≥ 2 labels, not an IPv4 literal) or `localhost`.
pub fn is_valid_rp_id(rp_id: &str) -> bool {
    if rp_id == "localhost" {
        return true;
    }
    if rp_id.is_empty() || rp_id.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = rp_id.split('.').collect();
    labels.len() >= 2
        && !labels
            .iter()
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
        && labels.iter().all(|l| is_dns_label(l))
}

/// Android facet origin: `android:apk-key-hash:` + 43-char base64url SHA-256.
pub fn is_android_origin(origin: &str) -> bool {
    origin.strip_prefix(ANDROID_PREFIX).is_some_and(|rest| {
        rest.len() == 43
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Split `scheme://host[:port]` into parts. No path, query, fragment, userinfo or uppercase.
fn split_web_origin(origin: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = origin.split_once("://")?;
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(p) = port {
        let valid = (1..=5).contains(&p.len())
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=65_535).contains(&n));
        if !valid {
            return None;
        }
    }
    if host.is_empty() || !host.split('.').all(is_dns_label) {
        return None;
    }
    Some((scheme, host))
}

/// Accept only secure origins: `https://host[:port]`, `http://localhost[:port]`
/// (or `*.localhost`), and Android facet origins.
pub fn is_valid_origin(origin: &str) -> bool {
    if is_android_origin(origin) {
        return true;
    }
    match split_web_origin(origin) {
        Some(("https", _)) => true,
        Some(("http", host)) => host == "localhost" || host.ends_with(".localhost"),
        _ => false,
    }
}

/// Host part of a web origin; `None` for Android origins.
pub fn origin_host(origin: &str) -> Option<&str> {
    split_web_origin(origin).map(|(_, host)| host)
}

/// WebAuthn §5.1.4.1 step 8: host equals rpId or is a subdomain of it.
pub fn is_host_within_rp_id(host: &str, rp_id: &str) -> bool {
    host == rp_id
        || host
            .strip_suffix(rp_id)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rp_ids() {
        for ok in ["example.com", "login.example.co.uk", "localhost"] {
            assert!(is_valid_rp_id(ok), "{ok}");
        }
        for bad in [
            "Example.com",
            "https://example.com",
            "example.com:443",
            "127.0.0.1",
            "-bad.com",
            "com",
            "",
        ] {
            assert!(!is_valid_rp_id(bad), "{bad}");
        }
    }

    #[test]
    fn origins() {
        let android = format!("android:apk-key-hash:{}", "A".repeat(43));
        for ok in [
            "https://example.com",
            "https://a.example.com:8443",
            "http://localhost:3000",
            android.as_str(),
        ] {
            assert!(is_valid_origin(ok), "{ok}");
        }
        for bad in [
            "http://example.com",
            "https://example.com/",
            "https://EXAMPLE.com",
            "https://example.com:0",
            "https://example.com:99999",
            "https://user@example.com",
            "file://",
            "android:apk-key-hash:short",
        ] {
            assert!(!is_valid_origin(bad), "{bad}");
        }
        assert!(is_host_within_rp_id("login.example.com", "example.com"));
        assert!(!is_host_within_rp_id("badexample.com", "example.com"));
    }
}
