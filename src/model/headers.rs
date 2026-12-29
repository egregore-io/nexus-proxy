//! Which headers travel on. Everything passes except what belongs to one
//! connection, what is addressed to the proxy, and what would tell the
//! provider that there is a proxy.

use hyper::header::*;

use crate::refusal::{Outcome, PROTOCOL_INVALID};

const ONE_CONNECTION: [&str; 9] = [
    "connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade",
];
const REQUEST_ONLY: [&str; 9] = [
    "host", "content-length", "referer", "origin", "forwarded", "via", "x-forwarded-for", "x-forwarded-host",
    "x-forwarded-proto",
];
/// A second one of these would make it unclear which counts.
const ONLY_ONCE: [HeaderName; 8] = [
    AUTHORIZATION, HeaderName::from_static("x-api-key"), COOKIE, CONTENT_LENGTH, CONTENT_TYPE, HOST,
    TRANSFER_ENCODING, CONNECTION,
];

fn forwarded(headers: &HeaderMap, request: bool) -> Outcome<HeaderMap> {
    if ONLY_ONCE.iter().any(|name| headers.get_all(name).iter().count() > 1)
        || headers.contains_key(CONTENT_LENGTH) && headers.contains_key(TRANSFER_ENCODING)
    {
        return Err(PROTOCOL_INVALID);
    }
    let mut named = Vec::new();
    if let Some(connection) = headers.get(CONNECTION) {
        for name in connection.to_str().map_err(|_| PROTOCOL_INVALID)?.split(',') {
            let name = HeaderName::try_from(name.trim()).map_err(|_| PROTOCOL_INVALID)?;
            // Nobody may use this to strip a login or the length.
            if ONLY_ONCE[..6].contains(&name) {
                return Err(PROTOCOL_INVALID);
            }
            named.push(name);
        }
    }
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let text = name.as_str();
        let stays = ONE_CONNECTION.contains(&text)
            || named.contains(name)
            || text.starts_with("x-nexus-")
            || request && REQUEST_ONLY.contains(&text);
        if !stays {
            out.append(name, value.clone());
        }
    }
    Ok(out)
}

pub fn for_upstream(headers: &HeaderMap) -> Outcome<HeaderMap> {
    if headers.contains_key(EXPECT) || headers.contains_key(UPGRADE) {
        return Err(PROTOCOL_INVALID);
    }
    forwarded(headers, true)
}

pub fn for_client(headers: &HeaderMap) -> Outcome<HeaderMap> {
    forwarded(headers, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&'static str, &'static str)]) -> HeaderMap {
        entries.iter().map(|(name, value)| (HeaderName::from_static(name), HeaderValue::from_static(value))).collect()
    }

    #[test]
    fn login_and_unknown_headers_pass_and_connection_headers_stay() {
        let sent = map(&[
            ("authorization", "Bearer fixture"),
            ("x-vendor-new", "opaque"),
            ("connection", "keep-alive, x-hop"),
            ("x-hop", "1"),
            ("host", "127.0.0.1"),
            ("content-length", "2"),
            ("x-nexus-client-message-id", "m"),
            ("via", "x"),
        ]);
        let out = for_upstream(&sent).unwrap();
        assert_eq!(out, map(&[("authorization", "Bearer fixture"), ("x-vendor-new", "opaque")]));
    }

    #[test]
    fn repeated_values_keep_their_order() {
        let mut sent = HeaderMap::new();
        for value in ["a", "b"] {
            sent.append("set-cookie", HeaderValue::from_static(value));
        }
        assert_eq!(for_client(&sent).unwrap(), sent);
    }

    #[test]
    fn ambiguous_headers_are_refused() {
        let mut two_logins = map(&[("authorization", "Bearer a")]);
        two_logins.append("authorization", HeaderValue::from_static("Bearer b"));
        let strips_login = map(&[("connection", "authorization"), ("authorization", "Bearer a")]);
        for headers in [two_logins, strips_login, map(&[("expect", "100-continue")])] {
            assert_eq!(for_upstream(&headers), Err(PROTOCOL_INVALID));
        }
    }
}
