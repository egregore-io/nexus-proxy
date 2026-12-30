//! The configuration file Nexus writes before it starts the proxy.

use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::control_auth::{ControlKey, digest, wipe};
use crate::private_files::{read_private_file, resolved_directory};
use crate::protocol::{is_digest, is_opaque_id, validate_manifest};
use crate::recorder_feed::{RecorderFeedConfig, RecorderTransport};
use crate::refusal::{Outcome, UNAVAILABLE};
use crate::strict_json;

const MAX_FILE_BYTES: usize = 65_536;

const REQUIRED: [&str; 7] = [
    "pluginInterface", "grantId", "manifestDigest", "manifestPath", "controlKeyPath", "stateDirectory", "upstreams",
];
/// `rateLimit` is accepted because Nexus may write it. The proxy sets no limits.
const OPTIONAL: [&str; 3] = ["daemonEndpointPath", "rateLimit", "recorderFeed"];

/// Where the requests of one protocol go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    /// `https://host` or `https://host:port`.
    pub origin: String,
    /// Empty, or a path that starts with a slash and does not end with one.
    pub base_path: String,
}

impl Upstream {
    pub fn new(origin: &str, base_path: &str) -> Option<Self> {
        let host = origin.strip_prefix("https://")?;
        let (name, port) = match host.rsplit_once(':') {
            Some((name, port)) if !port.ends_with(']') => (name, Some(port)),
            _ => (host, None),
        };
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-');
        let name_ok = match name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
            Some(address) => address.parse::<std::net::Ipv6Addr>().is_ok_and(|a| a.to_string() == address),
            None => !name.is_empty() && name.bytes().all(plain),
        };
        let port_ok = port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n.to_string() == p && n != 0 && n != 443));
        let segment = |s: &str| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'~' | b'-'))
        };
        let path_ok = base_path.is_empty()
            || base_path.len() <= 1024 && base_path.strip_prefix('/').is_some_and(|p| p.split('/').all(segment));
        (origin.len() <= 2048 && name_ok && port_ok && path_ok)
            .then(|| Self { origin: origin.into(), base_path: base_path.into() })
    }

    pub fn host(&self) -> &str {
        self.origin.trim_start_matches("https://")
    }

    /// Parse either `{"origin": "https://...", "basePath": "..."}` or a plain
    /// `"https://host[:port][/base/path]"` URL string.
    pub fn from_value(value: &Value) -> Option<Self> {
        if let Some(text) = value.as_str() {
            let trimmed = text.trim_end_matches('/');
            let rest = trimmed.strip_prefix("https://")?;
            return match rest.find('/') {
                Some(at) => Self::new(&trimmed[..at + 8], &trimmed[at + 8..]),
                None => Self::new(trimmed, ""),
            };
        }
        let fields = value.as_object().filter(|fields| fields.len() == 2)?;
        Self::new(fields.get("origin")?.as_str()?, fields.get("basePath")?.as_str()?)
    }
}

pub struct Configuration {
    pub grant_id: String,
    pub manifest_digest: String,
    pub state_directory: PathBuf,
    pub daemon_endpoint: Option<PathBuf>,
    pub recorder_feed: Option<RecorderFeedConfig>,
    pub protocols: Vec<String>,
    pub upstreams: BTreeMap<String, Upstream>,
    pub control_port: u16,
    pub model_port: u16,
    pub key: ControlKey,
}

fn read_json(path: &Path, expected_digest: Option<&str>) -> Outcome<Value> {
    let mut bytes = read_private_file(path, MAX_FILE_BYTES)?;
    let known = expected_digest.is_none_or(|expected| digest(&bytes) == expected);
    let value = strict_json::parse(&bytes, MAX_FILE_BYTES);
    wipe(&mut bytes);
    if known { value } else { Err(UNAVAILABLE) }
}

fn upstream(value: &Value) -> Option<Upstream> {
    Upstream::from_value(value)
}

/// Every failure is the same closed refusal; it never repeats a path or value.
pub fn load(path: &Path) -> Outcome<Configuration> {
    read(path).map_err(|_| UNAVAILABLE)
}

fn read(path: &Path) -> Outcome<Configuration> {
    let value = read_json(path, None)?;
    let fields = value.as_object().ok_or(UNAVAILABLE)?;
    let text = |name: &str| fields.get(name).and_then(Value::as_str).ok_or(UNAVAILABLE);
    if !REQUIRED.iter().all(|name| fields.contains_key(*name))
        || !fields.keys().all(|name| REQUIRED.contains(&name.as_str()) || OPTIONAL.contains(&name.as_str()))
        || fields["pluginInterface"] != 1
        || !is_opaque_id(text("grantId")?)
        || !is_digest(text("manifestDigest")?)
    {
        return Err(UNAVAILABLE);
    }
    let daemon_endpoint = match fields.get("daemonEndpointPath") {
        None => None,
        Some(value) => {
            let path = PathBuf::from(value.as_str().ok_or(UNAVAILABLE)?);
            if !path.is_absolute() || path.as_os_str().len() > 4096 {
                return Err(UNAVAILABLE);
            }
            Some(path)
        }
    };
    let recorder_feed = match fields.get("recorderFeed") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let map = value.as_object().ok_or(UNAVAILABLE)?;
            let transport = match map.get("transport").and_then(Value::as_str) {
                Some("unix") => RecorderTransport::Unix,
                Some("pipe") => RecorderTransport::Pipe,
                _ => return Err(UNAVAILABLE),
            };
            let address = map
                .get("address")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
                .ok_or(UNAVAILABLE)?
                .to_owned();
            if transport == RecorderTransport::Unix && !Path::new(&address).is_absolute() {
                return Err(UNAVAILABLE);
            }
            let token_path = PathBuf::from(
                map.get("tokenPath")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && s.len() <= 4096)
                    .ok_or(UNAVAILABLE)?,
            );
            if !token_path.is_absolute() {
                return Err(UNAVAILABLE);
            }
            let mut raw_token = read_private_file(&token_path, 256)?;
            let token = String::from_utf8(raw_token.clone())
                .map_err(|_| UNAVAILABLE)?
                .trim()
                .to_owned();
            wipe(&mut raw_token);
            if token.is_empty() {
                return Err(UNAVAILABLE);
            }
            let max_spool = map.get("maxSpoolBytes").and_then(Value::as_u64);
            Some(RecorderFeedConfig {
                transport,
                address,
                token,
                max_spool_bytes: RecorderFeedConfig::effective_max_spool_bytes(max_spool),
                low_disk_warn_bytes: RecorderFeedConfig::effective_low_disk_warn_bytes(),
            })
        }
    };
    let manifest = read_json(Path::new(text("manifestPath")?), Some(text("manifestDigest")?))?;
    validate_manifest(&manifest)?;
    // Control over a Unix socket is part of the contract but was never offered.
    let control = &manifest["controlEndpoint"];
    let port = |value: &Value| value.as_u64().and_then(|port| u16::try_from(port).ok()).ok_or(UNAVAILABLE);
    if control["transport"] != "http" || control["host"] != "127.0.0.1" {
        return Err(UNAVAILABLE);
    }
    let (control_port, model_port) = (port(&control["port"])?, port(&manifest["modelListener"]["port"])?);
    if control_port == model_port {
        return Err(UNAVAILABLE);
    }
    let protocols: Vec<String> = manifest["protocols"]
        .as_array()
        .ok_or(UNAVAILABLE)?
        .iter()
        .filter_map(|protocol| protocol.as_str().map(str::to_owned))
        .collect();
    let configured = fields["upstreams"].as_object().ok_or(UNAVAILABLE)?;
    if configured.len() != protocols.len() {
        return Err(UNAVAILABLE);
    }
    let upstreams = protocols
        .iter()
        .map(|protocol| Some((protocol.clone(), upstream(configured.get(protocol)?)?)))
        .collect::<Option<BTreeMap<_, _>>>()
        .ok_or(UNAVAILABLE)?;
    Ok(Configuration {
        grant_id: text("grantId")?.into(),
        manifest_digest: text("manifestDigest")?.into(),
        state_directory: resolved_directory(text("stateDirectory")?)?,
        daemon_endpoint,
        recorder_feed,
        protocols,
        upstreams,
        control_port,
        model_port,
        key: ControlKey::new(read_private_file(Path::new(text("controlKeyPath")?), 32)?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstreams_are_plain_https_origins_with_a_clean_base_path() {
        for (origin, path) in [
            ("https://alpha.example.test", ""),
            ("https://beta.example.test", "/v1"),
            ("https://127.0.0.1:8443", "/a~b/c_d-e"),
            ("https://beta.example.test", "/tenant~one"),
            ("https://beta.example.test", "/tenant_one/a-b"),
            ("https://[::1]:8443", ""),
        ] {
            let upstream = Upstream::new(origin, path).expect(origin);
            assert_eq!(upstream.origin, origin);
        }
        assert_eq!(
            Upstream::from_value(&serde_json::json!("https://beta.example.test/v1")),
            Upstream::new("https://beta.example.test", "/v1")
        );
        assert_eq!(
            Upstream::from_value(&serde_json::json!("https://127.0.0.1:8443")),
            Upstream::new("https://127.0.0.1:8443", "")
        );
        for origin in [
            "http://api.example.test",
            "https://user:secret@api.example.test",
            "https://api.example.test/",
            "https://api.example.test/path",
            "https://api.example.test?x=1",
            "https://api.example.test#x",
            "https://API.example.test",
            "https://api.example.test:443",
            "https://api.example.test:08443",
            "https://",
        ] {
            assert_eq!(Upstream::new(origin, ""), None, "{origin}");
        }
        for path in ["/", "/v1/", "v1", "/a..", "/../", "//double", "/a//b", "/..", "/a/./b", "/a?b", "/a%2fb"] {
            assert_eq!(Upstream::new("https://api.example.test", path), None, "{path}");
        }
    }

    #[cfg(unix)]
    mod files {
        use super::*;
        use crate::control_store::tests::Folder;
        use serde_json::json;
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};

        struct Files {
            folder: Folder,
            configuration: Value,
            manifest: Value,
        }

        impl Files {
            fn new() -> Self {
                let folder = Folder::new();
                let path = |name: &str| folder.0.join(name).to_str().unwrap().to_owned();
                fs::create_dir(path("state")).unwrap();
                write(Path::new(&path("control.key")), &[0xa7; 32]);
                let configuration = json!({
                    "pluginInterface": 1, "grantId": "19".repeat(16), "manifestPath": path("manifest.json"),
                    "controlKeyPath": path("control.key"), "stateDirectory": path("state"), "upstreams": {
                        "alpha.wire": {"origin": "https://alpha.example.test", "basePath": ""},
                        "beta.wire": {"origin": "https://beta.example.test", "basePath": "/v1"},
                    },
                });
                let manifest = json!({
                    "pluginInterface": 1, "id": "nexus-proxy", "package": "@egregore/nexus-proxy", "version": "0.0.0-dev.1",
                    "controlEndpoint": {"transport": "http", "host": "127.0.0.1", "port": 41001},
                    "modelListener": {"scheme": "http", "host": "127.0.0.1", "port": 41002},
                    "capabilities": ["model.proxy", "health"], "protocols": ["alpha.wire", "beta.wire"],
                });
                Self { folder, configuration, manifest }
            }

            fn path(&self, name: &str) -> PathBuf {
                self.folder.0.join(name)
            }

            fn save(&self) {
                let manifest = self.manifest.to_string();
                write(&self.path("manifest.json"), manifest.as_bytes());
                let mut configuration = self.configuration.clone();
                configuration["manifestDigest"] = digest(manifest.as_bytes()).into();
                write(&self.path("config.json"), configuration.to_string().as_bytes());
            }

            fn load(&self) -> Outcome<Configuration> {
                load(&self.path("config.json"))
            }
        }

        fn write(path: &Path, bytes: &[u8]) {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        /// owner-private configuration pins exact raw manifest bytes
        #[test]
        fn the_manifest_is_the_one_nexus_named() {
            let mut files = Files::new();
            files.save();
            let loaded = files.load().unwrap();
            assert_eq!((loaded.control_port, loaded.model_port), (41001, 41002));
            assert_eq!(loaded.protocols, ["alpha.wire", "beta.wire"]);
            assert_eq!(loaded.upstreams["beta.wire"].base_path, "/v1");
            // Nexus may still write this; the proxy sets no limits.
            files.configuration["rateLimit"] = json!({"maxConcurrency": 4});
            files.save();
            assert!(files.load().is_ok());
            let manifest = files.path("manifest.json");
            write(&manifest, &[fs::read(&manifest).unwrap(), b"\n".to_vec()].concat());
            assert_eq!(files.load().err(), Some(UNAVAILABLE));
        }

        /// configuration refuses unknown fields, unsupported transports,
        /// zero/fallback listeners and unsafe destinations
        #[test]
        fn anything_unexpected_stops_the_start() {
            let changes: [fn(&mut Files); 14] = [
                |f| f.configuration["allowLoopbackHttpForTests"] = true.into(),
                |f| f.configuration["pluginInterface"] = 2.into(),
                |f| f.configuration["grantId"] = "invalid".into(),
                |f| f.configuration["stateDirectory"] = "state".into(),
                |f| f.manifest["modelListener"]["port"] = 0.into(),
                |f| f.manifest["controlEndpoint"]["port"] = 41002.into(),
                |f| f.manifest["controlEndpoint"] = json!({"transport": "unix", "path": "/tmp/unqualified.sock"}),
                |f| f.configuration["upstreams"]["beta.wire"]["origin"] = "http://127.0.0.1:1234".into(),
                |f| f.configuration["upstreams"]["beta.wire"]["origin"] = "https://secret@beta.example.test".into(),
                |f| f.configuration["upstreams"]["beta.wire"]["origin"] = "https://beta.example.test/?route=secret".into(),
                |f| f.configuration["upstreams"]["beta.wire"]["basePath"] = "/v1/../other".into(),
                |f| f.configuration["upstreams"]["beta.wire"]["basePath"] = "/%2e%2e".into(),
                |f| f.configuration["upstreams"]["beta.wire"]["basePath"] = "/v1?secret=1".into(),
                |f| f.configuration["upstreams"] = json!({"alpha.wire": {"origin": "https://alpha.example.test", "basePath": ""}}),
            ];
            for (index, change) in changes.iter().enumerate() {
                let mut files = Files::new();
                change(&mut files);
                files.save();
                assert_eq!(files.load().err(), Some(UNAVAILABLE), "change {index}");
            }
        }

        /// private config, manifest and key reject symlinks and public
        /// permissions without changing link targets
        #[test]
        fn every_file_is_private_and_no_link() {
            let files = Files::new();
            files.save();
            for name in ["config.json", "manifest.json", "control.key"] {
                let (path, target) = (files.path(name), files.path("target"));
                let original = fs::read(&path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
                assert_eq!(files.load().err(), Some(UNAVAILABLE), "{name}");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                fs::rename(&path, &target).unwrap();
                symlink(&target, &path).unwrap();
                assert_eq!(files.load().err(), Some(UNAVAILABLE), "{name}");
                assert_eq!(fs::read(&target).unwrap(), original);
                fs::remove_file(&path).unwrap();
                fs::rename(&target, &path).unwrap();
            }
            assert!(files.load().is_ok());
            write(&files.path("control.key"), &[0; 31]);
            assert_eq!(files.load().err(), Some(UNAVAILABLE));
        }
    }
}
