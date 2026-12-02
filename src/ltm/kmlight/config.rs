use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct KmLightConfig {
    pub role: String,
    pub listen: String,
    pub remote: String,
    pub local: String,
    pub secret: String,
    pub tun_name: String,
    pub tun_ip: String,
    pub peer_ip: String,
    pub prefix: u8,
    pub mtu: u32,
    pub keepalive: u64,
}

fn get_str(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let i = obj.find(&pat)?;
    let rest = obj[i + pat.len()..].trim_start();
    if !rest.starts_with(':') {
        return None;
    }
    let rest = rest[1..].trim_start();
    if rest.starts_with('"') {
        let rest = &rest[1..];
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    } else {
        let end = rest
            .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
            .unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

impl KmLightConfig {
    /// Structural checks done at setup time and again at start, so a typo fails with a clear message
    /// instead of a systemd crash loop (`Restart=always`, 2 s) on "parse remote".
    pub fn validate(&self) -> Result<()> {
        use anyhow::bail;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        if self.role != "server" && self.role != "client" {
            bail!("role must be 'server' or 'client' (got '{}')", self.role);
        }
        let n = self.tun_name.len();
        if n == 0 || n > 15 || !self.tun_name.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
            bail!("interface name '{}' must be 1-15 characters of letters, digits, _ . -", self.tun_name);
        }
        let a: Ipv4Addr = self.tun_ip.parse().map_err(|_| anyhow::anyhow!("inner IP '{}' is not a valid IPv4", self.tun_ip))?;
        let b: Ipv4Addr = self.peer_ip.parse().map_err(|_| anyhow::anyhow!("peer inner IP '{}' is not a valid IPv4", self.peer_ip))?;
        if a == b {
            bail!("inner IP and peer inner IP must differ (both are {a})");
        }
        if !(8..=30).contains(&self.prefix) {
            bail!("prefix {} is out of range (8-30)", self.prefix);
        }
        if self.role == "server" {
            if !self.listen.is_empty() && self.listen.parse::<SocketAddr>().is_err() {
                bail!("listen '{}' must be ip:port, e.g. 0.0.0.0:2096", self.listen);
            }
        } else {
            if self.remote.parse::<SocketAddr>().is_err() {
                bail!("remote '{}' must be ip:port, e.g. 203.0.113.9:2096", self.remote);
            }
            if !self.local.is_empty() && self.local.parse::<IpAddr>().is_err() {
                bail!("local bind '{}' is not a valid IP", self.local);
            }
        }
        Ok(())
    }

    /// The 6-byte token in every packet is a hash of the secret, so a short secret can be
    /// recovered offline from one captured packet.
    pub fn weak_secret(&self) -> bool {
        self.secret.len() < 8
    }

    pub fn load(path: &Path) -> Result<Self> {
        let data = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        // Real JSON parse first (handles escaped quotes/backslashes in the secret); the old raw
        // scanner stays as a fallback for files written by earlier versions (unquoted numbers).
        let parsed = crate::hjson::Json::parse(&data).ok();
        let text = |k: &str| -> Option<String> {
            if let Some(crate::hjson::Json::Str(s)) = parsed.as_ref().and_then(|j| j.get(k)) {
                if !s.is_empty() {
                    return Some(s.clone());
                }
            }
            get_str(&data, k)
        };
        let g = |k: &str, def: &str| text(k).unwrap_or_else(|| def.to_string());
        Ok(KmLightConfig {
            role: g("role", "server"),
            listen: g("listen", ""),
            remote: g("remote", ""),
            local: g("local", ""),
            secret: g("secret", ""),
            tun_name: {
                let t = g("tun_name", "kmlight0");
                if t.is_empty() { "kmlight0".into() } else { t }
            },
            tun_ip: g("tun_ip", "10.200.0.1"),
            peer_ip: g("peer_ip", "10.200.0.2"),
            prefix: text("prefix").and_then(|s| s.parse().ok()).unwrap_or(30),
            mtu: text("mtu").and_then(|s| s.parse().ok()).unwrap_or(1400),
            keepalive: text("keepalive").and_then(|s| s.parse().ok()).unwrap_or(3),
        })
    }

    /// Writes the config as valid JSON with a fixed key order. Strings are always quoted and
    /// escaped (a numeric-looking secret such as "00123" used to be written bare, and a quote or
    /// backslash in the secret did not survive a save/load round trip). The file holds the shared
    /// secret, so it is written atomically with mode 0600 (it was world-readable before).
    pub fn save(&self, path: &Path) -> Result<()> {
        fn esc(v: &str) -> String {
            v.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
                .replace('\t', "\\t")
        }
        let body = format!(
            "{{\n  \"role\": \"{}\",\n  \"listen\": \"{}\",\n  \"remote\": \"{}\",\n  \"local\": \"{}\",\n  \"secret\": \"{}\",\n  \"tun_name\": \"{}\",\n  \"tun_ip\": \"{}\",\n  \"peer_ip\": \"{}\",\n  \"prefix\": {},\n  \"mtu\": {},\n  \"keepalive\": {}\n}}\n",
            esc(&self.role),
            esc(&self.listen),
            esc(&self.remote),
            esc(&self.local),
            esc(&self.secret),
            esc(&self.tun_name),
            esc(&self.tun_ip),
            esc(&self.peer_ip),
            self.prefix,
            self.mtu,
            self.keepalive
        );
        crate::hjson::write_atomic(&path.to_string_lossy(), body.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(secret: &str) -> KmLightConfig {
        KmLightConfig {
            role: "client".into(),
            listen: String::new(),
            remote: "203.0.113.9:2096".into(),
            local: String::new(),
            secret: secret.into(),
            tun_name: "kmlight0".into(),
            tun_ip: "10.200.0.2".into(),
            peer_ip: "10.200.0.1".into(),
            prefix: 30,
            mtu: 1400,
            keepalive: 3,
        }
    }

    #[test]
    fn save_load_roundtrip_survives_awkward_secrets() {
        let dir = std::env::temp_dir().join(format!("kmlight-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for secret in ["plain", "00123", "12345678901234567890", "a\"b\\c", "mtu", "role", "with space"] {
            let p = dir.join("c.json");
            sample(secret).save(&p).unwrap();
            let back = KmLightConfig::load(&p).unwrap();
            assert_eq!(back.secret, secret, "secret {secret:?}");
            assert_eq!((back.prefix, back.mtu, back.keepalive), (30, 1400, 3));
            assert_eq!(back.remote, "203.0.113.9:2096");
            let _ = std::fs::remove_file(&p);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_catches_setup_typos() {
        assert!(sample("longenoughsecret").validate().is_ok());
        let mut c = sample("x");
        c.remote = "not-an-addr".into();
        assert!(c.validate().is_err());
        let mut c = sample("x");
        c.tun_name = "name-way-too-long-for-linux".into();
        assert!(c.validate().is_err());
        let mut c = sample("x");
        c.peer_ip = c.tun_ip.clone();
        assert!(c.validate().is_err());
        let mut c = sample("x");
        c.role = "serverr".into();
        assert!(c.validate().is_err());
        let mut s = sample("x");
        s.role = "server".into();
        s.listen = "0.0.0.0:2096".into();
        assert!(s.validate().is_ok());
        s.listen = "0.0.0.0".into();
        assert!(s.validate().is_err());
        assert!(sample("short").weak_secret() && !sample("12345678").weak_secret());
    }

    #[test]
    fn loads_legacy_file_with_unquoted_numeric_secret() {
        let dir = std::env::temp_dir().join(format!("kmlight-legacy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("old.json");
        std::fs::write(&p, "{\n  \"role\": \"server\",\n  \"secret\": 00123,\n  \"mtu\": 1380\n}\n").unwrap();
        let c = KmLightConfig::load(&p).unwrap();
        assert_eq!((c.role.as_str(), c.secret.as_str(), c.mtu), ("server", "00123", 1380));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn saved_config_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kmlight-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c.json");
        sample("s").save(&p).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
