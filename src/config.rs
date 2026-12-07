// SPDX-License-Identifier: MIT
//! Configuration from environment variables (one image, two roles).

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Primary,
    Replica,
}

#[derive(Clone)]
pub struct RadiusClient {
    pub net: IpNet,
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for RadiusClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (secret hidden)", self.net)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub role: Role,
    pub node_name: String,
    pub data_dir: PathBuf,
    pub master_key: Option<String>,

    pub radius_bind: IpAddr,
    pub auth_port: u16,
    pub acct_port: u16,
    /// Controller port for Disconnect-Requests (RFC 5176).
    pub coa_port: u16,
    /// From CISCO_PSK_RADIUS_CLIENTS/SECRET: imported into the database once, on
    /// a primary whose database has no controllers yet.
    pub bootstrap_clients: Vec<RadiusClient>,
    pub require_message_authenticator: bool,
    /// Log every attribute of every RADIUS packet (secrets masked).
    pub log_attributes: bool,
    pub max_in_flight: usize,

    pub web_bind: IpAddr,
    pub web_port: u16,
    pub web_tls: bool,
    pub web_tls_names: Vec<String>,
    /// From CISCO_PSK_ADMIN_USER/PASSWORD: creates the first admin if none exists.
    pub bootstrap_admin_user: String,
    pub bootstrap_admin_password: Option<String>,

    pub primary_url: Option<String>,
    pub sync_interval: Duration,
    pub sync_max_skew: Duration,
}

fn env(key: &str) -> Option<String> {
    std::env::var(format!("CISCO_PSK_{key}"))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    match env(key) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .map_err(|e| anyhow::anyhow!("CISCO_PSK_{key}={v:?}: {e}")),
    }
}

fn env_bool(key: &str, default: bool) -> Result<bool> {
    match env(key).map(|v| v.to_ascii_lowercase()) {
        None => Ok(default),
        Some(v) if ["1", "true", "yes", "on"].contains(&v.as_str()) => Ok(true),
        Some(v) if ["0", "false", "no", "off"].contains(&v.as_str()) => Ok(false),
        Some(v) => bail!("CISCO_PSK_{key}={v:?}: expected true or false"),
    }
}

/// Parses `CISCO_PSK_RADIUS_CLIENTS`: comma-separated `ip`, `cidr`, `ip=secret` or `cidr=secret`.
/// Entries without their own secret use `default_secret`.
pub fn parse_clients(spec: &str, default_secret: Option<&str>) -> Result<Vec<RadiusClient>> {
    let mut out = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (addr, secret) = match entry.split_once('=') {
            Some((a, s)) => (a.trim(), s.to_string()),
            None => (
                entry,
                default_secret
                    .with_context(|| {
                        format!(
                            "RADIUS client {entry} has no secret and CISCO_PSK_RADIUS_SECRET is unset"
                        )
                    })?
                    .to_string(),
            ),
        };
        if secret.is_empty() {
            bail!("RADIUS client {addr} has an empty secret");
        }
        let net = parse_net(addr)?;
        out.push(RadiusClient {
            net,
            secret: secret.into_bytes(),
        });
    }
    Ok(out)
}

/// An IP address or CIDR network (host bits cleared).
pub fn parse_net(addr: &str) -> Result<IpNet> {
    Ok(match addr.trim().parse::<IpNet>() {
        Ok(n) => n.trunc(),
        Err(_) => addr
            .trim()
            .parse::<IpAddr>()
            .with_context(|| {
                format!(
                    "invalid address {addr:?}: expected an IP or a network such as 10.0.10.0/24"
                )
            })?
            .into(),
    })
}

/// The shared secret for a source address, if it is an allowed RADIUS client.
/// The most specific matching network wins.
pub fn lookup_secret(clients: &[RadiusClient], ip: IpAddr) -> Option<&[u8]> {
    let ip = ip.to_canonical();
    clients
        .iter()
        .filter(|c| c.net.contains(&ip))
        .max_by_key(|c| c.net.prefix_len())
        .map(|c| c.secret.as_slice())
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let role = match env("ROLE")
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("primary") => Role::Primary,
            Some("replica") => Role::Replica,
            Some(other) => bail!("CISCO_PSK_ROLE={other:?}: expected primary or replica"),
        };

        let default_secret = env("RADIUS_SECRET");
        let bootstrap_clients = match env("RADIUS_CLIENTS") {
            Some(spec) => parse_clients(&spec, default_secret.as_deref())?,
            None => Vec::new(),
        };

        let node_name = env("NODE_NAME")
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|s| s.trim().to_string())
            })
            .unwrap_or_else(|| "easypsk".into());

        let primary_url = env("PRIMARY_URL").map(|u| u.trim_end_matches('/').to_string());
        if role == Role::Replica && primary_url.is_none() {
            bail!("CISCO_PSK_PRIMARY_URL is required on a replica, e.g. https://10.0.20.10:8443");
        }

        let mut web_tls_names: Vec<String> = env("WEB_TLS_NAMES")
            .map(|s| {
                s.split(',')
                    .map(|n| n.trim().to_string())
                    .filter(|n| !n.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        for n in ["localhost".to_string(), node_name.clone()] {
            if !web_tls_names.contains(&n) {
                web_tls_names.push(n);
            }
        }

        Ok(Self {
            role,
            node_name,
            data_dir: env("DATA_DIR").unwrap_or_else(|| "/data".into()).into(),
            master_key: env("MASTER_KEY"),
            radius_bind: env_parse("RADIUS_BIND", IpAddr::from([0, 0, 0, 0]))?,
            auth_port: env_parse("RADIUS_AUTH_PORT", 1812)?,
            acct_port: env_parse("RADIUS_ACCT_PORT", 1813)?,
            coa_port: env_parse("COA_PORT", 3799)?,
            bootstrap_clients,
            require_message_authenticator: env_bool("REQUIRE_MESSAGE_AUTHENTICATOR", true)?,
            log_attributes: env_bool("LOG_ATTRIBUTES", false)?,
            max_in_flight: env_parse("MAX_IN_FLIGHT", 256)?,
            web_bind: env_parse("WEB_BIND", IpAddr::from([0, 0, 0, 0]))?,
            web_port: env_parse("WEB_PORT", 8443)?,
            web_tls: env_bool("WEB_TLS", true)?,
            web_tls_names,
            bootstrap_admin_user: env("ADMIN_USER").unwrap_or_else(|| "admin".into()),
            bootstrap_admin_password: env("ADMIN_PASSWORD"),
            primary_url,
            sync_interval: Duration::from_secs(env_parse("SYNC_INTERVAL", 10u64)?.max(2)),
            sync_max_skew: Duration::from_secs(env_parse("SYNC_MAX_SKEW", 300u64)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_parse_and_most_specific_wins() {
        let clients = parse_clients(
            "10.0.0.0/24, 10.0.0.5=special ,192.168.1.10",
            Some("shared"),
        )
        .unwrap();
        let get = |ip: &str| lookup_secret(&clients, ip.parse().unwrap());
        assert_eq!(get("10.0.0.5"), Some(&b"special"[..]));
        assert_eq!(get("10.0.0.6"), Some(&b"shared"[..]));
        assert_eq!(get("::ffff:10.0.0.7"), Some(&b"shared"[..]));
        assert_eq!(get("192.168.1.10"), Some(&b"shared"[..]));
        assert_eq!(get("192.168.1.11"), None);
    }

    #[test]
    fn client_without_secret_is_an_error() {
        assert!(parse_clients("10.0.0.1", None).is_err());
        assert!(parse_clients("not-an-ip", Some("s")).is_err());
        assert!(parse_clients("10.0.0.1=", Some("s")).is_err());
        assert_eq!(
            parse_net("10.0.10.7/24").unwrap().to_string(),
            "10.0.10.0/24"
        );
    }
}
