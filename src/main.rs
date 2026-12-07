// SPDX-License-Identifier: MIT
//! Cisco PSK RADIUS: a RADIUS server for Cisco Catalyst EasyPSK and identity PSK
//! (iPSK), with a web UI
//! and primary/replica redundancy, in one container.

mod auth;
mod clientinfo;
mod coa;
mod config;
mod easypsk;
mod ipsk;
mod keys;
mod keysetup;
mod oui;
mod radius;
mod server;
mod sim;
mod state;
mod store;
mod sync;
mod web;
mod wpa;

use anyhow::{Context, Result};
use std::sync::Arc;

use crate::config::{Config, Role};
use crate::state::Shared;

const HELP: &str = "\
cisco-psk-radius: RADIUS server for Cisco Catalyst EasyPSK and iPSK

USAGE:
  cisco-psk-radius [serve]          run the server (configured by CISCO_PSK_* environment variables)
  cisco-psk-radius show-key         print this node's master key (for a replica, or an offline backup)
  cisco-psk-radius gen-key          print a new random master key
  cisco-psk-radius healthcheck      exit 0 if the local server is healthy (Docker HEALTHCHECK)
  cisco-psk-radius version          print the version
  cisco-psk-radius simulate --server HOST[:PORT] --secret SECRET --ssid SSID --passphrase PASSPHRASE
                                    send an EasyPSK Access-Request like a controller would
  cisco-psk-radius simulate --server HOST[:PORT] --secret SECRET --ssid SSID --mac MAC [--hostname NAME] [--ip IP]
                                    send an iPSK (MAC filtering) Access-Request, then optionally
                                    accounting with the client's hostname and IP

See README.md for the environment variables.";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => serve(),
        Some("gen-key") => {
            println!("{}", keys::generate_master_key());
            Ok(())
        }
        Some("show-key") => {
            let data_dir = std::env::var("CISCO_PSK_DATA_DIR").unwrap_or_else(|_| "/data".into());
            match std::env::var("CISCO_PSK_MASTER_KEY")
                .ok()
                .filter(|k| !k.trim().is_empty())
            {
                Some(k) => println!("{}", k.trim()),
                None => {
                    let path = std::path::Path::new(&data_dir).join("master.key");
                    println!(
                        "{}",
                        std::fs::read_to_string(&path)
                            .with_context(|| format!("reading {}", path.display()))?
                            .trim()
                    );
                }
            }
            Ok(())
        }
        Some("healthcheck") => healthcheck(),
        Some("version" | "--version" | "-V") => {
            println!("cisco-psk-radius {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("simulate") => sim::run(&args[1..]),
        Some("-h" | "--help" | "help") => {
            println!("{HELP}");
            Ok(())
        }
        Some(other) => {
            eprintln!("unknown command {other:?}\n\n{HELP}");
            std::process::exit(64);
        }
    }
}

fn healthcheck() -> Result<()> {
    let port = std::env::var("CISCO_PSK_WEB_PORT").unwrap_or_else(|_| "8443".into());
    let tls = !matches!(
        std::env::var("CISCO_PSK_WEB_TLS")
            .map(|v| v.to_ascii_lowercase())
            .as_deref(),
        Ok("false" | "0" | "no" | "off")
    );
    let url = format!(
        "{}://127.0.0.1:{port}/healthz",
        if tls { "https" } else { "http" }
    );
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .tls_danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(4))
            .build()?;
        let resp = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        anyhow::ensure!(
            resp.status().is_success(),
            "{url} answered {}",
            resp.status()
        );
        Ok(())
    })
}

fn serve() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("CISCO_PSK_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cfg = Config::from_env()?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        role = ?cfg.role,
        node = %cfg.node_name,
        data = %cfg.data_dir.display(),
        "starting"
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if cfg.role == Role::Replica
        && !keys::master_key_path(&cfg).exists()
        && cfg.master_key.is_none()
    {
        rt.block_on(keysetup::wait_for_master_key(&cfg))?;
    }

    let keys = keys::Keys::load(&cfg)?;
    let store = store::Store::open(&cfg.data_dir.join("cisco-psk.db"))?;
    let shared = Arc::new(Shared::new(cfg, store, keys));
    shared.bootstrap()?;
    shared.reload()?;
    if let Err(e) = shared.load_clients() {
        tracing::warn!("could not load saved client details: {e:#}");
    }
    rt.block_on(run(shared))
}

async fn run(shared: Arc<Shared>) -> Result<()> {
    let auth_sock = server::bind(&shared, shared.cfg.auth_port).await?;
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(server::run_auth(shared.clone(), auth_sock));
    if shared.cfg.acct_port != 0 {
        let acct_sock = server::bind(&shared, shared.cfg.acct_port).await?;
        tasks.spawn(server::run_acct(shared.clone(), acct_sock));
    }
    tasks.spawn(web::serve(shared.clone()));
    if shared.cfg.role == Role::Replica {
        let s = shared.clone();
        tasks.spawn(async move {
            sync::run_replica(s).await;
            Ok(())
        });
    }

    {
        // Saves first/last seen and other client details every 30 s.
        let s = shared.clone();
        tasks.spawn(async move {
            let mut t = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                t.tick().await;
                let s2 = s.clone();
                match tokio::task::spawn_blocking(move || s2.save_clients()).await {
                    Ok(Err(e)) => tracing::warn!("saving client details: {e:#}"),
                    Err(e) => tracing::warn!("saving client details: {e}"),
                    Ok(Ok(())) => {}
                }
            }
        });
    }

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("interrupted, stopping"),
        _ = term.recv() => tracing::info!("SIGTERM, stopping"),
        Some(res) = tasks.join_next() => {
            // A listener only returns on a fatal error (e.g. the port is taken).
            res.context("task panicked")?.context("service stopped")?;
        }
    }
    if let Err(e) = shared.save_clients() {
        tracing::warn!("saving client details: {e:#}");
    }
    Ok(())
}
