use std::env;
use std::sync::Arc;
use cfg_if::cfg_if;

use realm::api;
use realm::cmd::{self, ApiOpts};
use realm::conf::{CmdOverride, Config, DnsConf, FullConf, LogConf};
use realm::manager::EndpointManager;
use realm::ENV_CONFIG;

cfg_if! {
    if #[cfg(feature = "mi-malloc")] {
        use mimalloc::MiMalloc;
        #[global_allocator]
        static GLOBAL: MiMalloc = MiMalloc;
    } else if #[cfg(all(feature = "jemalloc", not(target_env = "msvc")))] {
        use jemallocator::Jemalloc;
        #[global_allocator]
        static GLOBAL: Jemalloc = Jemalloc;
    } else if #[cfg(all(feature = "page-alloc", unix))] {
        use mmap_allocator::MmapAllocator;
        #[global_allocator]
        static GLOBAL: MmapAllocator = MmapAllocator::new();
    }
}

fn main() {
    let (conf, cmd_override, config_path, api_opts) = 'blk: {
        if let Ok(conf_str) = env::var(ENV_CONFIG) {
            if let Ok(conf) = FullConf::from_conf_str(&conf_str) {
                break 'blk (conf, CmdOverride::default(), None, ApiOpts::default());
            }
        };

        use cmd::CmdInput;
        match cmd::scan() {
            CmdInput::Endpoint(ep, opts, api_opts) => {
                let mut conf = FullConf::default();
                conf.add_endpoint(ep).apply_global_opts().apply_cmd_opts(opts.clone());
                (conf, opts, None, api_opts)
            }
            CmdInput::Config(path, opts, api_opts) => {
                let mut conf = FullConf::try_from_conf_file(&path).unwrap_or_else(|e| {
                    eprintln!("failed to load config {}: {}", path, e);
                    std::process::exit(1);
                });
                conf.apply_global_opts().apply_cmd_opts(opts.clone());
                (conf, opts, Some(path), api_opts)
            }
            CmdInput::Daemon(opts, api_opts) => {
                let mut conf = FullConf::default();
                conf.apply_cmd_opts(opts.clone());
                (conf, opts, None, api_opts)
            }
            CmdInput::None => std::process::exit(0),
        }
    };

    start_from_conf(conf, cmd_override, config_path, api_opts);
}

fn start_from_conf(
    full: FullConf,
    cmd_override: CmdOverride,
    config_path: Option<String>,
    api_opts: ApiOpts,
) {
    setup_log(full.log.clone());
    setup_dns(full.dns.clone());
    setup_transport();

    #[cfg(feature = "multi-thread")]
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!("failed to build tokio runtime: {}", e);
            std::process::exit(1);
        });

    #[cfg(not(feature = "multi-thread"))]
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!("failed to build tokio runtime: {}", e);
            std::process::exit(1);
        });

    rt.block_on(run_daemon(full, cmd_override, config_path, api_opts));
}

fn setup_log(log: LogConf) {
    println!("log: {}", log);

    let (level, output) = log.build();
    if let Err(e) = fern::Dispatch::new()
        .format(|out, message, record| {
            out.finish(format_args!(
                "{}[{}][{}]{}",
                chrono::Local::now().format("[%Y-%m-%d][%H:%M:%S]"),
                record.target(),
                record.level(),
                message
            ))
        })
        .level(level)
        .chain(output)
        .apply()
    {
        eprintln!("failed to setup logger: {}", e);
    }
}

fn setup_dns(dns: DnsConf) {
    println!("dns: {}", dns);

    let (conf, opts) = dns.build();
    realm::core::dns::build_lazy(conf, opts);
}

fn setup_transport() {
    #[cfg(feature = "transport")]
    {
        realm::core::kaminari::install_tls_provider();
    }
}

async fn run_daemon(
    full: FullConf,
    cmd_override: CmdOverride,
    config_path: Option<String>,
    api_opts: ApiOpts,
) {
    let manager = Arc::new(EndpointManager::new(
        full.network,
        cmd_override,
        config_path.clone(),
    ));

    let initial_count = full.endpoints.len();
    if initial_count > 0 {
        let summary = manager.reconcile_full_conf(full).await;
        for ep in manager.list_endpoints().await {
            println!("inited: {} -> {}", ep.listen, ep.remote);
        }
        if !summary.errors.is_empty() {
            for err in &summary.errors {
                log::error!("[init] {}", err);
                eprintln!("[init] {}", err);
            }
            if !api_opts.enabled() && manager.len().await == 0 {
                std::process::exit(1);
            }
        }
    }

    let (api_err_tx, mut api_err_rx) = tokio::sync::mpsc::channel::<String>(2);
    let (daemon_shutdown_tx, daemon_shutdown_rx) = tokio::sync::watch::channel(false);
    let mut bg_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    #[cfg(unix)]
    let bound_unix_sock = if let Some(unix_sock) = api_opts.unix_socket.clone() {
        let (listener, sock_id) = match api::bind_unix(&unix_sock) {
            Ok(v) => v,
            Err(e) => {
                log::error!("[api] unix control server bind failed: {}", e);
                eprintln!("[api] unix control server bind failed: {}", e);
                manager.shutdown_all().await;
                std::process::exit(1);
            }
        };
        let mgr = manager.clone();
        let sock_for_log = unix_sock.clone();
        let err_tx = api_err_tx.clone();
        let sd_rx = daemon_shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            if let Err(e) = api::serve_unix_listener_with_shutdown(listener, &sock_for_log, mgr, sd_rx).await {
                let msg = format!("unix control server failed: {}", e);
                log::error!("[api] {}", msg);
                eprintln!("[api] {}", msg);
                let _ = err_tx.send(msg).await;
            }
        }));
        Some((unix_sock, sock_id))
    } else {
        None
    };

    if let Some(tcp_addr) = api_opts.tcp_addr.clone() {
        let listener = match api::bind_tcp(&tcp_addr).await {
            Ok(l) => l,
            Err(e) => {
                log::error!("[api] tcp control server bind failed: {}", e);
                eprintln!("[api] tcp control server bind failed: {}", e);
                let _ = daemon_shutdown_tx.send(true);
                stop_background_tasks(bg_tasks).await;
                manager.shutdown_all().await;
                #[cfg(unix)]
                if let Some((ref unix_sock, sock_id)) = bound_unix_sock {
                    api::remove_unix_socket_if_same(unix_sock, sock_id);
                }
                std::process::exit(1);
            }
        };
        let mgr = manager.clone();
        let api_key = env::var(api::ENV_API_KEY)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let err_tx = api_err_tx.clone();
        let sd_rx = daemon_shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            if let Err(e) = api::serve_tcp_listener_with_shutdown(listener, &tcp_addr, mgr, api_key, sd_rx).await {
                let msg = format!("tcp control server failed: {}", e);
                log::error!("[api] {}", msg);
                eprintln!("[api] {}", msg);
                let _ = err_tx.send(msg).await;
            }
        }));
    }

    #[cfg(unix)]
    if config_path.is_some() {
        let mgr = manager.clone();
        let mut sd_rx = daemon_shutdown_rx.clone();
        bg_tasks.push(tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::hangup()) {
                Ok(mut sighup) => loop {
                    tokio::select! {
                        res = sd_rx.changed() => {
                            if res.is_err() || *sd_rx.borrow() {
                                break;
                            }
                        }
                        sig = sighup.recv() => {
                            if sig.is_none() {
                                break;
                            }
                            log::info!("[reload] SIGHUP received, reloading config");
                            match mgr.reload_from_disk().await {
                                Ok(s) => {
                                    log::info!(
                                        "[reload] done added={} updated={} rebound={} removed={} unchanged={} errors={}",
                                        s.added,
                                        s.updated,
                                        s.rebound,
                                        s.removed,
                                        s.unchanged,
                                        s.errors.len()
                                    );
                                    for err in &s.errors {
                                        log::error!("[reload] endpoint error: {}", err);
                                    }
                                }
                                Err(e) => {
                                    log::error!("[reload] failed (keeping active endpoints): {}", e);
                                }
                            }
                        }
                    }
                },
                Err(e) => log::warn!("[reload] failed to register SIGHUP handler: {}", e),
            }
        }));
    }

    let api_failed = wait_for_daemon_exit(wait_for_shutdown_signal(), &mut api_err_rx).await;
    // Stop control API listeners & SIGHUP reloader BEFORE shutting down endpoints so no
    // concurrent API request or reload can spawn new listeners during teardown.
    let _ = daemon_shutdown_tx.send(true);
    stop_background_tasks(bg_tasks).await;
    drop(api_err_tx);
    manager.shutdown_all().await;

    #[cfg(unix)]
    if let Some((unix_sock, sock_id)) = bound_unix_sock {
        api::remove_unix_socket_if_same(&unix_sock, sock_id);
    }

    if api_failed {
        std::process::exit(1);
    }
}

async fn stop_background_tasks(tasks: Vec<tokio::task::JoinHandle<()>>) {
    for mut handle in tasks {
        if tokio::time::timeout(std::time::Duration::from_secs(1), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
}

async fn wait_for_daemon_exit<F>(
    shutdown_fut: F,
    api_err_rx: &mut tokio::sync::mpsc::Receiver<String>,
) -> bool
where
    F: std::future::Future<Output = ()>,
{
    tokio::select! {
        _ = shutdown_fut => false,
        Some(_) = api_err_rx.recv() => true,
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        if let Some(ref mut term) = sigterm {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn standalone_daemon_waits_for_shutdown_even_without_api_senders() {
        // Even if no API server is enabled (or all senders are dropped), wait_for_daemon_exit
        // must remain running until shutdown fires and return false.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(2);
        drop(tx);
        let (sd_tx, sd_rx) = tokio::sync::oneshot::channel::<()>();
        let waiter = tokio::spawn(async move {
            wait_for_daemon_exit(async { let _ = sd_rx.await; }, &mut rx).await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!waiter.is_finished(), "standalone daemon must not exit before shutdown signal");
        let _ = sd_tx.send(());
        assert!(!waiter.await.unwrap());

        // When an API task reports a fatal error, wait_for_daemon_exit returns true promptly.
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<String>(2);
        let (_sd_tx2, sd_rx2) = tokio::sync::oneshot::channel::<()>();
        let waiter2 = tokio::spawn(async move {
            wait_for_daemon_exit(async { let _ = sd_rx2.await; }, &mut rx2).await
        });
        tx2.send("fatal api error".to_string()).await.unwrap();
        assert!(waiter2.await.unwrap());
    }
}
