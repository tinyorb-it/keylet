use keylet_sync_server::{Config, Server};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// `--healthcheck`: ask the local server for `/health` and exit 0 on a 200. The Docker image has
/// no shell or curl, so its HEALTHCHECK runs the binary itself.
fn healthcheck() -> ! {
    use std::io::{Read, Write};
    let listen = env_or("KEYLET_LISTEN", "127.0.0.1:8787");
    let port = listen.rsplit(':').next().unwrap_or("8787");
    let ok = std::net::TcpStream::connect(format!("127.0.0.1:{port}"))
        .and_then(|mut c| {
            c.set_read_timeout(Some(Duration::from_secs(3)))?;
            c.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
            let mut out = String::new();
            c.read_to_string(&mut out)?;
            Ok(out.starts_with("HTTP/1.1 200"))
        })
        .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        healthcheck();
    }
    let secret: [u8; 32] = match std::env::var("KEYLET_SECRET") {
        Ok(h) => hex::decode(h.trim())
            .ok()
            .and_then(|v| v.try_into().ok())
            .expect("KEYLET_SECRET must be 64 hex characters"),
        Err(_) => {
            let mut s = [0u8; 32];
            getrandom::fill(&mut s).expect("random secret");
            s
        }
    };
    let mut cfg = Config::new(secret);
    cfg.pow_bits = env_or("KEYLET_POW_BITS", "20")
        .parse()
        .expect("KEYLET_POW_BITS must be a number");
    cfg.trust_proxy = matches!(env_or("KEYLET_TRUST_PROXY", "").trim(), "1" | "true");
    let listen: SocketAddr = env_or("KEYLET_LISTEN", "127.0.0.1:8787")
        .parse()
        .expect("KEYLET_LISTEN must be host:port");
    let clock = Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    let server =
        Server::open(&env_or("KEYLET_DB", "keylet-sync.db"), cfg, clock).expect("open database");

    let sweeper = server.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            sweeper.expire(now);
        }
    });

    let listener = tokio::net::TcpListener::bind(listen).await.expect("bind");
    eprintln!("keylet-sync-server listening on {listen}");
    axum::serve(
        listener,
        server
            .router()
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("serve");
}
