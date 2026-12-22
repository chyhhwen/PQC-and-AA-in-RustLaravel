//! 階段二：量 TLS 1.3 握手，或查外部 API 協商到哪個金鑰交換群組。
//!
//! 用法：
//!   tls local <CA 憑證> <輸出檔> <名稱=埠>...   對本機的 nginx 量握手，由 tls/run-local.sh 呼叫
//!   tls probe [主機...]                         只印協商結果，預設是 trade-system 用到的三個 API
//!
//! 直接用 rustls 而不是 reqwest，因為 reqwest 拿不到協商的群組，也沒辦法只量握手。
//! 設定和 reqwest 相同：預設的群組、ALPN 只有 http/1.1。

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs, path::Path};

use pqc_bench::measure::{cpu_name, percentile, pin};
use rustls::client::Resumption;
use rustls::crypto::{CryptoProvider, aws_lc_rs, ring};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, RootCertStore};
use rustls_platform_verifier::BuilderVerifierExt;

type Error = Box<dyn std::error::Error>;

const ROUNDS: usize = 10;
const SAMPLES: usize = 300;
/// 乙太網路的 MSS，讓本機連線的封包數和真實網路相同。
#[cfg(target_os = "linux")]
const MSS: u32 = 1460;
const APIS: [&str; 3] = ["www.twse.com.tw", "api.fugle.tw", "api.massive.com"];

fn providers() -> [(&'static str, CryptoProvider); 3] {
    let mut classical = aws_lc_rs::default_provider();
    classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    [
        ("ring（切換前）", ring::default_provider()),
        ("aws-lc-rs（切換後）", aws_lc_rs::default_provider()),
        // 對照組：把「換後端」和「換演算法」的成本分開
        ("aws-lc-rs，只用 X25519", classical),
    ]
}

fn finish(mut config: ClientConfig) -> Arc<ClientConfig> {
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Arc::new(config)
}

struct Handshake {
    nanos: u64,
    hello_bytes: usize,
    group: String,
    version: String,
    retried: bool,
    /// ClientHello、客戶端全部、伺服器全部的封包數。
    packets: Option<[u32; 3]>,
}

/// 計時從 TCP 連上之後開始，到客戶端送出 Finished 為止，包含產生金鑰與驗證憑證。
fn handshake(
    config: &Arc<ClientConfig>,
    name: &ServerName<'static>,
    mut tcp: TcpStream,
    count: bool,
) -> Result<Handshake, Error> {
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;

    let start = Instant::now();
    let mut tls = ClientConnection::new(config.clone(), name.clone())?;
    let mut hello = Vec::new();
    tls.write_tls(&mut hello)?;
    tcp.write_all(&hello)?;
    let after_hello = if count { packets(&tcp) } else { None };
    while tls.is_handshaking() {
        while tls.wants_write() {
            tls.write_tls(&mut tcp)?;
        }
        if tls.read_tls(&mut tcp)? == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        tls.process_new_packets()?;
    }
    let received = if count { packets(&tcp) } else { None };
    while tls.wants_write() {
        tls.write_tls(&mut tcp)?;
    }
    let nanos = start.elapsed().as_nanos() as u64;

    let sent = if count { packets(&tcp) } else { None };
    Ok(Handshake {
        nanos,
        hello_bytes: hello.len(),
        group: tls
            .negotiated_key_exchange_group()
            .map_or("—".to_owned(), |g| format!("{:?}", g.name())),
        version: tls
            .protocol_version()
            .map_or("—".to_owned(), |v| format!("{v:?}").replace('_', ".")),
        retried: tls.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest),
        packets: after_hello
            .zip(received)
            .zip(sent)
            .map(|((hello, received), sent)| [hello.0, sent.0, received.1]),
    })
}

/// 到目前為止（送出, 收到）的資料封包數，不含純 ACK。
#[cfg(target_os = "linux")]
fn packets(tcp: &TcpStream) -> Option<(u32, u32)> {
    use std::os::fd::AsRawFd;
    // SAFETY: tcp_info 只有整數欄位，全零是合法值。
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: fd 在 tcp 存活期間有效，info 與 len 指向足夠大的緩衝區。
    let result = unsafe {
        libc::getsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &mut len,
        )
    };
    (result == 0).then_some((info.tcpi_data_segs_out, info.tcpi_data_segs_in))
}

#[cfg(not(target_os = "linux"))]
fn packets(_: &TcpStream) -> Option<(u32, u32)> {
    None
}

#[cfg(target_os = "linux")]
fn connect_local(address: SocketAddr) -> io::Result<TcpStream> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_tcp_mss(MSS)?;
    // 關閉時直接 RST，幾萬條連線才不會卡在 TIME_WAIT 把埠用完
    socket.set_linger(Some(Duration::ZERO))?;
    socket.connect(&address.into())?;
    Ok(socket.into())
}

#[cfg(not(target_os = "linux"))]
fn connect_local(address: SocketAddr) -> io::Result<TcpStream> {
    TcpStream::connect(address)
}

fn local(ca: &str, out: &str, servers: &[String]) -> Result<(), Error> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(ca)?)?;
    let roots = Arc::new(roots);
    let name = ServerName::try_from("localhost")?;

    let mut cells = Vec::new();
    for server in servers {
        let (label, port) = server.split_once('=').ok_or("伺服器要寫成 名稱=埠")?;
        let address = SocketAddr::from(([127, 0, 0, 1], port.parse()?));
        for (client, provider) in providers() {
            let config = ClientConfig::builder_with_provider(provider.into())
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            cells.push((label, address, client, finish(config)));
        }
    }

    let pinned = pin();
    let mut all = vec![Vec::with_capacity(ROUNDS * SAMPLES); cells.len()];
    let mut medians = vec![Vec::new(); cells.len()];
    for round in 0..ROUNDS {
        for k in 0..cells.len() {
            // 每輪換起始位置，避免固定順序造成的偏差
            let index = (k + round) % cells.len();
            let (_, address, _, config) = &cells[index];
            for _ in 0..SAMPLES / 10 {
                handshake(config, &name, connect_local(*address)?, false)?;
            }
            let mut times = Vec::with_capacity(SAMPLES);
            for _ in 0..SAMPLES {
                times.push(handshake(config, &name, connect_local(*address)?, false)?.nanos);
            }
            all[index].extend(&times);
            times.sort_unstable();
            medians[index].push(percentile(&times, 0.5));
        }
        eprintln!("第 {}/{ROUNDS} 輪完成", round + 1);
    }

    let mut report = format!(
        "# 階段二：本機 TLS 握手\n\n由 `tls/run-local.sh` 產生，請勿手改。\n\n\
         - 客戶端：rustls 0.23.47；伺服器：同一個 nginx，只換 OpenSSL\n\
         - CPU：{}\n- 平台：{}-{}\n- 樣本：{ROUNDS} 輪 × {SAMPLES} 次，每次都是新連線的完整握手，固定核心：{}\n\n\
         「最安靜輪」是各輪中位數的最小值，比較時看這欄；輪間變異超過 10% 時 p95、p99 不可靠。\n\
         時間包含客戶端和伺服器兩邊的計算，不含 TCP 連線，也沒有真實網路的來回時間。\n\n\
         | 伺服器 | 客戶端 | 協商群組 | 最安靜輪 µs | 中位數 µs | p95 µs | p99 µs | 輪間變異 |\n\
         |---|---|---|--:|--:|--:|--:|--:|\n",
        cpu_name(),
        env::consts::ARCH,
        env::consts::OS,
        if pinned { "是" } else { "否" },
    );
    let mut sizes = "\n## 封包\n\n以乙太網路的 MSS 1460 計算，不含純 ACK。\n\n\
         | 伺服器 | 客戶端 | ClientHello bytes | ClientHello 封包 | 客戶端共送 | 伺服器共送 |\n|---|---|--:|--:|--:|--:|\n"
        .to_owned();
    for (index, (label, address, client, config)) in cells.iter().enumerate() {
        let times = &mut all[index];
        times.sort_unstable();
        let [m, p95, p99] = [0.5, 0.95, 0.99].map(|p| percentile(times, p));
        let (low, high) = medians[index]
            .iter()
            .fold((f64::MAX, 0f64), |(l, h), &v| (l.min(v), h.max(v)));
        let sample = handshake(config, &name, connect_local(*address)?, true)?;
        writeln!(
            report,
            "| {label} | {client} | {}{} | {low:.0} | {m:.0} | {p95:.0} | {p99:.0} | {:.1}% |",
            sample.group,
            retry_note(&sample),
            (high - low) / m * 100.0
        )?;
        let [hello, sent, received] = sample
            .packets
            .map_or(["—"; 3].map(str::to_owned), |p| p.map(|n| n.to_string()));
        writeln!(
            sizes,
            "| {label} | {client} | {} | {hello} | {sent} | {received} |",
            sample.hello_bytes
        )?;
    }
    report += &sizes;

    if let Some(parent) = Path::new(out).parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out, &report)?;
    println!("{report}");
    Ok(())
}

fn retry_note(sample: &Handshake) -> &'static str {
    if sample.retried { "（多一次來回）" } else { "" }
}

fn probe(hosts: &[String]) -> Result<(), Error> {
    println!("| 主機 | 客戶端 | TLS | 協商群組 | ClientHello bytes |\n|---|---|---|---|--:|");
    for host in hosts {
        for (client, provider) in providers().into_iter().take(2) {
            let config = ClientConfig::builder_with_provider(provider.into())
                .with_safe_default_protocol_versions()?
                .with_platform_verifier()?
                .with_no_client_auth();
            match probe_one(host, &finish(config)) {
                Ok(s) => println!(
                    "| {host} | {client} | {} | {}{} | {} |",
                    s.version,
                    s.group,
                    retry_note(&s),
                    s.hello_bytes
                ),
                Err(error) => println!("| {host} | {client} | 失敗 | {error} | — |"),
            }
        }
    }
    Ok(())
}

fn probe_one(host: &str, config: &Arc<ClientConfig>) -> Result<Handshake, Error> {
    let address = (host, 443).to_socket_addrs()?.next().ok_or("查不到位址")?;
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(10))?;
    handshake(config, &ServerName::try_from(host.to_owned())?, tcp, false)
}

fn main() -> Result<(), Error> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["local", ca, out, _, ..] if cfg!(not(debug_assertions)) => local(ca, out, &args[3..]),
        ["local", ..] => Err("請用 tls/run-local.sh 執行".into()),
        ["probe"] => probe(&APIS.map(str::to_owned)),
        ["probe", ..] => probe(&args[1..]),
        _ => Err("用法見 src/bin/tls.rs 開頭".into()),
    }
}
