//! 階段三：對 trade-system 的下單 API 送真的 HTTP 請求，量端到端延遲。由 orders/run.sh 呼叫。
//!
//! 用法：orders <輸出檔> <每組筆數> <名稱=埠>...
//!
//! 每個伺服器用自己的資料庫，只差簽章設定。下單限制每人每分鐘 30 筆，所以先註冊一批使用者輪流下單。

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Instant;
use std::{env, fs};

use pqc_bench::measure::{cpu_name, percentile, pin};

type Error = Box<dyn std::error::Error>;

const ROUNDS: usize = 10;
const ORDERS_PER_USER: usize = 30;

struct Server {
    name: String,
    port: u16,
    stream: BufReader<TcpStream>,
    users: Vec<BTreeMap<String, String>>,
}

impl Server {
    fn connect(spec: &str) -> Result<Self, Error> {
        let (name, port) = spec.split_once('=').ok_or("伺服器要寫成 名稱=埠")?;
        let port = port.parse()?;
        let stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_nodelay(true)?;
        Ok(Self {
            name: name.to_owned(),
            port,
            stream: BufReader::new(stream),
            users: Vec::new(),
        })
    }

    /// 送出表單，回傳（奈秒, 轉址位置）。回應的 cookie 會存回這個使用者。
    fn post(&mut self, path: &str, user: usize, form: &str) -> Result<(u64, String), Error> {
        let cookies: Vec<_> = self.users[user].iter().map(|(k, v)| format!("{k}={v}")).collect();
        let cookies = if cookies.is_empty() {
            String::new()
        } else {
            format!("Cookie: {}\r\n", cookies.join("; "))
        };
        // 註冊限制每個 IP 的次數；網站相信本機的代理，所以每人給一個 IP
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-For: 10.0.{}.{}\r\n{cookies}\r\n{form}",
            self.port,
            form.len(),
            user / 250,
            user % 250 + 1,
        );

        let start = Instant::now();
        self.stream.get_mut().write_all(request.as_bytes())?;
        let mut line = String::new();
        self.stream.read_line(&mut line)?;
        let status = line.split(' ').nth(1).unwrap_or_default().to_owned();
        let (mut length, mut location, mut set) = (0, String::new(), Vec::new());
        loop {
            line.clear();
            self.stream.read_line(&mut line)?;
            let Some((name, value)) = line.trim_end().split_once(": ") else {
                break;
            };
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.parse()?,
                "transfer-encoding" => return Err(format!("沒想到 {path} 會分段回應").into()),
                "location" => location = value.to_owned(),
                "set-cookie" => set.push(value.split(';').next().unwrap_or_default().to_owned()),
                _ => {}
            }
        }
        let mut body = vec![0; length];
        self.stream.read_exact(&mut body)?;
        let nanos = start.elapsed().as_nanos() as u64;

        if !matches!(status.as_str(), "302" | "303") {
            return Err(format!("{} 的 {path} 回應 {status}", self.name).into());
        }
        for cookie in set {
            if let Some((name, value)) = cookie.split_once('=') {
                self.users[user].insert(name.to_owned(), value.to_owned());
            }
        }
        Ok((nanos, location))
    }

    fn register(&mut self) -> Result<(), Error> {
        let user = self.users.len();
        self.users.push(BTreeMap::new());
        let form = format!(
            "name=bench&email=bench{user}%40example.com&password=bench-password&password_confirmation=bench-password"
        );
        let (_, location) = self.post("/register", user, &form)?;
        if !location.ends_with("/dashboard") {
            return Err(format!("註冊失敗，被轉到 {location}").into());
        }
        Ok(())
    }

    fn order(&mut self, user: usize) -> Result<u64, Error> {
        let (nanos, location) = self.post("/orders", user, "stock_id=1&side=buy&price=100.00&quantity=1")?;
        if !location.ends_with("/orders") {
            return Err(format!("下單失敗，被轉到 {location}").into());
        }
        Ok(nanos)
    }
}

fn main() -> Result<(), Error> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [out, orders, servers @ ..] = &args[..] else {
        return Err("請用 orders/run.sh 執行".into());
    };
    let samples = orders.parse::<usize>()? / ROUNDS;
    let total = samples * ROUNDS;
    let mut servers = servers
        .iter()
        .map(|s| Server::connect(s))
        .collect::<Result<Vec<_>, _>>()?;
    let pinned = pin();

    for server in &mut servers {
        for _ in 0..total.div_ceil(ORDERS_PER_USER) {
            server.register()?;
        }
        eprintln!("{} 註冊了 {} 人", server.name, server.users.len());
    }

    let mut all = vec![Vec::with_capacity(total); servers.len()];
    let mut medians = vec![Vec::new(); servers.len()];
    for round in 0..ROUNDS {
        for k in 0..servers.len() {
            // 每輪換起始位置，避免固定順序造成的偏差
            let index = (k + round) % servers.len();
            let mut times = (0..samples)
                .map(|i| servers[index].order((round * samples + i) / ORDERS_PER_USER))
                .collect::<Result<Vec<_>, _>>()?;
            all[index].extend(&times);
            times.sort_unstable();
            medians[index].push(percentile(&times, 0.5));
        }
        eprintln!("第 {}/{ROUNDS} 輪完成", round + 1);
    }

    let mut report = format!(
        "# 階段三：委託單簽章的成本\n\n由 `orders/run.sh` 產生，請勿手改。\n\n\
         - CPU：{}\n- 平台：{}-{}\n- 樣本：每組 {ROUNDS} 輪 × {samples} 筆，固定核心：{}\n\n\
         ## 下單 API 端到端延遲（毫秒）\n\n\
         從送出請求到收完回應，包含登入檢查、次數限制、交易與寫入磁碟。\n\
         「最安靜輪」是各輪中位數的最小值，比較時看這欄；輪間變異超過 10% 時 p95、p99 不可靠。\n\n\
         | 簽章 | 最安靜輪 | 中位數 | p95 | p99 | 輪間變異 |\n|---|--:|--:|--:|--:|--:|\n",
        cpu_name(),
        env::consts::ARCH,
        env::consts::OS,
        if pinned { "是" } else { "否" },
    );
    for (index, server) in servers.iter().enumerate() {
        let times = &mut all[index];
        times.sort_unstable();
        let [m, p95, p99] = [0.5, 0.95, 0.99].map(|p| percentile(times, p) / 1000.0);
        let (low, high) = medians[index]
            .iter()
            .fold((f64::MAX, 0f64), |(l, h), &v| (l.min(v / 1000.0), h.max(v / 1000.0)));
        writeln!(
            report,
            "| {} | {low:.2} | {m:.2} | {p95:.2} | {p99:.2} | {:.1}% |",
            server.name,
            (high - low) / m * 100.0
        )?;
    }
    fs::write(out, report)?;
    Ok(())
}
