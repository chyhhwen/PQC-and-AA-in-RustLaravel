//! 用法：pqc-bench [輪數] [每輪樣本數] [輸出資料夾]
//! 產生 latency.csv（每輪一列）與 report.md（彙整表格），預設放在 results/<作業系統>。

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Instant;
use std::{env, fs, path::Path};

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use pqc_bench::kem::{self, Kem};
use pqc_bench::sig::{self, AwsMlDsa, P44, P65, P87, RcMlDsa, Sig};

const POOL: usize = 64;

/// aws-lc-sys 0.48.0 的 ML-KEM、ML-DSA、Curve25519 組合語言只在 Linux、macOS 等 Unix 平台啟用。
const PLATFORM_NOTE: &str = if cfg!(windows) {
    "。**aws-lc-rs 在 Windows 不使用 ML-KEM、ML-DSA、Curve25519 的組合語言，只跑 C 版本，結果不能代表 Linux**"
} else {
    ""
};
const AWS: &str = "aws-lc-rs";
const RC: &str = "RustCrypto";

struct Case {
    algorithm: &'static str,
    library: &'static str,
    operation: &'static str,
    run: Box<dyn FnMut(usize)>,
}

/// 仿照一筆委託單的正規化內容，每次換編號，讓 ML-DSA 的重試次數有代表性。
fn message(i: usize) -> Vec<u8> {
    format!(
        "v1|order_id={i:010}|user_id=0000000001|stock_id=0000000520|side=buy|price=1000.00|quantity=0000000010|\
         trade_date=2026-12-22|created_at=2026-12-21T20:30:00+08:00"
    )
    .into_bytes()
}

fn sig_cases<S: Sig + 'static>(cases: &mut Vec<Case>, algorithm: &'static str, library: &'static str) {
    let mut add = |operation, run: Box<dyn FnMut(usize)>| {
        cases.push(Case {
            algorithm,
            library,
            operation,
            run,
        })
    };

    let secret = S::keygen();
    let public = S::public_bytes(&secret);
    let loaded = S::load_public(&public);
    let messages: Vec<_> = (0..POOL).map(message).collect();
    let signed: Vec<_> = messages.iter().map(|m| (m.clone(), S::sign(&secret, m))).collect();
    let signed2 = signed.clone();

    add(
        "產生金鑰",
        Box::new(|_| {
            let secret = S::keygen();
            black_box(S::public_bytes(&secret));
        }),
    );
    add(
        "簽章",
        Box::new(move |i| {
            black_box(S::sign(&secret, black_box(&messages[i % POOL])));
        }),
    );
    add(
        "驗章（含解析公鑰）",
        Box::new(move |i| {
            let (m, s) = &signed[i % POOL];
            assert!(S::verify(&S::load_public(black_box(&public)), m, s));
        }),
    );
    add(
        "驗章（公鑰已載入）",
        Box::new(move |i| {
            let (m, s) = &signed2[i % POOL];
            assert!(S::verify(black_box(&loaded), m, s));
        }),
    );
}

fn kem_cases<K: Kem + 'static>(cases: &mut Vec<Case>, algorithm: &'static str, library: &'static str) {
    let mut add = |operation, run: Box<dyn FnMut(usize)>| {
        cases.push(Case {
            algorithm,
            library,
            operation,
            run,
        })
    };

    let (secret, public) = K::keygen();
    let ciphertexts: Vec<_> = (0..POOL).map(|_| K::encaps(&public).0).collect();

    add(
        "產生金鑰",
        Box::new(|_| {
            black_box(K::keygen());
        }),
    );
    add(
        "封裝",
        Box::new(move |_| {
            black_box(K::encaps(black_box(&public)));
        }),
    );
    add(
        "解封裝",
        Box::new(move |i| {
            black_box(K::decaps(&secret, black_box(&ciphertexts[i % POOL])));
        }),
    );
}

/// 每輪重建一次，金鑰與簽章都是新的。
fn cases() -> Vec<Case> {
    let c = &mut Vec::new();
    sig_cases::<sig::AwsEd25519>(c, "Ed25519", AWS);
    sig_cases::<sig::RcEd25519>(c, "Ed25519", RC);
    sig_cases::<AwsMlDsa<P44>>(c, "ML-DSA-44", AWS);
    sig_cases::<RcMlDsa<MlDsa44>>(c, "ML-DSA-44", RC);
    sig_cases::<AwsMlDsa<P65>>(c, "ML-DSA-65", AWS);
    sig_cases::<RcMlDsa<MlDsa65>>(c, "ML-DSA-65", RC);
    sig_cases::<AwsMlDsa<P87>>(c, "ML-DSA-87", AWS);
    sig_cases::<RcMlDsa<MlDsa87>>(c, "ML-DSA-87", RC);
    sig_cases::<sig::AwsHybrid>(c, "Ed25519+ML-DSA-65", AWS);
    sig_cases::<sig::RcHybrid>(c, "Ed25519+ML-DSA-65", RC);
    kem_cases::<kem::AwsX25519>(c, "X25519", AWS);
    kem_cases::<kem::RcX25519>(c, "X25519", RC);
    kem_cases::<kem::AwsMlKem768>(c, "ML-KEM-768", AWS);
    kem_cases::<kem::RcMlKem768>(c, "ML-KEM-768", RC);
    kem_cases::<kem::AwsHybrid>(c, "X25519MLKEM768", AWS);
    kem_cases::<kem::RcHybrid>(c, "X25519MLKEM768", RC);
    std::mem::take(c)
}

fn percentile(sorted: &[u64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize] as f64 / 1000.0
}

fn sizes() -> String {
    fn row<S: Sig>(name: &str, secret_len: impl Fn(&S::Secret) -> usize) -> String {
        let secret = S::keygen();
        let (public, signature) = (S::public_bytes(&secret).len(), S::sign(&secret, b"order").len());
        format!("| {name} | {public} | {} | {signature} |\n", secret_len(&secret))
    }
    fn kem_row<K: Kem>(name: &str, secret_len: usize) -> String {
        let public = K::keygen().1;
        let ciphertext = K::encaps(&public).0.len();
        format!("| {name} | {} | {secret_len} | {ciphertext} |\n", public.len())
    }
    let mlkem_secret = aws_lc_rs::kem::DecapsulationKey::generate(&aws_lc_rs::kem::ML_KEM_768).unwrap();
    let mlkem_secret = mlkem_secret.key_bytes().unwrap().as_ref().len();

    [
        "| 演算法 | 公鑰 | 私鑰（展開） | 簽章／密文 |\n|---|--:|--:|--:|\n".to_owned(),
        row::<sig::AwsEd25519>("Ed25519", |_| 32),
        row::<AwsMlDsa<P44>>("ML-DSA-44", AwsMlDsa::<P44>::expanded_secret_len),
        row::<AwsMlDsa<P65>>("ML-DSA-65", AwsMlDsa::<P65>::expanded_secret_len),
        row::<AwsMlDsa<P87>>("ML-DSA-87", AwsMlDsa::<P87>::expanded_secret_len),
        row::<sig::AwsHybrid>("Ed25519+ML-DSA-65", |s| 32 + AwsMlDsa::<P65>::expanded_secret_len(&s.1)),
        kem_row::<kem::AwsX25519>("X25519", 32),
        kem_row::<kem::AwsMlKem768>("ML-KEM-768", mlkem_secret),
        kem_row::<kem::AwsHybrid>("X25519MLKEM768", 32 + mlkem_secret),
    ]
    .concat()
}

/// 固定在一個邏輯核心並提高優先權，減少排程干擾。
#[cfg(windows)]
fn pin() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThread() -> isize;
        fn GetCurrentProcess() -> isize;
        fn SetThreadAffinityMask(thread: isize, mask: usize) -> usize;
        fn SetPriorityClass(process: isize, class: u32) -> i32;
    }
    const HIGH_PRIORITY_CLASS: u32 = 0x80;
    // SAFETY: 兩個 handle 都是永遠有效的虛擬 handle，其他參數都是純數值。
    unsafe {
        SetThreadAffinityMask(GetCurrentThread(), 1 << 4) != 0
            && SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS) != 0
    }
}

/// 固定在目前的邏輯核心；要指定核心就用 `taskset -c N` 執行。優先權要 root 才能提高，所以不動。
#[cfg(target_os = "linux")]
fn pin() -> bool {
    unsafe extern "C" {
        fn sched_getcpu() -> i32;
        fn sched_setaffinity(pid: i32, size: usize, mask: *const u64) -> i32;
    }
    let mut mask = [0u64; 16];
    // SAFETY: 沒有參數，只回傳核心編號，失敗時是 -1。
    let Ok(cpu) = usize::try_from(unsafe { sched_getcpu() }) else {
        return false;
    };
    let Some(word) = mask.get_mut(cpu / 64) else {
        return false;
    };
    *word = 1 << (cpu % 64);
    // SAFETY: mask 在呼叫期間有效，size 就是它的 bytes 數；pid 0 代表目前的執行緒。
    unsafe { sched_setaffinity(0, size_of_val(&mask), mask.as_ptr()) == 0 }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn pin() -> bool {
    false
}

fn cpu_name() -> String {
    if let Ok(name) = env::var("PROCESSOR_IDENTIFIER") {
        return name;
    }
    fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|info| {
            let line = info.lines().find(|l| l.starts_with("model name"))?;
            Some(line.split_once(':')?.1.trim().to_owned())
        })
        .unwrap_or_else(|| "未知".to_owned())
}

fn versions() -> String {
    let lock = include_str!("../Cargo.lock").replace('\r', "");
    [
        "aws-lc-rs",
        "aws-lc-sys",
        "ml-dsa",
        "ml-kem",
        "ed25519-dalek",
        "x25519-dalek",
    ]
    .map(|name| {
        let entry = lock.split(&format!("name = \"{name}\"\nversion = \"")).nth(1).unwrap();
        format!("{name} {}", entry.split('"').next().unwrap())
    })
    .join("、")
}

fn main() {
    const { assert!(!cfg!(debug_assertions), "請用 cargo run --release") };
    let mut args = env::args().skip(1);
    let rounds: usize = args.next().map_or(10, |a| a.parse().unwrap());
    let samples: usize = args.next().map_or(500, |a| a.parse().unwrap());
    let out = args.next().unwrap_or_else(|| format!("results/{}", env::consts::OS));
    let pinned = pin();

    let count = cases().len();
    let mut all: Vec<Vec<u64>> = vec![Vec::with_capacity(rounds * samples); count];
    let mut medians: Vec<Vec<f64>> = vec![Vec::new(); count];
    let mut csv = "round,algorithm,library,operation,samples,median_us,p95_us,p99_us\n".to_owned();

    for round in 0..rounds {
        let mut cases = cases();
        for k in 0..count {
            // 每輪換起始位置，避免固定順序造成的偏差
            let index = (k + round * count / rounds) % count;
            let case = &mut cases[index];
            for i in 0..samples / 10 {
                (case.run)(i);
            }
            let mut times: Vec<u64> = (0..samples)
                .map(|i| {
                    let start = Instant::now();
                    (case.run)(i);
                    start.elapsed().as_nanos() as u64
                })
                .collect();
            all[index].extend(&times);
            times.sort_unstable();
            let [m, p95, p99] = [0.5, 0.95, 0.99].map(|p| percentile(&times, p));
            medians[index].push(m);
            let Case {
                algorithm,
                library,
                operation,
                ..
            } = case;
            writeln!(
                csv,
                "{},{algorithm},{library},{operation},{samples},{m:.1},{p95:.1},{p99:.1}",
                round + 1
            )
            .unwrap();
        }
        eprintln!("第 {}/{rounds} 輪完成", round + 1);
    }

    let mut report = format!(
        "# 階段一量測結果\n\n由 `pqc-bench` 產生，請勿手改。\n\n\
         - 版本：{}\n- CPU：{}\n- 平台：{}-{}{}\n- 樣本：{rounds} 輪 × {samples} 次，固定核心：{}\n\
         - 訊息長度：{} bytes\n\n## 延遲（µs）\n\n\
         「最安靜輪」是各輪中位數的最小值，最不受背景程式影響，比較實作時看這欄。\n\
         例外是 ML-DSA 簽章：它會隨機重試，取最小值會低估，要看中位數。\n\
         輪間變異是各輪中位數的（最大 − 最小）÷ 整體中位數，超過 10% 代表量測時機器不夠安靜，\n\
         中位數、p95、p99 會偏高。\n\n\
         | 演算法 | 操作 | 實作 | 最安靜輪 | 中位數 | p95 | p99 | 輪間變異 |\n|---|---|---|--:|--:|--:|--:|--:|\n",
        versions(),
        cpu_name(),
        env::consts::ARCH,
        env::consts::OS,
        PLATFORM_NOTE,
        if pinned { "是" } else { "否" },
        message(0).len(),
    );
    let info = cases();
    for (index, times) in all.iter_mut().enumerate() {
        times.sort_unstable();
        let [m, p95, p99] = [0.5, 0.95, 0.99].map(|p| percentile(times, p));
        let (low, high) = medians[index]
            .iter()
            .fold((f64::MAX, 0f64), |(l, h), &v| (l.min(v), h.max(v)));
        let Case {
            algorithm,
            library,
            operation,
            ..
        } = &info[index];
        writeln!(
            report,
            "| {algorithm} | {operation} | {library} | {low:.1} | {m:.1} | {p95:.1} | {p99:.1} | {:.1}% |",
            (high - low) / m * 100.0
        )
        .unwrap();
    }
    write!(report, "\n## 大小（bytes）\n\n{}", sizes()).unwrap();

    let out = Path::new(&out);
    fs::create_dir_all(out).unwrap();
    fs::write(out.join("latency.csv"), csv).unwrap();
    fs::write(out.join("report.md"), &report).unwrap();
    println!("{report}");
}
