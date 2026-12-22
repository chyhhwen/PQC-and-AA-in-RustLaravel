//! 階段三：稽核者用的獨立驗章程式，全部通過才會回傳 0。
//!
//! 用法：audit <公鑰檔> <匯出檔> [--allow 演算法,…] [--from 委託編號]
//!
//! --allow 預設是 ml-dsa-65,ed25519-ml-dsa-65，只用 Ed25519 的簽章要自己加上去才接受。
//! --from 之前的委託可以沒有簽章，給開始簽章以前的舊資料用。

use std::process::ExitCode;
use std::time::Instant;
use std::{env, fs};

use pqc_bench::audit::{Algorithm, Keyring, Outcome, check};

const SHOWN: usize = 20;

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<bool, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [keys, export, options @ ..] = &args[..] else {
        return Err("用法：audit <公鑰檔> <匯出檔> [--allow 演算法,…] [--from 委託編號]".into());
    };
    let mut allowed = vec![Algorithm::MlDsa65, Algorithm::Hybrid];
    let mut from = 0;
    for option in options.chunks(2) {
        match option {
            [name, value] if name == "--allow" => {
                allowed = value
                    .split(',')
                    .map(|name| Algorithm::from_name(name).ok_or_else(|| format!("不認得的演算法：{name}")))
                    .collect::<Result<_, _>>()?;
            }
            [name, value] if name == "--from" => from = value.parse().map_err(|_| "--from 要是委託編號")?,
            _ => return Err(format!("不認得的選項：{}", option.join(" "))),
        }
    }

    let read = |path: &String| fs::read_to_string(path).map_err(|error| format!("讀不到 {path}：{error}"));
    let keys = Keyring::parse(&read(keys)?)?;
    let export = read(export)?;

    let start = Instant::now();
    let orders = check(&export, &keys, &allowed)?;
    let elapsed = start.elapsed();

    let count = |test: fn(&Outcome) -> bool| orders.iter().filter(|(_, outcome)| test(outcome)).count();
    let old = orders
        .iter()
        .filter(|(id, outcome)| *id < from && matches!(outcome, Outcome::Unverified(_)))
        .count();
    let (verified, invalid) = (
        count(|o| *o == Outcome::Verified),
        count(|o| matches!(o, Outcome::Invalid(_))),
    );
    let unverified = orders.len() - verified - invalid - old;
    println!(
        "委託 {} 筆：通過 {verified}，不通過 {invalid}，無法驗證 {unverified}，舊資料 {old}",
        orders.len()
    );
    println!("驗章花了 {:.0} 毫秒", elapsed.as_secs_f64() * 1000.0);

    let problems: Vec<_> = orders
        .iter()
        .filter_map(|(id, outcome)| match outcome {
            Outcome::Invalid(reason) => Some(format!("  委託 {id} 不通過：{reason}")),
            Outcome::Unverified(reason) if *id >= from => Some(format!("  委託 {id} 無法驗證：{reason}")),
            _ => None,
        })
        .collect();
    for problem in problems.iter().take(SHOWN) {
        println!("{problem}");
    }
    if problems.len() > SHOWN {
        println!("  另外還有 {} 筆", problems.len() - SHOWN);
    }
    // 空的匯出檔不能算通過
    Ok(problems.is_empty() && !orders.is_empty())
}
