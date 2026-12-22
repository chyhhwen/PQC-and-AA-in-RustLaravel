//! 只憑公鑰驗證 trade-system 匯出的委託紀錄。不連資料庫，也不需要任何私鑰。
//!
//! 公鑰檔每行一把：`演算法 金鑰編號 base64 公鑰`。
//! 匯出檔每行一個簽章，用 tab 隔開：`紀錄 演算法 金鑰編號 base64 簽章`，沒有簽章的委託只有紀錄。
//!
//! 簽章的內容是 `v1.order.{演算法}.{金鑰編號}.{紀錄}`，所以改動任何一欄都會失敗。
//! 這裡用 RustCrypto，trade-system 用 aws-lc-rs，兩邊互相檢查。

use std::collections::HashMap;

use base64::prelude::{BASE64_STANDARD, Engine as _};
use ml_dsa::MlDsa65;
use sha2::{Digest, Sha256};

use crate::sig::{RcEd25519, RcHybrid, RcMlDsa, Sig};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Algorithm {
    Ed25519,
    MlDsa65,
    Hybrid,
}

impl Algorithm {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ed25519" => Some(Self::Ed25519),
            "ml-dsa-65" => Some(Self::MlDsa65),
            "ed25519-ml-dsa-65" => Some(Self::Hybrid),
            _ => None,
        }
    }

    fn public_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1952,
            Self::Hybrid => 32 + 1952,
        }
    }
}

enum Public {
    Ed25519(<RcEd25519 as Sig>::Public),
    MlDsa65(Box<<RcMlDsa<MlDsa65> as Sig>::Public>),
    Hybrid(Box<<RcHybrid as Sig>::Public>),
}

struct Key {
    algorithm: Algorithm,
    public: Public,
}

impl Key {
    fn verify(&self, text: &[u8], signature: &[u8]) -> bool {
        match &self.public {
            Public::Ed25519(key) => RcEd25519::verify(key, text, signature),
            Public::MlDsa65(key) => RcMlDsa::<MlDsa65>::verify(key, text, signature),
            Public::Hybrid(key) => RcHybrid::verify(key, text, signature),
        }
    }
}

/// 稽核者信任的公鑰，以金鑰編號查詢。每把金鑰只對應一種演算法。
pub struct Keyring(HashMap<String, Key>);

impl Keyring {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut keys = HashMap::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let [name, id, public] = line.split_whitespace().collect::<Vec<_>>()[..] else {
                return Err("公鑰檔每行要有三欄：演算法 金鑰編號 公鑰".into());
            };
            let algorithm = Algorithm::from_name(name).ok_or_else(|| format!("不認得的演算法：{name}"))?;
            let public = BASE64_STANDARD
                .decode(public)
                .ok()
                .filter(|public| public.len() == algorithm.public_len())
                .ok_or_else(|| format!("金鑰 {id} 的公鑰不完整"))?;
            if key_id(&public) != id {
                return Err(format!("金鑰 {id} 的編號和公鑰對不起來"));
            }
            let public = match algorithm {
                Algorithm::Ed25519 => Public::Ed25519(RcEd25519::load_public(&public)),
                Algorithm::MlDsa65 => Public::MlDsa65(Box::new(RcMlDsa::<MlDsa65>::load_public(&public))),
                Algorithm::Hybrid => Public::Hybrid(Box::new(RcHybrid::load_public(&public))),
            };
            keys.insert(id.to_owned(), Key { algorithm, public });
        }
        Ok(Self(keys))
    }
}

/// 公鑰 SHA-256 的前 8 bytes。編號由公鑰算出來，不能把別把公鑰冒充成同一個編號。
pub fn key_id(public: &[u8]) -> String {
    Sha256::digest(public)
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn signed_text(algorithm: &str, key_id: &str, record: &str) -> String {
    format!("v1.order.{algorithm}.{key_id}.{record}")
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Verified,
    /// 有簽章驗不過：內容被改過，或簽章是假的。
    Invalid(String),
    /// 沒有任何可以採信的簽章。
    Unverified(String),
}

/// 逐筆回傳（委託編號, 結果）。`allowed` 以外的演算法一律不採信，但不算錯。
pub fn check(export: &str, keys: &Keyring, allowed: &[Algorithm]) -> Result<Vec<(i64, Outcome)>, String> {
    let mut orders: Vec<(&str, Vec<[&str; 3]>)> = Vec::new();
    for (number, line) in export.lines().enumerate() {
        let (record, signature) = match line.split('\t').collect::<Vec<_>>()[..] {
            [record] => (record, None),
            [record, algorithm, id, signature] => (record, Some([algorithm, id, signature])),
            _ => return Err(format!("第 {} 行的欄位數不對", number + 1)),
        };
        // 同一筆委託的簽章排在一起
        if orders.last().is_none_or(|(last, _)| *last != record) {
            orders.push((record, Vec::new()));
        }
        orders.last_mut().unwrap().1.extend(signature);
    }

    orders
        .iter()
        .map(|(record, signatures)| {
            let id = record
                .strip_prefix("order_id=")
                .and_then(|rest| rest.split('|').next()?.parse().ok())
                .ok_or_else(|| format!("紀錄沒有委託編號：{record}"))?;
            Ok((id, check_order(record, signatures, keys, allowed)))
        })
        .collect()
}

fn check_order(record: &str, signatures: &[[&str; 3]], keys: &Keyring, allowed: &[Algorithm]) -> Outcome {
    let mut verified = false;
    let mut skipped = Vec::new();
    for [name, id, signature] in signatures {
        let Some(key) = keys.0.get(*id) else {
            skipped.push(format!("沒有金鑰 {id} 的公鑰"));
            continue;
        };
        // 演算法由稽核者手上的公鑰決定，不聽匯出檔的
        if Algorithm::from_name(name) != Some(key.algorithm) {
            return Outcome::Invalid(format!("金鑰 {id} 不是 {name} 的金鑰"));
        }
        if !allowed.contains(&key.algorithm) {
            skipped.push(format!("不接受 {name}"));
            continue;
        }
        let text = signed_text(name, id, record);
        let valid = BASE64_STANDARD
            .decode(signature)
            .is_ok_and(|signature| key.verify(text.as_bytes(), &signature));
        if !valid {
            return Outcome::Invalid(format!("{name} 簽章驗不過（金鑰 {id}）"));
        }
        verified = true;
    }
    if verified {
        Outcome::Verified
    } else if skipped.is_empty() {
        Outcome::Unverified("沒有簽章".into())
    } else {
        Outcome::Unverified(skipped.join("、"))
    }
}
