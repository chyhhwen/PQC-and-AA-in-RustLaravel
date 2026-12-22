//! 用 trade-system 真的匯出的檔案測稽核程式。fixtures 的私鑰是重複的 bytes，只給測試用。

use base64::prelude::{BASE64_STANDARD, Engine as _};
use pqc_bench::audit::{Algorithm, Keyring, Outcome, check, key_id, signed_text};
use pqc_bench::sig::{AwsEd25519, AwsMlDsa, P65, Sig};

const KEYS: &str = include_str!("fixtures/order-keys.txt");
/// 依序是 Ed25519、ML-DSA-65、混合各一筆，最後一筆沒有簽章。
const EXPORT: &str = include_str!("fixtures/orders.txt");
const ALL: [Algorithm; 3] = [Algorithm::Ed25519, Algorithm::MlDsa65, Algorithm::Hybrid];
const POST_QUANTUM: [Algorithm; 2] = [Algorithm::MlDsa65, Algorithm::Hybrid];

fn keys() -> Keyring {
    Keyring::parse(KEYS).unwrap()
}

fn one(line: &str, allowed: &[Algorithm]) -> Outcome {
    let mut outcomes = check(line, &keys(), allowed).unwrap();
    assert_eq!(outcomes.len(), 1);
    outcomes.remove(0).1
}

fn signed_lines() -> Vec<&'static str> {
    EXPORT.lines().take(3).collect()
}

#[test]
fn orders_from_trade_system_pass() {
    let outcomes = check(EXPORT, &keys(), &ALL).unwrap();
    assert_eq!(outcomes.len(), 4);
    assert!(outcomes[..3].iter().all(|(_, outcome)| *outcome == Outcome::Verified));
    assert!(matches!(outcomes[3].1, Outcome::Unverified(_)));
}

#[test]
fn changing_any_field_fails() {
    for line in signed_lines() {
        let (record, rest) = line.split_once('\t').unwrap();
        let fields: Vec<_> = record.split('|').collect();
        assert_eq!(fields.len(), 9);
        for index in 0..fields.len() {
            let mut fields: Vec<_> = fields.iter().map(|f| f.to_string()).collect();
            fields[index] = match fields[index].split_once('=').unwrap() {
                ("market", _) => "market=us".into(),
                ("side", _) => "side=sell".into(),
                (name, value) => {
                    // 改最後一個數字
                    let at = value.rfind(|c: char| c.is_ascii_digit()).unwrap();
                    let digit = if &value[at..=at] == "9" { "8" } else { "9" };
                    format!("{name}={}{digit}{}", &value[..at], &value[at + 1..])
                }
            };
            let changed = fields.join("|");
            assert_ne!(changed, record);
            assert!(
                matches!(one(&format!("{changed}\t{rest}"), &ALL), Outcome::Invalid(_)),
                "{changed}"
            );
        }
    }
}

#[test]
fn changing_the_signature_fails() {
    for line in signed_lines() {
        let (rest, signature) = line.rsplit_once('\t').unwrap();
        let signature = BASE64_STANDARD.decode(signature).unwrap();
        // 混合簽章的兩半都要改到
        for index in [0, 40, signature.len() / 2, signature.len() - 1] {
            let mut signature = signature.clone();
            signature[index] ^= 1;
            let line = format!("{rest}\t{}", BASE64_STANDARD.encode(signature));
            assert!(matches!(one(&line, &ALL), Outcome::Invalid(_)), "byte {index}");
        }
        for cut in [format!("{rest}\t"), format!("{rest}\t不是 base64")] {
            assert!(matches!(one(&cut, &ALL), Outcome::Invalid(_)));
        }
    }
}

#[test]
fn changing_the_algorithm_or_key_fails() {
    let lines: Vec<Vec<_>> = signed_lines().iter().map(|line| line.split('\t').collect()).collect();
    for (index, line) in lines.iter().enumerate() {
        let other = &lines[(index + 1) % lines.len()];
        for (algorithm, id) in [
            (other[1], line[2]),
            (line[1], other[2]),
            (other[1], other[2]),
            ("none", line[2]),
        ] {
            let line = [line[0], algorithm, id, line[3]].join("\t");
            assert!(matches!(one(&line, &ALL), Outcome::Invalid(_)), "{algorithm} {id}");
        }
        let unknown = [line[0], line[1], "0123456789abcdef", line[3]].join("\t");
        assert!(matches!(one(&unknown, &ALL), Outcome::Unverified(_)));
    }
}

/// 把混合簽章拆開，只留 Ed25519 那一半冒充單獨的簽章。
#[test]
fn half_of_a_hybrid_signature_is_worthless() {
    let hybrid: Vec<_> = signed_lines()[2].split('\t').collect();
    let signature = BASE64_STANDARD.decode(hybrid[3]).unwrap();
    let public = KEYS.lines().find(|line| line.contains(hybrid[2])).unwrap();
    let public = BASE64_STANDARD.decode(public.rsplit_once(' ').unwrap().1).unwrap();
    let id = key_id(&public[..32]);
    let keys = Keyring::parse(&format!("ed25519 {id} {}", BASE64_STANDARD.encode(&public[..32]))).unwrap();
    let line = [hybrid[0], "ed25519", &id, &BASE64_STANDARD.encode(&signature[..64])].join("\t");
    assert!(matches!(check(&line, &keys, &ALL).unwrap()[0].1, Outcome::Invalid(_)));
}

#[test]
fn algorithms_that_are_not_allowed_do_not_count() {
    let lines = signed_lines();
    assert!(matches!(one(lines[0], &POST_QUANTUM), Outcome::Unverified(_)));
    assert_eq!(one(lines[1], &POST_QUANTUM), Outcome::Verified);
    assert_eq!(one(lines[2], &POST_QUANTUM), Outcome::Verified);
}

/// 階段四的加簽：同一筆委託有兩個簽章。
#[test]
fn an_order_can_have_several_signatures() {
    fn sign<S: Sig>(name: &str, secret: &S::Secret, record: &str) -> (String, String) {
        let public = S::public_bytes(secret);
        let id = key_id(&public);
        let signature = S::sign(secret, signed_text(name, &id, record).as_bytes());
        (
            format!("{name} {id} {}", BASE64_STANDARD.encode(public)),
            format!("{record}\t{name}\t{id}\t{}", BASE64_STANDARD.encode(signature)),
        )
    }
    let record = EXPORT.lines().last().unwrap();
    let (old_key, old) = sign::<AwsEd25519>("ed25519", &AwsEd25519::keygen(), record);
    let (new_key, new) = sign::<AwsMlDsa<P65>>("ml-dsa-65", &AwsMlDsa::<P65>::keygen(), record);
    let keys = Keyring::parse(&format!("{old_key}\n{new_key}\n")).unwrap();
    let check = |export: String, allowed: &[Algorithm]| {
        let mut outcomes = check(&export, &keys, allowed).unwrap();
        assert_eq!(outcomes.len(), 1);
        outcomes.remove(0).1
    };

    assert_eq!(check(format!("{old}\n{new}"), &ALL), Outcome::Verified);
    assert_eq!(check(format!("{old}\n{new}"), &POST_QUANTUM), Outcome::Verified);
    // 新簽章是假的就不通過，不會因為舊簽章還在就放行
    let forged = format!(
        "{}\t{}",
        new.rsplit_once('\t').unwrap().0,
        BASE64_STANDARD.encode([0; 3309])
    );
    assert!(matches!(check(format!("{old}\n{forged}"), &ALL), Outcome::Invalid(_)));
}

#[test]
fn damaged_files_are_refused() {
    let key = KEYS.lines().next().unwrap();
    let (rest, public) = key.rsplit_once(' ').unwrap();
    let mut other = BASE64_STANDARD.decode(public).unwrap();
    other[0] ^= 1;
    for keys in [
        rest.to_owned(),
        format!("{rest} AAAA"),
        format!("{rest} {}", BASE64_STANDARD.encode(other)),
        key.replacen("ed25519", "rsa", 1),
    ] {
        assert!(Keyring::parse(&keys).is_err(), "{keys}");
    }
    assert!(check("order_id=1|x\ted25519", &keys(), &ALL).is_err());
    assert!(check("user_id=1", &keys(), &ALL).is_err());
}
