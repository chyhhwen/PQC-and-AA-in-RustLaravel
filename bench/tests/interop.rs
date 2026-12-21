//! 兩套實作互相驗證，確認量到的是同一個演算法；並確認竄改後一定失敗。

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use pqc_bench::kem::{self, Kem};
use pqc_bench::sig::{self, AwsMlDsa, P44, P65, P87, RcMlDsa, Sig};

fn signs_for<A: Sig, B: Sig>(public_len: usize, signature_len: usize) {
    let secret = A::keygen();
    let public = A::public_bytes(&secret);
    let mut signature = A::sign(&secret, b"order");
    assert_eq!((public.len(), signature.len()), (public_len, signature_len));

    let loaded = B::load_public(&public);
    assert!(B::verify(&loaded, b"order", &signature));
    assert!(!B::verify(&loaded, b"0rder", &signature));
    assert!(!B::verify(
        &B::load_public(&B::public_bytes(&B::keygen())),
        b"order",
        &signature
    ));

    // 頭尾各改一個 bit，混合簽章的兩半都會測到
    for i in [0, signature_len - 1] {
        signature[i] ^= 1;
        assert!(!B::verify(&loaded, b"order", &signature), "byte {i}");
        signature[i] ^= 1;
    }
    assert!(!B::verify(&loaded, b"order", &signature[1..]));
}

fn both_ways<A: Sig, B: Sig>(public_len: usize, signature_len: usize) {
    signs_for::<A, B>(public_len, signature_len);
    signs_for::<B, A>(public_len, signature_len);
}

#[test]
fn ed25519() {
    both_ways::<sig::AwsEd25519, sig::RcEd25519>(32, 64);
}

#[test]
fn ml_dsa() {
    both_ways::<AwsMlDsa<P44>, RcMlDsa<MlDsa44>>(1312, 2420);
    both_ways::<AwsMlDsa<P65>, RcMlDsa<MlDsa65>>(1952, 3309);
    both_ways::<AwsMlDsa<P87>, RcMlDsa<MlDsa87>>(2592, 4627);
}

#[test]
fn ml_dsa_signing_is_randomized_in_both() {
    fn differs<S: Sig>() -> bool {
        let secret = S::keygen();
        S::sign(&secret, b"order") != S::sign(&secret, b"order")
    }
    assert!(differs::<AwsMlDsa<P65>>());
    assert!(differs::<RcMlDsa<MlDsa65>>());
}

#[test]
fn hybrid_signature() {
    both_ways::<sig::AwsHybrid, sig::RcHybrid>(32 + 1952, 64 + 3309);
}

fn agrees<A: Kem, B: Kem>(public_len: usize, ciphertext_len: usize) {
    let (secret, public) = A::keygen();
    let (mut ciphertext, shared) = B::encaps(&public);
    assert_eq!((public.len(), ciphertext.len()), (public_len, ciphertext_len));
    assert_eq!(A::decaps(&secret, &ciphertext), shared);

    ciphertext[0] ^= 1;
    assert_ne!(A::decaps(&secret, &ciphertext), shared);
}

#[test]
fn key_exchange() {
    agrees::<kem::AwsX25519, kem::RcX25519>(32, 32);
    agrees::<kem::RcX25519, kem::AwsX25519>(32, 32);
    agrees::<kem::AwsMlKem768, kem::RcMlKem768>(1184, 1088);
    agrees::<kem::RcMlKem768, kem::AwsMlKem768>(1184, 1088);
    agrees::<kem::AwsHybrid, kem::RcHybrid>(1216, 1120);
    agrees::<kem::RcHybrid, kem::AwsHybrid>(1216, 1120);
}
