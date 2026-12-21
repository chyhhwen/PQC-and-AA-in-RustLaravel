//! 金鑰交換的共同介面，照 TLS 1.3 的流程：客戶端 keygen，伺服器 encaps，客戶端 decaps。
//! X25519 的 encaps 是「產生臨時金鑰並計算共享秘密」，密文就是臨時公鑰。

use std::marker::PhantomData;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};
use ml_kem::{Decapsulate, Encapsulate, Kem as _, KeyExport, MlKem768, TryKeyInit};
use x25519_dalek::{PublicKey, ReusableSecret};

pub trait Kem {
    type Secret;

    fn keygen() -> (Self::Secret, Vec<u8>);
    /// 回傳（密文, 共享秘密）。
    fn encaps(public: &[u8]) -> (Vec<u8>, Vec<u8>);
    fn decaps(secret: &Self::Secret, ciphertext: &[u8]) -> Vec<u8>;
}

pub struct AwsX25519;

impl Kem for AwsX25519 {
    type Secret = PrivateKey;

    fn keygen() -> (Self::Secret, Vec<u8>) {
        let secret = PrivateKey::generate(&agreement::X25519).unwrap();
        let public = secret.compute_public_key().unwrap().as_ref().to_vec();
        (secret, public)
    }
    fn encaps(public: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (secret, ciphertext) = Self::keygen();
        let shared = Self::decaps(&secret, public);
        (ciphertext, shared)
    }
    fn decaps(secret: &Self::Secret, ciphertext: &[u8]) -> Vec<u8> {
        let peer = UnparsedPublicKey::new(&agreement::X25519, ciphertext);
        agreement::agree(secret, peer, (), |shared| Ok(shared.to_vec())).unwrap()
    }
}

pub struct AwsMlKem768;

impl Kem for AwsMlKem768 {
    type Secret = DecapsulationKey;

    fn keygen() -> (Self::Secret, Vec<u8>) {
        let secret = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let public = secret
            .encapsulation_key()
            .unwrap()
            .key_bytes()
            .unwrap()
            .as_ref()
            .to_vec();
        (secret, public)
    }
    fn encaps(public: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (ciphertext, shared) = EncapsulationKey::new(&ML_KEM_768, public)
            .unwrap()
            .encapsulate()
            .unwrap();
        (ciphertext.as_ref().to_vec(), shared.as_ref().to_vec())
    }
    fn decaps(secret: &Self::Secret, ciphertext: &[u8]) -> Vec<u8> {
        secret.decapsulate(ciphertext.into()).unwrap().as_ref().to_vec()
    }
}

pub struct RcX25519;

impl Kem for RcX25519 {
    type Secret = ReusableSecret;

    fn keygen() -> (Self::Secret, Vec<u8>) {
        let secret = ReusableSecret::random();
        let public = PublicKey::from(&secret).to_bytes().to_vec();
        (secret, public)
    }
    fn encaps(public: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (secret, ciphertext) = Self::keygen();
        let shared = Self::decaps(&secret, public);
        (ciphertext, shared)
    }
    fn decaps(secret: &Self::Secret, ciphertext: &[u8]) -> Vec<u8> {
        let shared = secret.diffie_hellman(&PublicKey::from(<[u8; 32]>::try_from(ciphertext).unwrap()));
        // aws-lc-rs 也會拒絕全零的共享秘密
        assert!(shared.was_contributory());
        shared.to_bytes().to_vec()
    }
}

pub struct RcMlKem768;

impl Kem for RcMlKem768 {
    type Secret = ml_kem::DecapsulationKey<MlKem768>;

    fn keygen() -> (Self::Secret, Vec<u8>) {
        let (secret, public) = MlKem768::generate_keypair();
        (secret, public.to_bytes().to_vec())
    }
    fn encaps(public: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let public = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(public).unwrap();
        let (ciphertext, shared) = public.encapsulate();
        (ciphertext.to_vec(), shared.to_vec())
    }
    fn decaps(secret: &Self::Secret, ciphertext: &[u8]) -> Vec<u8> {
        secret.decapsulate_slice(ciphertext).unwrap().to_vec()
    }
}

/// X25519MLKEM768：ML-KEM 在前、X25519 在後，公鑰、密文、共享秘密都直接串接。
pub struct X25519MlKem768<M, X>(PhantomData<(M, X)>);

const MLKEM_PUBLIC_LEN: usize = 1184;
const MLKEM_CIPHERTEXT_LEN: usize = 1088;

impl<M: Kem, X: Kem> Kem for X25519MlKem768<M, X> {
    type Secret = (M::Secret, X::Secret);

    fn keygen() -> (Self::Secret, Vec<u8>) {
        let (m, x) = (M::keygen(), X::keygen());
        ((m.0, x.0), [m.1, x.1].concat())
    }
    fn encaps(public: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (m, x) = public.split_at(MLKEM_PUBLIC_LEN);
        let (m, x) = (M::encaps(m), X::encaps(x));
        ([m.0, x.0].concat(), [m.1, x.1].concat())
    }
    fn decaps(secret: &Self::Secret, ciphertext: &[u8]) -> Vec<u8> {
        let (m, x) = ciphertext.split_at(MLKEM_CIPHERTEXT_LEN);
        [M::decaps(&secret.0, m), X::decaps(&secret.1, x)].concat()
    }
}

pub type AwsHybrid = X25519MlKem768<AwsMlKem768, AwsX25519>;
pub type RcHybrid = X25519MlKem768<RcMlKem768, RcX25519>;
