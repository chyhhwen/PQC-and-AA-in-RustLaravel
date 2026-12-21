//! 簽章演算法的共同介面。訊息、公鑰、簽章一律是 bytes，讓兩套實作可以互相驗證。

use std::marker::PhantomData;

use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{
    self as aws, Ed25519KeyPair, KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm,
    PqdsaVerificationAlgorithm,
};
use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedVerifyingKey, KeyExport, Keypair, MlDsaParams, Signature, SigningKey, VerifyingKey};

use crate::rng;

pub trait Sig {
    type Secret;
    type Public;

    fn keygen() -> Self::Secret;
    fn public_bytes(secret: &Self::Secret) -> Vec<u8>;
    /// ML-DSA 兩套實作都用 FIPS 204 預設的隨機化（hedged）簽章，context 為空。
    fn sign(secret: &Self::Secret, message: &[u8]) -> Vec<u8>;
    fn load_public(bytes: &[u8]) -> Self::Public;
    fn verify(public: &Self::Public, message: &[u8], signature: &[u8]) -> bool;
}

pub struct AwsEd25519;

impl Sig for AwsEd25519 {
    type Secret = Ed25519KeyPair;
    type Public = ParsedPublicKey;

    fn keygen() -> Self::Secret {
        Ed25519KeyPair::generate().unwrap()
    }
    fn public_bytes(secret: &Self::Secret) -> Vec<u8> {
        secret.public_key().as_ref().to_vec()
    }
    fn sign(secret: &Self::Secret, message: &[u8]) -> Vec<u8> {
        secret.sign(message).as_ref().to_vec()
    }
    fn load_public(bytes: &[u8]) -> Self::Public {
        ParsedPublicKey::new(&aws::ED25519, bytes).unwrap()
    }
    fn verify(public: &Self::Public, message: &[u8], signature: &[u8]) -> bool {
        public.verify_sig(message, signature).is_ok()
    }
}

pub trait AwsParams {
    const SIGNING: &'static PqdsaSigningAlgorithm;
    const VERIFYING: &'static PqdsaVerificationAlgorithm;
}

macro_rules! aws_params {
    ($name:ident, $signing:ident, $verifying:ident) => {
        pub struct $name;
        impl AwsParams for $name {
            const SIGNING: &'static PqdsaSigningAlgorithm = &aws::$signing;
            const VERIFYING: &'static PqdsaVerificationAlgorithm = &aws::$verifying;
        }
    };
}

aws_params!(P44, ML_DSA_44_SIGNING, ML_DSA_44);
aws_params!(P65, ML_DSA_65_SIGNING, ML_DSA_65);
aws_params!(P87, ML_DSA_87_SIGNING, ML_DSA_87);

pub struct AwsMlDsa<P>(PhantomData<P>);

impl<P: AwsParams> AwsMlDsa<P> {
    pub fn expanded_secret_len(secret: &PqdsaKeyPair) -> usize {
        secret.private_key().as_raw_bytes().unwrap().as_ref().len()
    }
}

impl<P: AwsParams> Sig for AwsMlDsa<P> {
    type Secret = PqdsaKeyPair;
    type Public = ParsedPublicKey;

    fn keygen() -> Self::Secret {
        PqdsaKeyPair::generate(P::SIGNING).unwrap()
    }
    fn public_bytes(secret: &Self::Secret) -> Vec<u8> {
        secret.public_key().as_ref().to_vec()
    }
    fn sign(secret: &Self::Secret, message: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; P::SIGNING.signature_len()];
        let len = secret.sign(message, &mut signature).unwrap();
        signature.truncate(len);
        signature
    }
    fn load_public(bytes: &[u8]) -> Self::Public {
        ParsedPublicKey::new(P::VERIFYING, bytes).unwrap()
    }
    fn verify(public: &Self::Public, message: &[u8], signature: &[u8]) -> bool {
        public.verify_sig(message, signature).is_ok()
    }
}

pub struct RcEd25519;

impl Sig for RcEd25519 {
    type Secret = ed25519_dalek::SigningKey;
    type Public = ed25519_dalek::VerifyingKey;

    fn keygen() -> Self::Secret {
        ed25519_dalek::SigningKey::generate(&mut rng())
    }
    fn public_bytes(secret: &Self::Secret) -> Vec<u8> {
        secret.verifying_key().to_bytes().to_vec()
    }
    fn sign(secret: &Self::Secret, message: &[u8]) -> Vec<u8> {
        secret.sign(message).to_bytes().to_vec()
    }
    fn load_public(bytes: &[u8]) -> Self::Public {
        ed25519_dalek::VerifyingKey::from_bytes(bytes.try_into().unwrap()).unwrap()
    }
    fn verify(public: &Self::Public, message: &[u8], signature: &[u8]) -> bool {
        ed25519_dalek::Signature::from_slice(signature).is_ok_and(|s| public.verify_strict(message, &s).is_ok())
    }
}

pub struct RcMlDsa<P>(PhantomData<P>);

impl<P: MlDsaParams> Sig for RcMlDsa<P> {
    type Secret = SigningKey<P>;
    type Public = VerifyingKey<P>;

    fn keygen() -> Self::Secret {
        use ml_dsa::Generate;
        SigningKey::generate()
    }
    fn public_bytes(secret: &Self::Secret) -> Vec<u8> {
        secret.verifying_key().to_bytes().to_vec()
    }
    fn sign(secret: &Self::Secret, message: &[u8]) -> Vec<u8> {
        let signature = secret.expanded_key().sign_randomized(message, b"", &mut rng()).unwrap();
        signature.encode().to_vec()
    }
    fn load_public(bytes: &[u8]) -> Self::Public {
        VerifyingKey::decode(&EncodedVerifyingKey::<P>::try_from(bytes).unwrap())
    }
    fn verify(public: &Self::Public, message: &[u8], signature: &[u8]) -> bool {
        Signature::<P>::try_from(signature).is_ok_and(|s| public.verify_with_context(message, b"", &s))
    }
}

/// 混合簽章：兩個演算法各簽同一份訊息後串接，兩個都通過才算有效。
/// 只用來量成本，不是 IETF composite signature 的格式。
pub struct Hybrid<A, B>(PhantomData<(A, B)>);

const ED25519_LEN: (usize, usize) = (32, 64);

impl<A: Sig, B: Sig> Sig for Hybrid<A, B> {
    type Secret = (A::Secret, B::Secret);
    type Public = (A::Public, B::Public);

    fn keygen() -> Self::Secret {
        (A::keygen(), B::keygen())
    }
    fn public_bytes(secret: &Self::Secret) -> Vec<u8> {
        [A::public_bytes(&secret.0), B::public_bytes(&secret.1)].concat()
    }
    fn sign(secret: &Self::Secret, message: &[u8]) -> Vec<u8> {
        [A::sign(&secret.0, message), B::sign(&secret.1, message)].concat()
    }
    fn load_public(bytes: &[u8]) -> Self::Public {
        let (a, b) = bytes.split_at(ED25519_LEN.0);
        (A::load_public(a), B::load_public(b))
    }
    fn verify(public: &Self::Public, message: &[u8], signature: &[u8]) -> bool {
        signature.split_at_checked(ED25519_LEN.1).is_some_and(|(a, b)| {
            // 不短路，兩個都驗
            A::verify(&public.0, message, a) & B::verify(&public.1, message, b)
        })
    }
}

pub type AwsHybrid = Hybrid<AwsEd25519, AwsMlDsa<P65>>;
pub type RcHybrid = Hybrid<RcEd25519, RcMlDsa<ml_dsa::MlDsa65>>;
