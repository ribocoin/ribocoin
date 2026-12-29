use std::os::raw::c_int;

pub const PK_LEN: usize = 2592;
pub const SK_LEN: usize = 4896;
pub const SIG_LEN: usize = 4627;
const PREFIX: [u8; 2] = [0, 0];

unsafe extern "C" {
    fn ribo_mldsa87_keypair_internal(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;
    fn ribo_mldsa87_signature_internal(sig: *mut u8, m: *const u8, mlen: usize, pre: *const u8, prelen: usize, rnd: *const u8, sk: *const u8, externalmu: c_int) -> c_int;
    fn ribo_mldsa87_verify_internal(sig: *const u8, m: *const u8, mlen: usize, pre: *const u8, prelen: usize, pk: *const u8, externalmu: c_int) -> c_int;
    fn ribo_mldsa87_pk_from_sk(pk: *mut u8, sk: *const u8) -> c_int;
}

fn random32() -> [u8; 32] { let mut r = [0u8; 32]; getrandom::fill(&mut r).expect("operating system randomness"); r }

pub fn keypair() -> (Vec<u8>, Vec<u8>) { keypair_from_seed(&random32()) }
fn keypair_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (mut pk, mut sk) = (vec![0u8; PK_LEN], vec![0u8; SK_LEN]);
    let rc = unsafe { ribo_mldsa87_keypair_internal(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr()) };
    assert_eq!(rc, 0, "ML-DSA key generation"); (pk, sk)
}
pub fn sign(sk: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    if sk.len() != SK_LEN { return None }
    let (mut sig, rnd) = (vec![0u8; SIG_LEN], random32());
    let rc = unsafe { ribo_mldsa87_signature_internal(sig.as_mut_ptr(), msg.as_ptr(), msg.len(), PREFIX.as_ptr(), PREFIX.len(), rnd.as_ptr(), sk.as_ptr(), 0) };
    (rc == 0).then_some(sig)
}
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN { return false }
    unsafe { ribo_mldsa87_verify_internal(sig.as_ptr(), msg.as_ptr(), msg.len(), PREFIX.as_ptr(), PREFIX.len(), pk.as_ptr(), 0) == 0 }
}
pub fn public_from_secret(sk: &[u8]) -> Option<Vec<u8>> {
    if sk.len() != SK_LEN { return None }
    let mut pk = vec![0u8; PK_LEN];
    let rc = unsafe { ribo_mldsa87_pk_from_sk(pk.as_mut_ptr(), sk.as_ptr()) };
    (rc == 0).then_some(pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::{ml_dsa_87 as other, traits::{KeyGen, SerDes, Signer, Verifier}};
    fn other_verify(pk: &[u8], m: &[u8], sig: &[u8]) -> bool { other::PublicKey::try_from_bytes(pk.try_into().unwrap()).unwrap().verify(m, sig.try_into().unwrap(), &[]) }
    #[test]
    fn agrees_with_independent_implementation() {
        let mut flips = [0u32; 2];
        for k in 0..20u32 {
            let seed = random32(); let (pk, sk) = keypair_from_seed(&seed); let (opk, osk) = other::KG::keygen_from_seed(&seed);
            assert_eq!(pk, opk.into_bytes().to_vec()); assert_eq!(sk, osk.clone().into_bytes().to_vec()); assert_eq!(public_from_secret(&sk), Some(pk.clone()));
            let m = [&random32()[..], &k.to_le_bytes()].concat(); let sig = sign(&sk, &m).unwrap(); assert!(verify(&pk, &m, &sig) && other_verify(&pk, &m, &sig));
            let theirs = osk.try_sign(&m, &[]).unwrap().to_vec(); assert!(verify(&pk, &m, &theirs)); assert!(!verify(&pk, b"other message", &sig));
            for _ in 0..60 {
                let r = random32(); let mut bad = sig.clone(); let i = u32::from_le_bytes(r[..4].try_into().unwrap()) as usize; let i = if r[4] & 1 == 0 { i % SIG_LEN } else { SIG_LEN - 1 - i % 83 };
                bad[i] = r[5]; let ours = verify(&pk, &m, &bad); assert_eq!(ours, other_verify(&pk, &m, &bad), "byte {}", i); flips[ours as usize] += 1;
            }
        }
        assert!(flips[0] > 1000);
    }
    #[test]
    fn wrong_lengths_and_damaged_keys_are_refused() {
        let (pk, sk) = keypair(); let sig = sign(&sk, b"m").unwrap();
        assert!(!verify(&pk[1..], b"m", &sig) && !verify(&pk, b"m", &sig[1..]) && !verify(&[], b"m", &[]) && !verify(&pk, b"m", &[&sig[..], &[0]].concat()));
        assert!(sign(&sk[1..], b"m").is_none() && public_from_secret(&[]).is_none());
        for i in [0, 70, 200, 2000, SK_LEN - 1] { let mut bad = sk.clone(); bad[i] ^= 1; assert_ne!(public_from_secret(&bad), Some(pk.clone()), "byte {}", i); }
    }
}
