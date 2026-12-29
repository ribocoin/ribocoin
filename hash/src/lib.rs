// Copyright (c) 2026 The Ribocoin developers. MIT License - see LICENSE.
//! ribocoin-hash: Ribocoin's hashing. The PoW is Argon2id (see argon2). Plus the hash family the protocol uses.
#![allow(dead_code)]
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_512, Shake256, digest::{Update, ExtendableOutput, XofReader}};

pub mod argon2;
pub use argon2::{pow_hash, argon2_raw, Argon2Params, Argon2Variant};

/// Double SHA-256 (Bitcoin-style). A utility; not used for Ribocoin proof of work.
pub fn sha256d(d: &[u8]) -> [u8; 32] { let a = Sha256::digest(d); Sha256::digest(a).into() }
pub fn sha512(d: &[u8]) -> [u8; 64] { Sha512::digest(d).into() }
/// H512 = SHA-512 XOR SHA3-512 (block ids, txids, Merkle).
pub fn h512(d: &[u8]) -> [u8; 64] { let a = Sha512::digest(d); let b = Sha3_512::digest(d); let mut o=[0u8;64]; for i in 0..64 { o[i]=a[i]^b[i]; } o }
pub fn shake256(d: &[u8], n: usize) -> Vec<u8> { let mut h=Shake256::default(); h.update(d); let mut r=h.finalize_xof(); let mut o=vec![0u8;n]; r.read(&mut o); o }

#[cfg(test)]
mod t { use super::*; #[test] fn h512_len(){ assert_eq!(h512(b"x").len(),64); } }
