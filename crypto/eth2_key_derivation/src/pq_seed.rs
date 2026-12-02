//! Seeds of the post-quantum keys of a validator or builder, as specified by
//! [ERC-8517](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8517.md).
//!
//! The account seed is the key of the node at `m/5326/3600/<chain_id>/<role>/<account>` of a tree
//! built from a seed by hardened HMAC-SHA512 derivation. The leanXMSS seed and the VRF seed are
//! expanded from it with HKDF.

use crate::ZeroizeHash;
use ring::{
    hkdf::{HKDF_SHA256, KeyType, Prk},
    hmac::{self, HMAC_SHA512},
};
use zeroize::Zeroize;

const MASTER_KEY_DOMAIN: &[u8] = b"Ethereum PQ seed";
const PQ_PURPOSE: u32 = 5326;
const COIN_TYPE: u32 = 3600;
const HARDENED_OFFSET: u32 = 1 << 31;
const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
const VRF_SEED_INFO: &[u8] = b"VRF key";

const MIN_SEED_LEN: usize = 16;
const MAX_SEED_LEN: usize = 64;
const SEED_LEN: usize = 32;

#[derive(Debug, PartialEq)]
pub enum Error {
    /// The seed is not 16 to 64 bytes.
    InvalidSeedLength(usize),
    /// A child index is not below `2**31`.
    InvalidIndex(u32),
    /// The chain ID is not in `[1, 2**31)`.
    InvalidChainId(u32),
}

/// The role of an account. A validator and a builder of the same seed never share a key.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PqRole {
    Validator,
    Builder,
}

impl PqRole {
    fn index(self) -> u32 {
        match self {
            Self::Validator => 0,
            Self::Builder => 1,
        }
    }
}

/// A node of the tree of a seed: a key and a chain code.
///
/// Implements `Zeroize` on `Drop`.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct PqSeedNode {
    key: ZeroizeHash,
    chain_code: ZeroizeHash,
}

impl PqSeedNode {
    /// Returns the master node `m` of `seed`, which must be 16 to 64 bytes.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        if !(MIN_SEED_LEN..=MAX_SEED_LEN).contains(&seed.len()) {
            return Err(Error::InvalidSeedLength(seed.len()));
        }
        Ok(Self::from_hmac(MASTER_KEY_DOMAIN, &[seed]))
    }

    /// Returns the child of `self` at `index`, which must be below `2**31`. Every child is
    /// hardened.
    pub fn child(&self, index: u32) -> Result<Self, Error> {
        if index >= HARDENED_OFFSET {
            return Err(Error::InvalidIndex(index));
        }
        let hardened_index = (index + HARDENED_OFFSET).to_be_bytes();
        Ok(Self::from_hmac(
            self.chain_code.as_bytes(),
            &[&[0], self.key.as_bytes(), &hardened_index],
        ))
    }

    pub fn key(&self) -> &[u8] {
        self.key.as_bytes()
    }

    pub fn chain_code(&self) -> &[u8] {
        self.chain_code.as_bytes()
    }

    fn from_hmac(key: &[u8], data: &[&[u8]]) -> Self {
        let mut context = hmac::Context::with_key(&hmac::Key::new(HMAC_SHA512, key));
        for part in data {
            context.update(part);
        }
        let tag = context.sign();
        let (key, chain_code) = tag.as_ref().split_at(SEED_LEN);
        Self {
            key: to_seed(key),
            chain_code: to_seed(chain_code),
        }
    }
}

/// Returns the account seed at `m/5326/3600/<chain_id>/<role>/<account>` of `seed`.
pub fn account_seed(
    seed: &[u8],
    chain_id: u32,
    role: PqRole,
    account: u32,
) -> Result<ZeroizeHash, Error> {
    if chain_id == 0 || chain_id >= HARDENED_OFFSET {
        return Err(Error::InvalidChainId(chain_id));
    }
    let mut node = PqSeedNode::from_seed(seed)?;
    for index in [PQ_PURPOSE, COIN_TYPE, chain_id, role.index(), account] {
        node = node.child(index)?;
    }
    Ok(to_seed(node.key()))
}

/// Returns the seed of the leanXMSS key of `account_seed`.
pub fn xmss_seed(account_seed: &ZeroizeHash) -> ZeroizeHash {
    hkdf_expand(account_seed, XMSS_SEED_INFO)
}

/// Returns the seed of the VRF tree of `account_seed`. A builder has no VRF tree.
pub fn vrf_seed(account_seed: &ZeroizeHash) -> ZeroizeHash {
    hkdf_expand(account_seed, VRF_SEED_INFO)
}

/// Performs a 32-byte `HKDF-Expand` with SHA-256, using `prk` as the pseudo-random key.
///
/// Defined in [RFC5869](https://tools.ietf.org/html/rfc5869).
fn hkdf_expand(prk: &ZeroizeHash, info: &[u8]) -> ZeroizeHash {
    struct SeedLen;
    impl KeyType for SeedLen {
        fn len(&self) -> usize {
            SEED_LEN
        }
    }

    let mut okm = ZeroizeHash::zero();
    Prk::new_less_safe(HKDF_SHA256, prk.as_bytes())
        .expand(&[info], SeedLen)
        .expect("expand len is constant and cannot be too large")
        .fill(okm.as_mut_bytes())
        .expect("fill len is constant and cannot be too large");
    okm
}

fn to_seed(bytes: &[u8]) -> ZeroizeHash {
    let mut seed = ZeroizeHash::zero();
    seed.as_mut_bytes().copy_from_slice(bytes);
    seed
}
