//! Provides the derivation of the post-quantum seeds of a validator or builder, as specified by
//! [ERC-8517](https://eips.ethereum.org/EIPS/eip-8517).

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

/// The byte size of a key, a chain code and a seed.
const SEED_LEN: usize = 32;

#[derive(Debug, PartialEq)]
pub enum Error {
    InvalidSeedLength(usize),
    InvalidIndex(u32),
    InvalidChainId(u64),
}

/// The role of the owner of an account seed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PqRole {
    Validator,
    Builder,
}

impl PqRole {
    /// Returns the index of `self` in the derivation path.
    fn index(self) -> u32 {
        match self {
            PqRole::Validator => 0,
            PqRole::Builder => 1,
        }
    }
}

/// A node of the tree derived from some `seed`, or generated as a child from some other
/// `PqSeedNode`.
///
/// Implements `Zeroize` on `Drop`.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct PqSeedNode {
    key: ZeroizeHash,
    chain_code: ZeroizeHash,
}

impl PqSeedNode {
    /// Instantiates the master node from some secret seed bytes.
    ///
    /// Equivalent to `master` in ERC-8517.
    ///
    /// ## Errors
    ///
    /// Returns `Err(Error::InvalidSeedLength(_))` if `seed` is not 16 to 64 bytes, otherwise always
    /// returns `Ok(self)`.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        if !(MIN_SEED_LEN..=MAX_SEED_LEN).contains(&seed.len()) {
            return Err(Error::InvalidSeedLength(seed.len()));
        }
        Ok(Self::from_hmac(MASTER_KEY_DOMAIN, &[seed]))
    }

    /// Derives the hardened child node of `self` at some `index`.
    ///
    /// Equivalent to `child` in ERC-8517.
    ///
    /// ## Errors
    ///
    /// Returns `Err(Error::InvalidIndex(_))` if `index >= 2**31`.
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

    /// Returns the key in `self`.
    pub fn key(&self) -> &[u8] {
        self.key.as_bytes()
    }

    /// Returns the chain code in `self`.
    pub fn chain_code(&self) -> &[u8] {
        self.chain_code.as_bytes()
    }

    /// Splits the HMAC-SHA512 of the concatenated `data` into a key and a chain code.
    fn from_hmac(hmac_key: &[u8], data: &[&[u8]]) -> Self {
        let mut context = hmac::Context::with_key(&hmac::Key::new(HMAC_SHA512, hmac_key));
        for part in data {
            context.update(part);
        }
        let tag = context.sign();
        let (key, chain_code) = tag.as_ref().split_at(SEED_LEN);
        Self {
            key: to_zeroize_hash(key),
            chain_code: to_zeroize_hash(chain_code),
        }
    }
}

/// Derives the account seed at `m/5326/3600/<chain_id>/<role>/<account>` from some `seed`.
///
/// Equivalent to `derive_account_seed` in ERC-8517.
///
/// ## Errors
///
/// - `Err(Error::InvalidChainId(_))` if `chain_id` is not in `[1, 2**31)`.
/// - `Err(Error::InvalidIndex(_))` if `account >= 2**31`.
/// - `Err(Error::InvalidSeedLength(_))` if `seed` is not 16 to 64 bytes.
pub fn derive_account_seed(
    seed: &[u8],
    chain_id: u64,
    role: PqRole,
    account: u32,
) -> Result<ZeroizeHash, Error> {
    let chain_id_index = match u32::try_from(chain_id) {
        Ok(index) if index != 0 && index < HARDENED_OFFSET => index,
        _ => return Err(Error::InvalidChainId(chain_id)),
    };

    let mut node = PqSeedNode::from_seed(seed)?;
    for index in [PQ_PURPOSE, COIN_TYPE, chain_id_index, role.index(), account] {
        node = node.child(index)?;
    }
    Ok(to_zeroize_hash(node.key()))
}

/// Derives the seed of the leanXMSS key from some `account_seed`.
///
/// Equivalent to `derive_xmss_seed` in ERC-8517.
pub fn derive_xmss_seed(account_seed: &ZeroizeHash) -> ZeroizeHash {
    hkdf_expand(account_seed, XMSS_SEED_INFO)
}

/// Derives the seed of the VRF tree from some `account_seed`. A builder has no VRF tree.
///
/// Equivalent to `derive_vrf_seed` in ERC-8517.
pub fn derive_vrf_seed(account_seed: &ZeroizeHash) -> ZeroizeHash {
    hkdf_expand(account_seed, VRF_SEED_INFO)
}

/// Performs a `HKDF-Expand` on the `prk` (pseudo-random key), returning `SEED_LEN` bytes.
///
/// Defined in [RFC5869](https://tools.ietf.org/html/rfc5869).
fn hkdf_expand(prk: &ZeroizeHash, info: &[u8]) -> ZeroizeHash {
    struct ExpandLen;

    impl KeyType for ExpandLen {
        fn len(&self) -> usize {
            SEED_LEN
        }
    }

    let mut okm = ZeroizeHash::zero();
    Prk::new_less_safe(HKDF_SHA256, prk.as_bytes())
        .expand(&[info], ExpandLen)
        .expect("expand len is constant and cannot be too large")
        .fill(okm.as_mut_bytes())
        .expect("fill len is constant and cannot be too large");
    okm
}

/// Copies `bytes` into a `ZeroizeHash`.
///
/// ## Panics
///
/// If `bytes` is not 32-bytes.
fn to_zeroize_hash(bytes: &[u8]) -> ZeroizeHash {
    let mut output = ZeroizeHash::zero();
    output.as_mut_bytes().copy_from_slice(bytes);
    output
}
