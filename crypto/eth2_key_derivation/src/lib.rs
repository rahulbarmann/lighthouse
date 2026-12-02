//! Provides path-based hierarchical BLS key derivation, as specified by
//! [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333), and the post-quantum seed derivation of
//! [ERC-8517](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8517.md).

mod derived_key;
mod lamport_secret_key;
mod plain_text;
pub mod pq_seed;
mod secret_bytes;

pub use bls::ZeroizeHash;
pub use derived_key::DerivedKey;
pub use derived_key::Error as DerivedKeyError;
pub use plain_text::PlainText;
