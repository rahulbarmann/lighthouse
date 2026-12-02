#![cfg(test)]

use eth2_key_derivation::DerivedKey;
use eth2_key_derivation::pq_seed::{Error, PqRole, PqSeedNode, derive_account_seed};

#[test]
fn empty_seed() {
    assert!(
        DerivedKey::from_seed(&[]).is_err(),
        "empty seed should fail"
    );
}

#[test]
fn deterministic() {
    assert_eq!(
        DerivedKey::from_seed(&[42]).unwrap().secret(),
        DerivedKey::from_seed(&[42]).unwrap().secret()
    );
}

#[test]
fn children_deterministic() {
    let master = DerivedKey::from_seed(&[42]).unwrap();
    assert_eq!(
        master.child(u32::MAX).secret(),
        master.child(u32::MAX).secret(),
    )
}

#[test]
fn pq_seed_length() {
    for len in [0, 15, 65] {
        assert_eq!(
            PqSeedNode::from_seed(&vec![42; len]).err(),
            Some(Error::InvalidSeedLength(len)),
            "seed of {} bytes should fail",
            len
        );
    }
    for len in [16, 64] {
        assert!(
            PqSeedNode::from_seed(&vec![42; len]).is_ok(),
            "seed of {} bytes should pass",
            len
        );
    }
}

#[test]
fn pq_child_index() {
    let master = PqSeedNode::from_seed(&[42; 32]).unwrap();
    assert!(master.child((1 << 31) - 1).is_ok());
    assert_eq!(
        master.child(1 << 31).err(),
        Some(Error::InvalidIndex(1 << 31))
    );
    assert_eq!(
        master.child(u32::MAX).err(),
        Some(Error::InvalidIndex(u32::MAX))
    );
}

#[test]
fn pq_chain_id() {
    for chain_id in [0, 1 << 31, 1 << 32, (1 << 32) + 1, u64::MAX] {
        assert_eq!(
            derive_account_seed(&[42; 32], chain_id, PqRole::Validator, 0).err(),
            Some(Error::InvalidChainId(chain_id)),
            "chain ID {} should fail",
            chain_id
        );
    }
}

#[test]
fn pq_account() {
    assert_eq!(
        derive_account_seed(&[42; 32], 1, PqRole::Validator, 1 << 31).err(),
        Some(Error::InvalidIndex(1 << 31))
    );
}
