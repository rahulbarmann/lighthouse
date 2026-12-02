#![cfg(test)]

use eth2_key_derivation::pq_seed::{Error, PqRole, PqSeedNode, account_seed, vrf_seed, xmss_seed};

/// BIP-39 seed of "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon
/// abandon about" with the passphrase "TREZOR".
const TREZOR_SEED: &str = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";

/// BIP-39 seed of the default ethereum-package mnemonic ("giant issue aisle ...") with an empty
/// passphrase.
const ETHEREUM_PACKAGE_SEED: &str = "9fe20b57a5c91b2ad048d7d3f8177f490e7c3f5d9039b113b6cf4a01446470c62c1110f74e09a38b8eca47d90e0f9d5ef8f0c82b4775a0168d96dbf659885d5b";

/// Struct to deal with easy copy-paste from specification test vectors.
struct TestVector {
    seed: &'static str,
    chain_id: u32,
    role: PqRole,
    account: u32,
    account_seed: &'static str,
    xmss_seed: &'static str,
    /// Absent for a builder, which has no VRF tree.
    vrf_seed: Option<&'static str>,
}

fn check(vector: TestVector) {
    let seed = hex::decode(vector.seed).expect("should decode seed");
    let account =
        account_seed(&seed, vector.chain_id, vector.role, vector.account).expect("valid inputs");
    assert_eq!(hex::encode(account.as_bytes()), vector.account_seed);
    assert_eq!(
        hex::encode(xmss_seed(&account).as_bytes()),
        vector.xmss_seed
    );
    if let Some(expected) = vector.vrf_seed {
        assert_eq!(hex::encode(vrf_seed(&account).as_bytes()), expected);
    }
}

#[test]
fn erc8517_master_nodes() {
    for (seed, key, chain_code) in [
        (
            TREZOR_SEED,
            "677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce",
            "608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce",
        ),
        (
            "3141592653589793238462643383279502884197169399375105820974944592",
            "4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433",
            "3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965",
        ),
    ] {
        let node = PqSeedNode::from_seed(&hex::decode(seed).unwrap()).unwrap();
        assert_eq!(hex::encode(node.key()), key);
        assert_eq!(hex::encode(node.chain_code()), chain_code);
    }
}

#[test]
fn erc8517_case_0_mainnet_validator() {
    check(TestVector {
        seed: TREZOR_SEED,
        chain_id: 1,
        role: PqRole::Validator,
        account: 0,
        account_seed: "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1",
        xmss_seed: "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
        vrf_seed: Some("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"),
    });
}

#[test]
fn erc8517_case_1_mainnet_validator_account_1() {
    check(TestVector {
        seed: TREZOR_SEED,
        chain_id: 1,
        role: PqRole::Validator,
        account: 1,
        account_seed: "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
        xmss_seed: "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
        vrf_seed: Some("8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b"),
    });
}

#[test]
fn erc8517_case_2_mainnet_builder() {
    check(TestVector {
        seed: TREZOR_SEED,
        chain_id: 1,
        role: PqRole::Builder,
        account: 0,
        account_seed: "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6",
        xmss_seed: "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203",
        vrf_seed: None,
    });
}

#[test]
fn erc8517_case_3_hoodi_validator() {
    check(TestVector {
        seed: TREZOR_SEED,
        chain_id: 560048,
        role: PqRole::Validator,
        account: 0,
        account_seed: "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029",
        xmss_seed: "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea",
        vrf_seed: Some("170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53"),
    });
}

#[test]
fn erc8517_case_4_largest_chain_id_and_account() {
    check(TestVector {
        seed: "3141592653589793238462643383279502884197169399375105820974944592",
        chain_id: (1 << 31) - 1,
        role: PqRole::Validator,
        account: (1 << 31) - 1,
        account_seed: "467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6",
        xmss_seed: "3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6",
        vrf_seed: Some("44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6"),
    });
}

/// The check values of the pq-devnet-2 notes, on chain ID 3151908.
#[test]
fn pq_devnet_2_check_values() {
    for (account, account_seed, xmss_seed, vrf_seed) in [
        (
            0,
            "55fbb215782cdb01ef92bcbdea7b437a5515b505513175c63c89155c75204f8e",
            "b4d657dc50d99079133fae51fcc31fad26ec6b0c015fa5935996a3cebe3f92ce",
            "8f08bcd86f555c7254b14cb2f9b35afaea02a09eb79e7c60b59d11ec9f5ca9fa",
        ),
        (
            1,
            "fd3783c0cad0af04cbca453c255fae510bb581569e125798d321be01fb45de13",
            "b6903608efa51df64db66792d6000d31fc2d5b95e1f7ed53a8dc203bc1838cb1",
            "7982f43ebd688c15a05996ac701abbf8968821a2753ec5d66f30b68971d2292d",
        ),
    ] {
        check(TestVector {
            seed: ETHEREUM_PACKAGE_SEED,
            chain_id: 3151908,
            role: PqRole::Validator,
            account,
            account_seed,
            xmss_seed,
            vrf_seed: Some(vrf_seed),
        });
    }
}

#[test]
fn erc8517_refusals() {
    let seed = hex::decode(TREZOR_SEED).unwrap();
    for len in [15, 65] {
        assert_eq!(
            PqSeedNode::from_seed(&vec![0; len]).err(),
            Some(Error::InvalidSeedLength(len))
        );
    }
    for chain_id in [0, 1 << 31] {
        assert_eq!(
            account_seed(&seed, chain_id, PqRole::Validator, 0).err(),
            Some(Error::InvalidChainId(chain_id))
        );
    }
    assert_eq!(
        account_seed(&seed, 1, PqRole::Validator, 1 << 31).err(),
        Some(Error::InvalidIndex(1 << 31))
    );
}
