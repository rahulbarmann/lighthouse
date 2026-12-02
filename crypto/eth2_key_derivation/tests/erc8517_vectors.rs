#![cfg(test)]

use eth2_key_derivation::pq_seed::{
    PqRole, PqSeedNode, derive_account_seed, derive_vrf_seed, derive_xmss_seed,
};

/// The BIP-39 seed of the mnemonic "abandon abandon abandon abandon abandon abandon abandon
/// abandon abandon abandon abandon about" with the passphrase "TREZOR".
const TREZOR_SEED: &str = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";

/// The BIP-39 seed of the default ethereum-package mnemonic ("giant issue aisle ...") with an
/// empty passphrase.
const ETHEREUM_PACKAGE_SEED: &str = "9fe20b57a5c91b2ad048d7d3f8177f490e7c3f5d9039b113b6cf4a01446470c62c1110f74e09a38b8eca47d90e0f9d5ef8f0c82b4775a0168d96dbf659885d5b";

/// Struct to deal with easy copy-paste from specification test vectors.
struct RawTestVector {
    seed: &'static str,
    chain_id: u64,
    role: PqRole,
    account: u32,
    account_seed: &'static str,
    xmss_seed: &'static str,
    vrf_seed: Option<&'static str>,
}

/// Asserts that our code matches the given test vector.
fn assert_vector_passes(raw: RawTestVector) {
    let seed = hex::decode(raw.seed).expect("should decode seed as vec");

    let account_seed = derive_account_seed(&seed, raw.chain_id, raw.role, raw.account).unwrap();
    assert_eq!(
        hex::encode(account_seed.as_bytes()),
        raw.account_seed,
        "account_seed"
    );

    let xmss_seed = derive_xmss_seed(&account_seed);
    assert_eq!(
        hex::encode(xmss_seed.as_bytes()),
        raw.xmss_seed,
        "xmss_seed"
    );

    if let Some(expected) = raw.vrf_seed {
        let vrf_seed = derive_vrf_seed(&account_seed);
        assert_eq!(hex::encode(vrf_seed.as_bytes()), expected, "vrf_seed");
    }
}

/// Asserts that the master node of `seed` has the given key and chain code.
fn assert_master_node_passes(seed: &str, key: &str, chain_code: &str) {
    let master = PqSeedNode::from_seed(&hex::decode(seed).unwrap()).unwrap();
    assert_eq!(hex::encode(master.key()), key, "master_key");
    assert_eq!(
        hex::encode(master.chain_code()),
        chain_code,
        "master_chain_code"
    );
}

/*
 * The following test vectors are obtained from:
 *
 * https://eips.ethereum.org/EIPS/eip-8517
 */

#[test]
fn erc8517_test_case_0() {
    assert_master_node_passes(
        TREZOR_SEED,
        "677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce",
        "608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce",
    );
    assert_vector_passes(RawTestVector {
        seed: TREZOR_SEED,
        chain_id: 1,
        role: PqRole::Validator,
        account: 0,
        account_seed: "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1",
        xmss_seed: "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
        vrf_seed: Some("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"),
    })
}

#[test]
fn erc8517_test_case_1() {
    assert_vector_passes(RawTestVector {
        seed: TREZOR_SEED,
        chain_id: 1,
        role: PqRole::Validator,
        account: 1,
        account_seed: "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
        xmss_seed: "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
        vrf_seed: Some("8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b"),
    })
}

#[test]
fn erc8517_test_case_2() {
    assert_vector_passes(RawTestVector {
        seed: TREZOR_SEED,
        chain_id: 1,
        role: PqRole::Builder,
        account: 0,
        account_seed: "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6",
        xmss_seed: "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203",
        vrf_seed: None,
    })
}

#[test]
fn erc8517_test_case_3() {
    assert_vector_passes(RawTestVector {
        seed: TREZOR_SEED,
        chain_id: 560048,
        role: PqRole::Validator,
        account: 0,
        account_seed: "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029",
        xmss_seed: "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea",
        vrf_seed: Some("170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53"),
    })
}

#[test]
fn erc8517_test_case_4() {
    let seed = "3141592653589793238462643383279502884197169399375105820974944592";
    assert_master_node_passes(
        seed,
        "4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433",
        "3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965",
    );
    assert_vector_passes(RawTestVector {
        seed,
        chain_id: 2147483647,
        role: PqRole::Validator,
        account: 2147483647,
        account_seed: "467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6",
        xmss_seed: "3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6",
        vrf_seed: Some("44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6"),
    })
}

/*
 * The following test vectors are obtained from:
 *
 * https://notes.ethereum.org/@ethpandaops/pq-devnet-2
 */

#[test]
fn pq_devnet_2_account_0() {
    assert_vector_passes(RawTestVector {
        seed: ETHEREUM_PACKAGE_SEED,
        chain_id: 3151908,
        role: PqRole::Validator,
        account: 0,
        account_seed: "55fbb215782cdb01ef92bcbdea7b437a5515b505513175c63c89155c75204f8e",
        xmss_seed: "b4d657dc50d99079133fae51fcc31fad26ec6b0c015fa5935996a3cebe3f92ce",
        vrf_seed: Some("8f08bcd86f555c7254b14cb2f9b35afaea02a09eb79e7c60b59d11ec9f5ca9fa"),
    })
}

#[test]
fn pq_devnet_2_account_1() {
    assert_vector_passes(RawTestVector {
        seed: ETHEREUM_PACKAGE_SEED,
        chain_id: 3151908,
        role: PqRole::Validator,
        account: 1,
        account_seed: "fd3783c0cad0af04cbca453c255fae510bb581569e125798d321be01fb45de13",
        xmss_seed: "b6903608efa51df64db66792d6000d31fc2d5b95e1f7ed53a8dc203bc1838cb1",
        vrf_seed: Some("7982f43ebd688c15a05996ac701abbf8968821a2753ec5d66f30b68971d2292d"),
    })
}
