use argon2_rust::{
    params::{Memory, TagLen},
    Algorithm, Argon2, Hasher, Params, Version,
};
use libsodium_sys::{crypto_pwhash_ALG_ARGON2ID13, crypto_pwhash_argon2id};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;

#[derive(PartialEq, Debug, Clone, Copy, Serialize, Deserialize)]
pub enum Argon2idImplementation {
    #[serde(rename = "libsodium")]
    Libsodium,
    #[serde(rename = "rust-crypto")]
    RustCrypto,
}

#[derive(PartialEq, Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Argon2idOptions {
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    #[serde(default = "default_argon2id_implementation")]
    implementation: Argon2idImplementation,
}

fn default_argon2id_implementation() -> Argon2idImplementation {
    Argon2idImplementation::Libsodium
}

impl Argon2idOptions {
    pub const MIN_M_COST: u32 = 8;
    pub const MAX_M_COST: u32 = u32::MAX;
    pub const DEFAULT_M_COST: u32 = 1 << 21;

    pub const MIN_T_COST: u32 = 2;
    pub const MAX_T_COST: u32 = u32::MAX;
    pub const DEFAULT_T_COST: u32 = 2;

    pub const DEFAULT_P_COST: u32 = 1;

    pub fn new(m_cost: u32, t_cost: u32) -> Self {
        Self::new_with_implementation(m_cost, t_cost, Argon2idImplementation::Libsodium)
    }

    pub fn new_with_implementation(m_cost: u32, t_cost: u32, implementation: Argon2idImplementation) -> Self {
        if m_cost < Self::MIN_M_COST {
            panic!(
                "m_cost {} is shorter than the min length of {}",
                Self::MIN_M_COST,
                m_cost
            );
        }

        // Note that there is no need to check if m_cost > Self::MAX_M_COST because Self::MAX_M_COST is the maximum
        // value for this type

        if t_cost < Self::MIN_T_COST {
            panic!(
                "t_cost {} is shorter than the min length of {}",
                Self::MIN_T_COST,
                t_cost
            );
        }

        // Note that there is no need to check if t_cost > Self::MAX_T_COST because Self::MAX_T_COST is the maximum
        // value for this type

        Self {
            m_cost,
            t_cost,
            p_cost: Self::DEFAULT_P_COST,
            implementation,
        }
    }

    pub fn m_cost(&self) -> u32 {
        self.m_cost
    }

    pub fn t_cost(&self) -> u32 {
        self.t_cost
    }

    pub fn p_cost(&self) -> u32 {
        self.p_cost
    }

    pub fn implementation(&self) -> Argon2idImplementation {
        self.implementation
    }

    // Fixed parameters matching current defaults used for file key hardening
    pub const HARDENING_DEFAULT: Argon2idOptions = Argon2idOptions {
        m_cost: 1 << 21,
        t_cost: 2,
        p_cost: 1,
        implementation: Argon2idImplementation::Libsodium,
    };
}

impl Default for Argon2idOptions {
    fn default() -> Self {
        Self {
            m_cost: Self::DEFAULT_M_COST,
            t_cost: Self::DEFAULT_T_COST,
            p_cost: Self::DEFAULT_P_COST,
            implementation: Argon2idImplementation::Libsodium,
        }
    }
}

pub struct Argon2id {
    length: usize,
    opts: Argon2idOptions,
    rust_crypto: Option<Argon2>,
}

thread_local! {
    static ARGON2_HASHER: RefCell<Option<Hasher>> = const { RefCell::new(None) };
}

impl Argon2id {
    pub const VERSION: u8 = 0x13;
    const BYTES_IN_KIB: usize = 1 << 10;

    pub fn new(length: usize, opts: &Argon2idOptions) -> Self {
        let rust_crypto = if opts.implementation == Argon2idImplementation::RustCrypto {
            let params = Params::builder()
                .memory(Memory::kib(u64::from(opts.m_cost)))
                .passes(opts.t_cost)
                .lanes(opts.p_cost)
                .tag_len(TagLen::bytes(length as u64))
                .build()
                .expect("Invalid argon2 parameters");
            Some(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
        } else {
            None
        };

        Self {
            length,
            opts: *opts,
            rust_crypto,
        }
    }

    pub fn hash(&self, salt: &[u8], password: &[u8]) -> Vec<u8> {
        match self.opts.implementation {
            Argon2idImplementation::Libsodium => self.hash_libsodium(salt, password),
            Argon2idImplementation::RustCrypto => self.hash_rust_crypto(salt, password),
        }
    }

    fn hash_libsodium(&self, salt: &[u8], password: &[u8]) -> Vec<u8> {
        let mut dk = vec![0; self.length];

        unsafe {
            let ret = crypto_pwhash_argon2id(
                dk.as_mut_ptr(),
                dk.len() as u64,
                password.as_ptr() as *const _,
                password.len() as u64,
                salt.as_ptr(),
                self.opts.t_cost as u64,
                (self.opts.m_cost as usize) * Self::BYTES_IN_KIB,
                crypto_pwhash_ALG_ARGON2ID13 as i32,
            );

            if ret != 0 {
                panic!("crypto_pwhash_argon2id failed with: {ret}");
            }
        }

        dk.to_vec()
    }

    fn hash_rust_crypto(&self, salt: &[u8], password: &[u8]) -> Vec<u8> {
        let mut dk = vec![0; self.length];
        let argon2 = self.rust_crypto.as_ref().expect("rust-crypto Argon2id state");

        ARGON2_HASHER.with(|slot| {
            let mut slot = slot.borrow_mut();
            match slot.as_mut() {
                Some(hasher) if hasher.params() == argon2.params() => {},
                Some(hasher) => hasher.set_argon2(*argon2),
                None => *slot = Some(argon2.hasher()),
            }

            slot.as_mut()
                .expect("argon2 hasher")
                .hash_into(password, salt, &mut dk)
                .expect("argon2 derivation failed");
        });

        dk.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::sodium_init::initialize;
    use rstest::rstest;

    fn options(m_cost: u32, t_cost: u32, implementation: Argon2idImplementation) -> Argon2idOptions {
        Argon2idOptions::new_with_implementation(m_cost, t_cost, implementation)
    }

    #[rstest]
    #[case(
        b"saltsaltsaltsalt",
        b"",
        32,
        32,
        2,
        "b871fa45c0b3d0bf3c1fee3d8b0d892c744b9c8e7de21f5182b3ceaf40a67328"
    )]
    #[case(
        b"saltsaltsaltsalt",
        b"test",
        32,
        32,
        2,
        "79560573b83b6f344c63a5fc7144a54b8c8e6d41064d679ce2f6f6093700ef07"
    )]
    #[case(b"saltsaltsaltsalt", b"test", 16, 32, 2, "91909e6dae56cbc4cf9a3c6a8c6632db")]
    #[case(
        b"saltsaltsaltsalt",
        b"test",
        32,
        32,
        3,
        "d85fb5a7dc79d2ed69b736c78e93889a1f9852fa7027e6c858a908e790a697df"
    )]
    fn argon2_matches_known_answer(
        #[case] salt: &[u8], #[case] password: &[u8], #[case] length: usize, #[case] m_cost: u32, #[case] t_cost: u32,
        #[case] expected: &str,
        #[values(Argon2idImplementation::Libsodium, Argon2idImplementation::RustCrypto)]
        implementation: Argon2idImplementation,
    ) {
        initialize();

        let argon2 = Argon2id::new(length, &options(m_cost, t_cost, implementation));
        assert_eq!(hex::encode(argon2.hash(salt, password)), expected);
    }

    #[test]
    fn argon2_reuses_hasher_across_parameter_changes() {
        initialize();

        let first = Argon2id::new(
            32,
            &Argon2idOptions::new_with_implementation(32, 2, Argon2idImplementation::RustCrypto),
        )
        .hash(b"saltsaltsaltsalt", b"test");
        let second = Argon2id::new(
            32,
            &Argon2idOptions::new_with_implementation(32, 3, Argon2idImplementation::RustCrypto),
        )
        .hash(b"saltsaltsaltsalt", b"test");
        let first_again = Argon2id::new(
            32,
            &Argon2idOptions::new_with_implementation(32, 2, Argon2idImplementation::RustCrypto),
        )
        .hash(b"saltsaltsaltsalt", b"test");

        assert_eq!(
            hex::encode(&first),
            "79560573b83b6f344c63a5fc7144a54b8c8e6d41064d679ce2f6f6093700ef07"
        );
        assert_ne!(first, second);
        assert_eq!(first, first_again);
    }

    #[test]
    #[should_panic(expected = "m_cost")]
    fn argon2_rejects_m_cost_below_minimum() {
        let _ = Argon2idOptions::new(7, 2);
    }

    #[test]
    #[should_panic(expected = "t_cost")]
    fn argon2_rejects_t_cost_below_minimum() {
        let _ = Argon2idOptions::new(8, 1);
    }
}
