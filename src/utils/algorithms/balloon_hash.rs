use balloon_hash::{Algorithm, Balloon, Params};
use serde::{Deserialize, Serialize};
use sha2::{
    digest::{array::Array, typenum::U64},
    Sha512,
};
use std::{cell::RefCell, num::NonZero};

#[derive(PartialEq, Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BalloonHashOptions {
    s_cost: u32,
    t_cost: u32,
}

impl BalloonHashOptions {
    pub const MIN_S_COST: u32 = 1;
    pub const MAX_S_COST: u32 = u32::MAX;
    pub const DEFAULT_S_COST: u32 = 1 << 17;

    pub const MIN_T_COST: u32 = 1;
    pub const MAX_T_COST: u32 = u32::MAX;
    pub const DEFAULT_T_COST: u32 = 1;

    pub fn new(s_cost: u32, t_cost: u32) -> Self {
        if s_cost < Self::MIN_S_COST {
            panic!(
                "s_cost {} is shorter than the min length of {}",
                Self::MIN_S_COST,
                s_cost
            );
        }

        if t_cost < Self::MIN_T_COST {
            panic!(
                "t_cost {} is shorter than the min length of {}",
                Self::MIN_T_COST,
                t_cost
            );
        }

        Self { s_cost, t_cost }
    }

    pub fn s_cost(&self) -> u32 {
        self.s_cost
    }

    pub fn t_cost(&self) -> u32 {
        self.t_cost
    }

    // Fixed parameters matching current defaults used for file key hardening
    pub const HARDENING_DEFAULT: BalloonHashOptions = BalloonHashOptions {
        s_cost: 1 << 17,
        t_cost: 1,
    };
}

impl Default for BalloonHashOptions {
    fn default() -> Self {
        Self {
            s_cost: Self::DEFAULT_S_COST,
            t_cost: Self::DEFAULT_T_COST,
        }
    }
}

pub struct BalloonHash<'a> {
    length: usize,
    s_cost: usize,
    balloon: Balloon<'a, Sha512>,
}

thread_local! {
    static BALLOON_BLOCKS: RefCell<Vec<Array<u8, U64>>> = const { RefCell::new(Vec::new()) };
}

impl BalloonHash<'_> {
    pub const HASH: &'static str = "SHA512";
    const OUTPUT_SIZE: usize = 64;

    pub fn new(length: usize, opts: &BalloonHashOptions) -> Self {
        Self {
            length,
            s_cost: opts.s_cost as usize,
            balloon: Balloon::<Sha512>::new(
                Algorithm::Balloon,
                Params {
                    s_cost: NonZero::new(opts.s_cost).unwrap(),
                    t_cost: NonZero::new(opts.t_cost).unwrap(),
                    p_cost: NonZero::new(1).unwrap(),
                },
                None,
            ),
        }
    }

    pub fn hash(&self, salt: &[u8], password: &[u8]) -> Vec<u8> {
        let mut output = [0u8; Self::OUTPUT_SIZE];
        BALLOON_BLOCKS.with(|blocks| {
            let mut blocks = blocks.borrow_mut();
            if blocks.len() != self.s_cost {
                blocks.clear();
                blocks.resize(self.s_cost, Array::default());
            }

            self.balloon
                .hash_password_into_with_memory(password, salt, blocks.as_mut_slice(), &mut output)
                .expect("hash_password failed!");
        });
        output[..self.length].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::sodium_init::initialize;
    use rstest::rstest;

    #[rstest]
    #[case(
        b"salt",
        b"",
        32,
        16,
        1,
        "c11b1e8ab772f7c38a927904cd381853fe8f1f8132bfaadbdd4278dc6824a440"
    )]
    #[case(
        b"salt",
        b"test",
        32,
        16,
        1,
        "b45eb2117dc5edd27f91dd07c021cc019a1e2cfab7abac6f36fb43ac21cfe086"
    )]
    #[case(
        b"salt",
        b"test",
        32,
        8,
        2,
        "b65e5f63a1ca2a5f0d02b1a929451e225cd236320967ada74d25ed2212ff0409"
    )]
    #[case(b"salt", b"", 64, 1 << 15, 1, "92bea78baf9d5864976f533016f36c397745d1c78f9c0ddbfcd3663622a23933f191bdf487157eb5c4c3caa364b448a7128fa874066285f8ec4c21c67a9d35cc")]
    #[case(b"salt", b"test", 64, 1 << 13, 1, "3e884abfc200dbbd723a7ff738a2edf2d2746b433edded07916fd1f311cef2c7358a9220e7d2468106e5d09c0e1a0fadaf3e3a2353ad6588e8c2bd0d9dee9cdd")]
    #[case(b"salt", b"test", 32, 1 << 13, 1, "3e884abfc200dbbd723a7ff738a2edf2d2746b433edded07916fd1f311cef2c7")]
    #[case(b"salt", b"test", 16, 1 << 13, 1, "3e884abfc200dbbd723a7ff738a2edf2")]
    #[case(b"salt", b"test", 64, 1 << 12, 1, "2804d7e03a92308722227d47da0136867522a55a3ba46334c2042880b1db10b573862a261a355b93295d37f9d7423c43e545114cb7a914b24058c99a49412ac7")]
    #[case(b"salt", b"test", 32, 1 << 12, 1, "2804d7e03a92308722227d47da0136867522a55a3ba46334c2042880b1db10b5")]
    #[case(b"salt", b"test", 16, 1 << 12, 1, "2804d7e03a92308722227d47da013686")]
    fn balloon_hash_matches_known_answer(
        #[case] salt: &[u8], #[case] password: &[u8], #[case] length: usize, #[case] s_cost: u32, #[case] t_cost: u32,
        #[case] expected: &str,
    ) {
        initialize();

        let balloon = BalloonHash::new(length, &BalloonHashOptions::new(s_cost, t_cost));
        assert_eq!(hex::encode(balloon.hash(salt, password)), expected);
    }

    #[test]
    fn balloon_hash_reuses_block_buffer_across_cost_changes() {
        initialize();

        let first = BalloonHash::new(32, &BalloonHashOptions::new(16, 1)).hash(b"salt", b"test");
        let second = BalloonHash::new(32, &BalloonHashOptions::new(8, 2)).hash(b"salt", b"test");
        let first_again = BalloonHash::new(32, &BalloonHashOptions::new(16, 1)).hash(b"salt", b"test");

        assert_eq!(
            hex::encode(&first),
            "b45eb2117dc5edd27f91dd07c021cc019a1e2cfab7abac6f36fb43ac21cfe086"
        );
        assert_ne!(first, second);
        assert_eq!(first, first_again);
    }

    #[test]
    #[should_panic(expected = "s_cost")]
    fn balloon_hash_rejects_s_cost_below_minimum() {
        let _ = BalloonHashOptions::new(0, 1);
    }

    #[test]
    #[should_panic(expected = "t_cost")]
    fn balloon_hash_rejects_t_cost_below_minimum() {
        let _ = BalloonHashOptions::new(1, 0);
    }
}
