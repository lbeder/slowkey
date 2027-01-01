use crate::{
    log,
    utils::{
        algorithms::{
            argon2id::{Argon2id, Argon2idOptions},
            balloon_hash::{BalloonHash, BalloonHashOptions},
            scrypt::{Scrypt, ScryptOptions},
        },
        cpu::prefer_performance_cores,
    },
};
use crossterm::style::Stylize;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use sha3::Keccak512;

#[derive(PartialEq, Debug, Clone, Serialize, Deserialize)]
pub struct SlowKeyOptions {
    pub iterations: usize,
    pub length: usize,
    pub scrypt: ScryptOptions,
    pub argon2id: Argon2idOptions,
    pub balloon_hash: BalloonHashOptions,
}

impl SlowKeyOptions {
    pub const MIN_ITERATIONS: usize = 1;
    pub const MAX_ITERATIONS: usize = u32::MAX as usize;

    pub const MIN_KEY_SIZE: usize = 9;
    pub const MAX_KEY_SIZE: usize = 64;
    pub const DEFAULT_OUTPUT_SIZE: usize = 32;

    #[inline]
    pub fn new(
        iterations: usize, length: usize, scrypt: &ScryptOptions, argon2id: &Argon2idOptions,
        balloon_hash: &BalloonHashOptions,
    ) -> Self {
        if iterations < Self::MIN_ITERATIONS {
            panic!(
                "iterations {} is lesser than the min value of {}",
                Self::MIN_ITERATIONS,
                length
            );
        }

        if length < Self::MIN_KEY_SIZE {
            panic!(
                "length {} is shorter than the min length of {}",
                Self::MIN_KEY_SIZE,
                length
            );
        }

        if length > Self::MAX_KEY_SIZE {
            panic!(
                "length {} is longer than the max length of {}",
                Self::MAX_KEY_SIZE,
                length
            );
        }

        Self {
            iterations,
            length,
            scrypt: *scrypt,
            argon2id: *argon2id,
            balloon_hash: *balloon_hash,
        }
    }

    pub fn print(&self) {
        let scrypt_implementation = match self.scrypt.implementation() {
            crate::utils::algorithms::scrypt::ScryptImplementation::Libsodium => "libsodium",
            crate::utils::algorithms::scrypt::ScryptImplementation::RustCrypto => "rust-crypto",
        };
        let argon2_implementation = match self.argon2id.implementation() {
            crate::utils::algorithms::argon2id::Argon2idImplementation::Libsodium => "libsodium",
            crate::utils::algorithms::argon2id::Argon2idImplementation::RustCrypto => "rust-crypto",
        };
        log!(
            "{}:\n  {}: {}\n  {}: {}\n  {}: (implementation: {}, log_n: {}, r: {}, p: {})\n  {}: (implementation: {}, version: {}, m_cost: {}, t_cost: {})\n  {}: (hash: {}, s_cost: {}, t_cost: {})\n",
            "SlowKey Parameters".yellow(),
            "Iterations".green(),
            self.iterations.to_string().cyan(),
            "Length".green(),
            self.length.to_string().cyan(),
            "Scrypt".green(),
            scrypt_implementation.cyan(),
            self.scrypt.log_n().to_string().cyan(),
            self.scrypt.r().to_string().cyan(),
            self.scrypt.p().to_string().cyan(),
            "Argon2id".green(),
            argon2_implementation.cyan(),
            Argon2id::VERSION.to_string().cyan(),
            self.argon2id.m_cost().to_string().cyan(),
            self.argon2id.t_cost().to_string().cyan(),
            "Balloon Hash".green(),
            BalloonHash::HASH.cyan(),
            self.balloon_hash.s_cost().to_string().cyan(),
            self.balloon_hash.t_cost().to_string().cyan()
        );
    }
}

pub struct SlowKey<'a> {
    iterations: usize,
    length: usize,
    scrypt: Scrypt,
    argon2id: Argon2id,
    balloon_hash: BalloonHash<'a>,
}

impl SlowKey<'_> {
    pub const SALT_SIZE: usize = 16;
    pub const DEFAULT_SALT: [u8; SlowKey::SALT_SIZE] = [0; SlowKey::SALT_SIZE];

    #[inline]
    pub fn new(opts: &SlowKeyOptions) -> Self {
        if opts.iterations == 0 {
            panic!("Invalid iterations number");
        }

        Self {
            iterations: opts.iterations,
            length: opts.length,
            scrypt: Scrypt::new(opts.length, &opts.scrypt),
            argon2id: Argon2id::new(opts.length, &opts.argon2id),
            balloon_hash: BalloonHash::new(opts.length, &opts.balloon_hash),
        }
    }

    #[inline]
    pub fn derive_key_with_callback<F: FnMut(usize, &Vec<u8>)>(
        &self, salt: &[u8], password: &[u8], offset_data: &[u8], offset: usize, sanity: bool, mut callback: F,
    ) -> Vec<u8> {
        if salt.len() != Self::SALT_SIZE {
            panic!("Salt must be {} long", Self::SALT_SIZE);
        }

        // If this is the first iteration, calculate the SHA2 and SHA3 hashes of the result and the inputs. Otherwise,
        // continue from where it has stopped
        let mut res = match offset {
            0 => self.double_hash(salt, password, None, &Vec::new()),
            _ => offset_data.to_vec(),
        };

        for i in offset..self.iterations {
            let iteration = i as u64;

            let mut scrypt_output = Vec::new();
            let mut argon2_output = Vec::new();
            let mut balloon_hash_output = Vec::new();

            if sanity {
                let mut scrypt_output2 = Vec::new();
                let mut argon2_output2 = Vec::new();
                let mut balloon_hash_output2 = Vec::new();

                // Run all KDF algorithms in parallel with an additional sanity check
                rayon::scope(|s| {
                    s.spawn(|_| {
                        prefer_performance_cores();
                        scrypt_output = self.scrypt(salt, password, iteration, &res);
                    });
                    s.spawn(|_| {
                        prefer_performance_cores();
                        argon2_output = self.argon2id(salt, password, iteration, &res);
                    });
                    s.spawn(|_| {
                        prefer_performance_cores();
                        balloon_hash_output = self.balloon_hash(salt, password, iteration, &res);
                    });
                    s.spawn(|_| {
                        prefer_performance_cores();
                        scrypt_output2 = self.scrypt(salt, password, iteration, &res);
                    });
                    s.spawn(|_| {
                        prefer_performance_cores();
                        argon2_output2 = self.argon2id(salt, password, iteration, &res);
                    });
                    s.spawn(|_| {
                        prefer_performance_cores();
                        balloon_hash_output2 = self.balloon_hash(salt, password, iteration, &res);
                    });
                });

                if scrypt_output != scrypt_output2 {
                    panic!("Sanity check has failed: different Scrypt outputs");
                }

                if argon2_output != argon2_output2 {
                    panic!("Sanity check has failed: different Argon2 outputs");
                }

                if balloon_hash_output != balloon_hash_output2 {
                    panic!("Sanity check has failed: different Balloon Hash outputs");
                }
            } else {
                // Run all KDF algorithms in parallel
                rayon::scope(|s| {
                    s.spawn(|_| {
                        prefer_performance_cores();
                        scrypt_output = self.scrypt(salt, password, iteration, &res);
                    });
                    s.spawn(|_| {
                        prefer_performance_cores();
                        argon2_output = self.argon2id(salt, password, iteration, &res);
                    });
                    s.spawn(|_| {
                        prefer_performance_cores();
                        balloon_hash_output = self.balloon_hash(salt, password, iteration, &res);
                    });
                });
            }

            // Pre-allocate total capacity needed
            let total_len = scrypt_output.len()
                + argon2_output.len()
                + balloon_hash_output.len()
                + salt.len()
                + password.len()
                + std::mem::size_of::<u64>();
            res = Vec::with_capacity(total_len);

            // Concatenate all the results and the inputs
            res.extend_from_slice(&scrypt_output);
            res.extend_from_slice(&argon2_output);
            res.extend_from_slice(&balloon_hash_output);
            res.extend_from_slice(salt);
            res.extend_from_slice(password);
            res.extend_from_slice(&iteration.to_le_bytes());

            // Calculate the SHA2 and SHA3 hashes of the result and the inputs
            let hash_output = self.double_hash(salt, password, Some(iteration), &res);

            // Perform an additional optional sanity check
            if sanity && hash_output != self.double_hash(salt, password, Some(iteration), &res) {
                panic!("Sanity check has failed: different double hash outputs");
            }

            res = hash_output[0..self.length].to_vec();

            callback(i, &res);
        }

        res
    }

    #[inline]
    pub fn derive_key(&self, salt: &[u8], password: &[u8], offset_data: &[u8], offset: usize) -> Vec<u8> {
        self.derive_key_with_callback(salt, password, offset_data, offset, false, |_, _| {})
    }

    #[inline]
    pub(crate) fn double_hash(&self, salt: &[u8], password: &[u8], iteration: Option<u64>, input: &[u8]) -> Vec<u8> {
        let total_len = input.len() + salt.len() + password.len() + iteration.map_or(0, |_| std::mem::size_of::<u64>());
        let mut res = Vec::with_capacity(total_len);
        res.extend_from_slice(input);
        res.extend_from_slice(salt);
        res.extend_from_slice(password);

        if let Some(iteration) = iteration {
            res.extend_from_slice(&iteration.to_le_bytes());
        }

        let mut sha512 = Sha512::new();
        sha512.update(&res);
        let sha_result = sha512.finalize();

        let total_len =
            sha_result.len() + salt.len() + password.len() + iteration.map_or(0, |_| std::mem::size_of::<u64>());
        res = Vec::with_capacity(total_len);
        res.extend_from_slice(&sha_result);
        res.extend_from_slice(salt);
        res.extend_from_slice(password);

        if let Some(iteration) = iteration {
            res.extend_from_slice(&iteration.to_le_bytes());
        }

        let mut keccack512 = Keccak512::new();
        keccack512.update(&res);
        keccack512.finalize().to_vec()
    }

    #[inline]
    fn scrypt(&self, salt: &[u8], password: &[u8], iteration: u64, input: &[u8]) -> Vec<u8> {
        let total_len = input.len() + salt.len() + password.len() + std::mem::size_of::<u64>();
        let mut res = Vec::with_capacity(total_len);
        res.extend_from_slice(input);
        res.extend_from_slice(salt);
        res.extend_from_slice(password);
        res.extend_from_slice(&iteration.to_le_bytes());

        self.scrypt.hash(salt, &res)
    }

    #[inline]
    fn argon2id(&self, salt: &[u8], password: &[u8], iteration: u64, input: &[u8]) -> Vec<u8> {
        let total_len = input.len() + salt.len() + password.len() + std::mem::size_of::<u64>();
        let mut res = Vec::with_capacity(total_len);
        res.extend_from_slice(input);
        res.extend_from_slice(salt);
        res.extend_from_slice(password);
        res.extend_from_slice(&iteration.to_le_bytes());

        self.argon2id.hash(salt, &res)
    }

    #[inline]
    fn balloon_hash(&self, salt: &[u8], password: &[u8], iteration: u64, input: &[u8]) -> Vec<u8> {
        let total_len = input.len() + salt.len() + password.len() + std::mem::size_of::<u64>();
        let mut res = Vec::with_capacity(total_len);
        res.extend_from_slice(input);
        res.extend_from_slice(salt);
        res.extend_from_slice(password);
        res.extend_from_slice(&iteration.to_le_bytes());

        self.balloon_hash.hash(salt, &res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::{
        algorithms::{argon2id::Argon2idImplementation, scrypt::ScryptImplementation},
        sodium_init::initialize,
    };
    use rstest::rstest;

    const SALT: &[u8] = b"saltsaltsaltsalt";

    fn cheap_options(iterations: usize, length: usize) -> SlowKeyOptions {
        SlowKeyOptions::new(
            iterations,
            length,
            &ScryptOptions::new(8, 8, 1),
            &Argon2idOptions::new(32, 2),
            &BalloonHashOptions::new(16, 1),
        )
    }

    fn derive(options: &SlowKeyOptions, salt: &[u8], password: &[u8]) -> Vec<u8> {
        initialize();
        SlowKey::new(options).derive_key(salt, password, &[], 0)
    }

    #[rstest]
    #[case(
        1,
        32,
        SALT,
        b"password",
        "f5c1112a4e52e56873ad17c96d90a28179697a6c2f23fbaae8813722baedd95b"
    )]
    #[case(
        3,
        32,
        SALT,
        b"test",
        "84ab50d3815281ea66e5a05255ddd39f914811274ee7e12fa3cbc9e60c13962d"
    )]
    #[case(3, 32, SALT, b"", "52236b934ff8d0a94ea8e656417f97fe129298388fc436ca56c874dcee939a29")]
    #[case(
        2,
        64,
        SALT,
        b"test",
        "377d2f692d2fc6db45f5f9f76a7ded0dedff22923836c9c50de1f9529058b68308c0f50e3916b61efa2c04b30a51ff7dea4d08fd28f8ebceb2c73d65f9ccf98c"
    )]
    fn derive_matches_known_answer(
        #[case] iterations: usize, #[case] length: usize, #[case] salt: &[u8], #[case] password: &[u8],
        #[case] expected: &str,
    ) {
        assert_eq!(
            hex::encode(derive(&cheap_options(iterations, length), salt, password)),
            expected
        );
    }

    #[test]
    fn derive_changes_with_salt_and_password() {
        let options = cheap_options(2, 32);
        let baseline = derive(&options, SALT, b"test");
        assert_ne!(baseline, derive(&options, b"saltsaltsaltsal2", b"test"));
        assert_ne!(baseline, derive(&options, SALT, b"test2"));
    }

    #[test]
    fn derive_resume_matches_full_run() {
        initialize();

        let options = cheap_options(3, 32);
        let kdf = SlowKey::new(&options);
        let mut first = Vec::new();
        SlowKey::new(&cheap_options(1, 32)).derive_key_with_callback(SALT, b"test", &[], 0, false, |_, data| {
            first = data.clone();
        });

        assert_eq!(
            hex::encode(&first),
            "5b92fd62044bc8aec4cb953cee59394f383a877eba2329c6c3e2d464af99a7c3"
        );
        assert_eq!(
            kdf.derive_key(SALT, b"test", &first, 1),
            kdf.derive_key(SALT, b"test", &[], 0)
        );
    }

    #[test]
    fn derive_sanity_matches_normal_derivation() {
        initialize();

        let options = cheap_options(2, 32);
        let kdf = SlowKey::new(&options);
        let normal = kdf.derive_key(SALT, b"test", &[], 0);
        let checked = kdf.derive_key_with_callback(SALT, b"test", &[], 0, true, |_, _| {});
        assert_eq!(normal, checked);
    }

    #[test]
    fn derive_is_independent_of_kdf_implementation() {
        let libsodium = cheap_options(2, 32);
        let rust_crypto = SlowKeyOptions::new(
            2,
            32,
            &ScryptOptions::new_with_implementation(8, 8, 1, ScryptImplementation::RustCrypto),
            &Argon2idOptions::new_with_implementation(32, 2, Argon2idImplementation::RustCrypto),
            &BalloonHashOptions::new(16, 1),
        );

        assert_eq!(derive(&libsodium, SALT, b"test"), derive(&rust_crypto, SALT, b"test"));
    }

    #[test]
    #[should_panic(expected = "Salt must be")]
    fn derive_rejects_salt_with_wrong_length() {
        initialize();
        let _ = SlowKey::new(&cheap_options(1, 32)).derive_key(b"short", b"test", &[], 0);
    }

    #[test]
    #[should_panic(expected = "iterations")]
    fn options_reject_zero_iterations() {
        let _ = SlowKeyOptions::new(
            0,
            32,
            &ScryptOptions::new(8, 8, 1),
            &Argon2idOptions::new(32, 2),
            &BalloonHashOptions::new(16, 1),
        );
    }

    #[test]
    #[should_panic(expected = "length")]
    fn options_reject_short_length() {
        let _ = SlowKeyOptions::new(
            1,
            8,
            &ScryptOptions::new(8, 8, 1),
            &Argon2idOptions::new(32, 2),
            &BalloonHashOptions::new(16, 1),
        );
    }

    #[test]
    #[should_panic(expected = "length")]
    fn options_reject_long_length() {
        let _ = SlowKeyOptions::new(
            1,
            65,
            &ScryptOptions::new(8, 8, 1),
            &Argon2idOptions::new(32, 2),
            &BalloonHashOptions::new(16, 1),
        );
    }
}
