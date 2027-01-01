#[cfg(target_arch = "aarch64")]
use super::scrypt_block_mix::scrypt_block_mix_xor;
use super::scrypt_block_mix::{scrypt_block_mix, shuffle_in, shuffle_out};
use libsodium_sys;
use pbkdf2::pbkdf2_hmac;
use scrypt::Params as ScryptParams;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::cell::RefCell;

#[derive(PartialEq, Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ScryptImplementation {
    #[serde(rename = "libsodium")]
    Libsodium,
    #[serde(rename = "rust-crypto")]
    RustCrypto,
}

#[derive(PartialEq, Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ScryptOptions {
    log_n: u8,
    r: u32,
    p: u32,
    #[serde(default = "default_scrypt_implementation")]
    implementation: ScryptImplementation,
}

fn default_scrypt_implementation() -> ScryptImplementation {
    ScryptImplementation::Libsodium
}

impl ScryptOptions {
    pub const MIN_LOG_N: u8 = 1;
    pub const MAX_LOG_N: u8 = 63;
    pub const DEFAULT_LOG_N: u8 = 20; // 2^20 = 1,048,576

    pub const MIN_R: u32 = 0;
    pub const MAX_R: u32 = u32::MAX;
    pub const DEFAULT_R: u32 = 8;

    pub const MIN_P: u32 = 0;
    pub const MAX_P: u32 = u32::MAX;
    pub const DEFAULT_P: u32 = 1;

    pub fn new(log_n: u8, r: u32, p: u32) -> Self {
        Self::new_with_implementation(log_n, r, p, ScryptImplementation::Libsodium)
    }

    pub fn new_with_implementation(log_n: u8, r: u32, p: u32, implementation: ScryptImplementation) -> Self {
        if !(Self::MIN_LOG_N..=Self::MAX_LOG_N).contains(&log_n) {
            panic!("Invalid log_n");
        }

        // Note that there is no need to check if either r or p are in bounds, since both are bound by the maximum
        // and the minimum values for this type

        Self {
            log_n,
            r,
            p,
            implementation,
        }
    }

    pub fn log_n(&self) -> u8 {
        self.log_n
    }

    pub fn n(&self) -> u64 {
        1u64 << self.log_n
    }

    pub fn r(&self) -> u32 {
        self.r
    }

    pub fn p(&self) -> u32 {
        self.p
    }

    pub fn implementation(&self) -> ScryptImplementation {
        self.implementation
    }

    // Fixed parameters matching current defaults used for file key hardening
    pub const HARDENING_DEFAULT: ScryptOptions = ScryptOptions {
        log_n: 20,
        r: 8,
        p: 1,
        implementation: ScryptImplementation::Libsodium,
    };
}

impl Default for ScryptOptions {
    fn default() -> Self {
        Self {
            log_n: Self::DEFAULT_LOG_N,
            r: Self::DEFAULT_R,
            p: Self::DEFAULT_P,
            implementation: ScryptImplementation::Libsodium,
        }
    }
}

pub struct Scrypt {
    length: usize,
    opts: ScryptOptions,
}

impl Scrypt {
    pub fn new(length: usize, opts: &ScryptOptions) -> Self {
        Self { length, opts: *opts }
    }

    pub fn hash(&self, salt: &[u8], password: &[u8]) -> Vec<u8> {
        match self.opts.implementation {
            ScryptImplementation::Libsodium => self.hash_libsodium(salt, password),
            ScryptImplementation::RustCrypto => self.hash_rust_crypto(salt, password),
        }
    }

    fn hash_libsodium(&self, salt: &[u8], password: &[u8]) -> Vec<u8> {
        let mut dk = vec![0; self.length];

        unsafe {
            let ret = libsodium_sys::crypto_pwhash_scryptsalsa208sha256_ll(
                password.as_ptr(),
                password.len(),
                salt.as_ptr(),
                salt.len(),
                self.opts.n(),
                self.opts.r,
                self.opts.p,
                dk.as_mut_ptr(),
                dk.len(),
            );

            if ret != 0 {
                panic!("crypto_pwhash_scryptsalsa208sha256_ll failed with: {ret}");
            }
        }

        dk.to_vec()
    }

    fn hash_rust_crypto(&self, salt: &[u8], password: &[u8]) -> Vec<u8> {
        let mut dk = vec![0; self.length];

        // log_n is validated in ScryptOptions::new
        let log_n: u8 = self.opts.log_n;

        ScryptParams::new(log_n, self.opts.r, self.opts.p).expect("Invalid scrypt parameters");

        scrypt_with_workspace(password, salt, log_n, self.opts.r, self.opts.p, &mut dk);

        dk.to_vec()
    }
}

struct ScryptWorkspace {
    b: Vec<u8>,
    v: Vec<u8>,
    t: Vec<u8>,
}

thread_local! {
    static SCRYPT_WORKSPACE: RefCell<ScryptWorkspace> = const {
        RefCell::new(ScryptWorkspace {
            b: Vec::new(),
            v: Vec::new(),
            t: Vec::new(),
        })
    };
}

fn scrypt_with_workspace(password: &[u8], salt: &[u8], log_n: u8, r: u32, p: u32, output: &mut [u8]) {
    let n = 1 << log_n;
    let r128 = (r as usize) * 128;
    let pr128 = (p as usize) * r128;
    let nr128 = n * r128;

    SCRYPT_WORKSPACE.with(|workspace| {
        let mut workspace = workspace.borrow_mut();
        resize_buffer(&mut workspace.b, pr128);
        resize_buffer(&mut workspace.v, nr128);
        resize_buffer(&mut workspace.t, r128);

        pbkdf2_hmac::<Sha256>(password, salt, 1, &mut workspace.b);

        let ScryptWorkspace { b, v, t } = &mut *workspace;
        for chunk in b.chunks_mut(r128) {
            scrypt_ro_mix(chunk, v, t, n);
        }

        pbkdf2_hmac::<Sha256>(password, b, 1, output);
    });
}

fn resize_buffer(buffer: &mut Vec<u8>, len: usize) {
    if buffer.len() != len {
        buffer.resize(len, 0);
    }
}

fn scrypt_ro_mix(b: &mut [u8], v: &mut [u8], t: &mut [u8], n: usize) {
    fn integerify(x: &[u8], n: usize) -> usize {
        let mask = n - 1;
        let t = u32::from_le_bytes(x[x.len() - 64..x.len() - 60].try_into().expect("incorrect length"));
        (t as usize) & mask
    }

    let len = b.len();
    shuffle_in(b);

    for chunk in v.chunks_mut(len) {
        chunk.copy_from_slice(b);
        scrypt_block_mix(chunk, b);
    }

    for _ in 0..n {
        let j = integerify(b, n);
        let vj = &v[j * len..(j + 1) * len];
        prefetch_read(vj);
        #[cfg(target_arch = "aarch64")]
        {
            scrypt_block_mix_xor(b, vj, t);
            b.copy_from_slice(t);
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            xor(b, vj, t);
            scrypt_block_mix(t, b);
        }
    }

    shuffle_out(b);
}

#[cfg(not(target_arch = "aarch64"))]
fn xor(x: &[u8], y: &[u8], output: &mut [u8]) {
    for ((out, &x_i), &y_i) in output.iter_mut().zip(x.iter()).zip(y.iter()) {
        *out = x_i ^ y_i;
    }
}

#[inline(always)]
fn prefetch_read(bytes: &[u8]) {
    #[cfg(target_arch = "aarch64")]
    {
        let ptr = bytes.as_ptr();
        let mut offset = 0;
        while offset < bytes.len() {
            unsafe {
                core::arch::asm!(
                    "prfm pldl1keep, [{ptr}]",
                    ptr = in(reg) ptr.add(offset),
                    options(nostack, preserves_flags, readonly)
                );
            }
            offset += 128;
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    // RustCrypto implementation tests
    #[case(&Vec::new(), &Vec::new(), 64, &ScryptOptions::new_with_implementation(ScryptOptions::DEFAULT_LOG_N, ScryptOptions::DEFAULT_R, ScryptOptions::DEFAULT_P, ScryptImplementation::RustCrypto), "d436cba148427322d47a09a84b9bbb64d5ff086545170518711f3ec6936124e0383b3f47409e0329776231b295df5038ab07b096b8717718fd6f092195bfb03a")]
    #[case(b"salt", b"", 64, &ScryptOptions { log_n: 15, r: 8, p: 1, implementation: ScryptImplementation::RustCrypto }, "6e6d0720a5766a2f99679af8dbf78794d8cfe4c2b658ec82a1d005c0d54582846583ccf105fa66271ad7907868b4e3f5bb61f12b427fe0dd2c75df55afce74c1")]
    #[case(b"salt", b"test", 64, &ScryptOptions::new_with_implementation(ScryptOptions::DEFAULT_LOG_N, ScryptOptions::DEFAULT_R, ScryptOptions::DEFAULT_P, ScryptImplementation::RustCrypto), "c91328bf58e9904c6c3aa15b26178b7ff03caf4eab382e3b9e1a335fb487c775b64ff03b82391a33b655047a632391b6216b98b2595cd82e89eaa1d9c8c2ccf5")]
    #[case(b"salt", b"test", 32, &ScryptOptions::new_with_implementation(ScryptOptions::DEFAULT_LOG_N, ScryptOptions::DEFAULT_R, ScryptOptions::DEFAULT_P, ScryptImplementation::RustCrypto), "c91328bf58e9904c6c3aa15b26178b7ff03caf4eab382e3b9e1a335fb487c775")]
    #[case(b"salt", b"test", 16, &ScryptOptions::new_with_implementation(ScryptOptions::DEFAULT_LOG_N, ScryptOptions::DEFAULT_R, ScryptOptions::DEFAULT_P, ScryptImplementation::RustCrypto), "c91328bf58e9904c6c3aa15b26178b7f")]
    #[case(b"salt", b"test", 64, &ScryptOptions::new_with_implementation(12, 8, 2, ScryptImplementation::RustCrypto), "3ed57e6edeae5e46f2932b6d22e0a73e47ff22c66d3acab5f0488cda26297425693b2d5cbd463c3521c8132056fb801997b915a9f8d051948a430142c7aa5855")]
    #[case(b"salt", b"test", 32, &ScryptOptions::new_with_implementation(12, 8, 2, ScryptImplementation::RustCrypto), "3ed57e6edeae5e46f2932b6d22e0a73e47ff22c66d3acab5f0488cda26297425")]
    #[case(b"salt", b"test", 16, &ScryptOptions::new_with_implementation(12, 8, 2, ScryptImplementation::RustCrypto), "3ed57e6edeae5e46f2932b6d22e0a73e")]
    #[case(b"salt", b"test", 64, &ScryptOptions::new_with_implementation(12, 16, 1, ScryptImplementation::RustCrypto), "107a4e74f205207f82c8fd0f8a4a5fbe3a485fb9509e1b839d9cb98d63649354a0d56eaad6340f2c1e92dd25a6883b51f9806b6c7980c60c1b290b96dbceec45")]
    #[case(b"salt", b"test", 32, &ScryptOptions::new_with_implementation(12, 16, 1, ScryptImplementation::RustCrypto), "107a4e74f205207f82c8fd0f8a4a5fbe3a485fb9509e1b839d9cb98d63649354")]
    #[case(b"salt", b"test", 16, &ScryptOptions::new_with_implementation(12, 16, 1, ScryptImplementation::RustCrypto), "107a4e74f205207f82c8fd0f8a4a5fbe")]
    // Libsodium implementation tests (duplicated with same expected results)
    #[case(&Vec::new(), &Vec::new(), 64, &ScryptOptions::new_with_implementation(ScryptOptions::DEFAULT_LOG_N, ScryptOptions::DEFAULT_R, ScryptOptions::DEFAULT_P, ScryptImplementation::Libsodium), "d436cba148427322d47a09a84b9bbb64d5ff086545170518711f3ec6936124e0383b3f47409e0329776231b295df5038ab07b096b8717718fd6f092195bfb03a")]
    #[case(b"salt", b"", 64, &ScryptOptions { log_n: 15, r: 8, p: 1, implementation: ScryptImplementation::Libsodium }, "6e6d0720a5766a2f99679af8dbf78794d8cfe4c2b658ec82a1d005c0d54582846583ccf105fa66271ad7907868b4e3f5bb61f12b427fe0dd2c75df55afce74c1")]
    #[case(b"salt", b"test", 64, &ScryptOptions::new_with_implementation(ScryptOptions::DEFAULT_LOG_N, ScryptOptions::DEFAULT_R, ScryptOptions::DEFAULT_P, ScryptImplementation::Libsodium), "c91328bf58e9904c6c3aa15b26178b7ff03caf4eab382e3b9e1a335fb487c775b64ff03b82391a33b655047a632391b6216b98b2595cd82e89eaa1d9c8c2ccf5")]
    #[case(b"salt", b"test", 32, &ScryptOptions::new_with_implementation(ScryptOptions::DEFAULT_LOG_N, ScryptOptions::DEFAULT_R, ScryptOptions::DEFAULT_P, ScryptImplementation::Libsodium), "c91328bf58e9904c6c3aa15b26178b7ff03caf4eab382e3b9e1a335fb487c775")]
    #[case(b"salt", b"test", 16, &ScryptOptions::new_with_implementation(ScryptOptions::DEFAULT_LOG_N, ScryptOptions::DEFAULT_R, ScryptOptions::DEFAULT_P, ScryptImplementation::Libsodium), "c91328bf58e9904c6c3aa15b26178b7f")]
    #[case(b"salt", b"test", 64, &ScryptOptions::new_with_implementation(12, 8, 2, ScryptImplementation::Libsodium), "3ed57e6edeae5e46f2932b6d22e0a73e47ff22c66d3acab5f0488cda26297425693b2d5cbd463c3521c8132056fb801997b915a9f8d051948a430142c7aa5855")]
    #[case(b"salt", b"test", 32, &ScryptOptions::new_with_implementation(12, 8, 2, ScryptImplementation::Libsodium), "3ed57e6edeae5e46f2932b6d22e0a73e47ff22c66d3acab5f0488cda26297425")]
    #[case(b"salt", b"test", 16, &ScryptOptions::new_with_implementation(12, 8, 2, ScryptImplementation::Libsodium), "3ed57e6edeae5e46f2932b6d22e0a73e")]
    #[case(b"salt", b"test", 64, &ScryptOptions::new_with_implementation(12, 16, 1, ScryptImplementation::Libsodium), "107a4e74f205207f82c8fd0f8a4a5fbe3a485fb9509e1b839d9cb98d63649354a0d56eaad6340f2c1e92dd25a6883b51f9806b6c7980c60c1b290b96dbceec45")]
    #[case(b"salt", b"test", 32, &ScryptOptions::new_with_implementation(12, 16, 1, ScryptImplementation::Libsodium), "107a4e74f205207f82c8fd0f8a4a5fbe3a485fb9509e1b839d9cb98d63649354")]
    #[case(b"salt", b"test", 16, &ScryptOptions::new_with_implementation(12, 16, 1, ScryptImplementation::Libsodium), "107a4e74f205207f82c8fd0f8a4a5fbe")]

    fn scrypt_test(
        #[case] salt: &[u8], #[case] password: &[u8], #[case] length: usize, #[case] opts: &ScryptOptions,
        #[case] expected: &str,
    ) {
        use crate::utils::sodium_init::initialize;
        initialize();

        let scrypt = Scrypt::new(length, opts);
        let key = scrypt.hash(salt, password);

        assert_eq!(hex::encode(key), expected);
    }
}
