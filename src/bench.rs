use crate::{
    slowkey::{SlowKey, SlowKeyOptions},
    utils::{
        algorithms::{
            argon2id::{Argon2id, Argon2idImplementation, Argon2idOptions},
            balloon_hash::{BalloonHash, BalloonHashOptions},
            scrypt::{Scrypt, ScryptImplementation, ScryptOptions},
        },
        chacha20poly1305::{ChaCha20Poly1305, Nonce},
        checkpoints::checkpoint::Checkpoint,
        outputs::fingerprint::Fingerprint,
    },
};
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak512;
use std::{fs::File, hint::black_box, io::Write, path::PathBuf, time::Instant};

const HASH_SAMPLES: usize = 20;
const HASH_WARMUP: usize = 3;
const HASH_BATCH_TARGET_NS: u128 = 20_000_000;
const DEFAULT_SLOW_SAMPLES: usize = 5;
const SLOW_WARMUP: usize = 1;

const PASSWORD: [u8; 32] = [
    0x8a, 0x40, 0xd0, 0xce, 0x8b, 0x69, 0x8c, 0x6b, 0xc5, 0xc3, 0xb5, 0x29, 0x80, 0xca, 0x29, 0x99, 0x91, 0xfb, 0xc5,
    0x37, 0x98, 0xbd, 0x2e, 0x71, 0x10, 0x79, 0x8e, 0xef, 0x71, 0x04, 0xa4, 0x6c,
];

pub struct BenchOptions {
    pub csv_path: Option<PathBuf>,
    pub samples: usize,
}

impl Default for BenchOptions {
    fn default() -> Self {
        Self {
            csv_path: None,
            samples: DEFAULT_SLOW_SAMPLES,
        }
    }
}

#[derive(Clone, Debug)]
struct BenchResult {
    name: String,
    algorithm: String,
    implementation: String,
    params: String,
    samples: usize,
    warmup: usize,
    mean_ns: u128,
    median_ns: u128,
    min_ns: u128,
    max_ns: u128,
    stddev_ns: u128,
}

pub fn run(options: BenchOptions) {
    if options.samples == 0 {
        panic!("samples must be greater than 0");
    }

    let salt = SlowKey::DEFAULT_SALT;
    let initial_sha2_input = concat_slices(&[&salt, &PASSWORD]);
    let initial_sha512 = {
        let mut hasher = Sha512::new();
        hasher.update(&initial_sha2_input);
        hasher.finalize().to_vec()
    };
    let initial_double_hash = {
        let opts = default_slowkey_options(
            ScryptImplementation::Libsodium,
            Argon2idImplementation::Libsodium,
            1,
            SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
        );
        SlowKey::new(&opts).double_hash(&salt, &PASSWORD, None, &[])
    };
    let initial_sha3_input = concat_slices(&[&initial_sha512, &salt, &PASSWORD]);
    let first_iteration_kdf_input = concat_iteration_input(&initial_double_hash, &salt, &PASSWORD, 0);
    let iteration_double_hash_input = concat_slices(&[
        &[0x11; SlowKeyOptions::DEFAULT_OUTPUT_SIZE],
        &[0x22; SlowKeyOptions::DEFAULT_OUTPUT_SIZE],
        &[0x33; SlowKeyOptions::DEFAULT_OUTPUT_SIZE],
        &salt,
        &PASSWORD,
        &0u64.to_le_bytes(),
    ]);

    let mut results = Vec::new();

    results.push(bench_fast(
        "SHA2-512/initial",
        "SHA2",
        "",
        &format!("output_bits=512;input_len={}", initial_sha2_input.len()),
        || {
            let mut hasher = Sha512::new();
            hasher.update(black_box(&initial_sha2_input));
            black_box(hasher.finalize());
        },
    ));

    results.push(bench_fast(
        "SHA3-512/initial",
        "SHA3",
        "",
        &format!("output_bits=512;input_len={}", initial_sha3_input.len()),
        || {
            let mut hasher = <Keccak512 as sha3::Digest>::new();
            sha3::Digest::update(&mut hasher, black_box(&initial_sha3_input));
            black_box(sha3::Digest::finalize(hasher));
        },
    ));

    results.push(bench_fast(
        "SHA2-256",
        "SHA2",
        "",
        "output_bits=256;input_len=32",
        || {
            let mut hasher = Sha256::new();
            hasher.update(black_box(&PASSWORD));
            black_box(hasher.finalize());
        },
    ));

    let slowkey_defaults = default_slowkey_options(
        ScryptImplementation::Libsodium,
        Argon2idImplementation::Libsodium,
        1,
        SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
    );
    let slowkey = SlowKey::new(&slowkey_defaults);
    results.push(bench_fast(
        "double-hash/initial",
        "SHA2+SHA3",
        "",
        "sha512_then_keccak512;salt_len=16;password_len=32;iteration=none",
        || {
            black_box(slowkey.double_hash(&salt, &PASSWORD, None, &[]));
        },
    ));

    results.push(bench_fast(
        "double-hash/iteration",
        "SHA2+SHA3",
        "",
        &format!(
            "sha512_then_keccak512;salt_len=16;password_len=32;iteration=0;input_len={}",
            iteration_double_hash_input.len()
        ),
        || {
            black_box(slowkey.double_hash(&salt, &PASSWORD, Some(0), &iteration_double_hash_input));
        },
    ));

    for implementation in [ScryptImplementation::Libsodium, ScryptImplementation::RustCrypto] {
        let opts = ScryptOptions::new_with_implementation(
            ScryptOptions::DEFAULT_LOG_N,
            ScryptOptions::DEFAULT_R,
            ScryptOptions::DEFAULT_P,
            implementation,
        );
        let scrypt = Scrypt::new(SlowKeyOptions::DEFAULT_OUTPUT_SIZE, &opts);
        let implementation_name = scrypt_implementation_name(implementation);
        results.push(bench_slow(
            &format!("Scrypt/{implementation_name}"),
            "Scrypt",
            implementation_name,
            &format!(
                "log_n={};r={};p={};length={};password_len={}",
                opts.log_n(),
                opts.r(),
                opts.p(),
                SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
                first_iteration_kdf_input.len()
            ),
            options.samples,
            || {
                black_box(scrypt.hash(&salt, black_box(&first_iteration_kdf_input)));
            },
        ));
    }

    for implementation in [Argon2idImplementation::Libsodium, Argon2idImplementation::RustCrypto] {
        let opts = Argon2idOptions::new_with_implementation(
            Argon2idOptions::DEFAULT_M_COST,
            Argon2idOptions::DEFAULT_T_COST,
            implementation,
        );
        let argon2id = Argon2id::new(SlowKeyOptions::DEFAULT_OUTPUT_SIZE, &opts);
        let implementation_name = argon2_implementation_name(implementation);
        results.push(bench_slow(
            &format!("Argon2id/{implementation_name}"),
            "Argon2id",
            implementation_name,
            &format!(
                "m_cost={};t_cost={};p_cost={};length={};password_len={}",
                opts.m_cost(),
                opts.t_cost(),
                opts.p_cost(),
                SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
                first_iteration_kdf_input.len()
            ),
            options.samples,
            || {
                black_box(argon2id.hash(&salt, black_box(&first_iteration_kdf_input)));
            },
        ));
    }

    let balloon_opts = BalloonHashOptions::default();
    let balloon_hash = BalloonHash::new(SlowKeyOptions::DEFAULT_OUTPUT_SIZE, &balloon_opts);
    results.push(bench_slow(
        "BalloonHash",
        "BalloonHash",
        "rust-crypto",
        &format!(
            "s_cost={};t_cost={};length={};password_len={}",
            balloon_opts.s_cost(),
            balloon_opts.t_cost(),
            SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
            first_iteration_kdf_input.len()
        ),
        options.samples,
        || {
            black_box(balloon_hash.hash(&salt, black_box(&first_iteration_kdf_input)));
        },
    ));

    for scrypt_implementation in [ScryptImplementation::Libsodium, ScryptImplementation::RustCrypto] {
        for argon2_implementation in [Argon2idImplementation::Libsodium, Argon2idImplementation::RustCrypto] {
            let opts = default_slowkey_options(
                scrypt_implementation,
                argon2_implementation,
                1,
                SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
            );
            let slowkey = SlowKey::new(&opts);
            let name = format!(
                "SlowKey/{}/{}",
                scrypt_implementation_name(scrypt_implementation),
                argon2_implementation_name(argon2_implementation)
            );
            results.push(bench_slow(
                &name,
                "SlowKey",
                &format!(
                    "scrypt={};argon2id={}",
                    scrypt_implementation_name(scrypt_implementation),
                    argon2_implementation_name(argon2_implementation)
                ),
                &slowkey_params(&opts, false),
                options.samples,
                || {
                    black_box(slowkey.derive_key(&salt, &PASSWORD, &[], 0));
                },
            ));
        }
    }

    let two_iteration_opts = default_slowkey_options(
        ScryptImplementation::Libsodium,
        Argon2idImplementation::Libsodium,
        2,
        SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
    );
    let two_iteration_slowkey = SlowKey::new(&two_iteration_opts);
    results.push(bench_slow(
        "SlowKey/libsodium/libsodium/iterations=2",
        "SlowKey",
        "scrypt=libsodium;argon2id=libsodium",
        &slowkey_params(&two_iteration_opts, false),
        options.samples,
        || {
            black_box(two_iteration_slowkey.derive_key(&salt, &PASSWORD, &[], 0));
        },
    ));

    let resume_setup_opts = default_slowkey_options(
        ScryptImplementation::Libsodium,
        Argon2idImplementation::Libsodium,
        1,
        SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
    );
    let resume_offset_data = SlowKey::new(&resume_setup_opts).derive_key(&salt, &PASSWORD, &[], 0);
    let resume_opts = default_slowkey_options(
        ScryptImplementation::Libsodium,
        Argon2idImplementation::Libsodium,
        2,
        SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
    );
    let resume_slowkey = SlowKey::new(&resume_opts);
    results.push(bench_slow(
        "SlowKey/resume",
        "SlowKey",
        "scrypt=libsodium;argon2id=libsodium",
        &format!("{};offset=1", slowkey_params(&resume_opts, false)),
        options.samples,
        || {
            black_box(resume_slowkey.derive_key(&salt, &PASSWORD, &resume_offset_data, 1));
        },
    ));

    let sanity_opts = default_slowkey_options(
        ScryptImplementation::Libsodium,
        Argon2idImplementation::Libsodium,
        1,
        SlowKeyOptions::DEFAULT_OUTPUT_SIZE,
    );
    let sanity_slowkey = SlowKey::new(&sanity_opts);
    results.push(bench_slow(
        "SlowKey/sanity",
        "SlowKey",
        "scrypt=libsodium;argon2id=libsodium",
        &slowkey_params(&sanity_opts, true),
        options.samples,
        || {
            black_box(sanity_slowkey.derive_key_with_callback(&salt, &PASSWORD, &[], 0, true, |_, _| {}));
        },
    ));

    results.push(bench_fast(
        "Fingerprint",
        "SHA2",
        "",
        "sha256;options_json+salt+password",
        || {
            black_box(Fingerprint::from_data(&slowkey_defaults, &salt, &PASSWORD));
        },
    ));

    results.push(bench_fast(
        "CheckpointHash",
        "SHA2",
        "",
        "sha256;iteration+data+prev_data",
        || {
            black_box(Checkpoint::hash(1, &PASSWORD, Some(&PASSWORD)));
        },
    ));

    let cipher = ChaCha20Poly1305::new(&PASSWORD);
    results.push(bench_fast(
        "ChaCha20Poly1305/encrypt",
        "ChaCha20Poly1305",
        "",
        "key_len=32;payload_len=32",
        || {
            black_box(cipher.encrypt_raw(Nonce::Random, &PASSWORD));
        },
    ));

    let ciphertext = cipher.encrypt_raw(Nonce::Random, &PASSWORD);
    results.push(bench_fast(
        "ChaCha20Poly1305/decrypt",
        "ChaCha20Poly1305",
        "",
        "key_len=32;payload_len=32",
        || {
            black_box(cipher.decrypt_raw(black_box(&ciphertext)));
        },
    ));

    let csv = results_to_csv(&results);
    print!("{csv}");

    if let Some(path) = options.csv_path {
        let mut file =
            File::create(&path).unwrap_or_else(|err| panic!("Failed to create CSV file {}: {err}", path.display()));
        file.write_all(csv.as_bytes())
            .unwrap_or_else(|err| panic!("Failed to write CSV file {}: {err}", path.display()));
        eprintln!("Wrote CSV results to {}", path.display());
    }
}

fn concat_slices(parts: &[&[u8]]) -> Vec<u8> {
    let mut output = Vec::with_capacity(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        output.extend_from_slice(part);
    }
    output
}

fn concat_iteration_input(prev: &[u8], salt: &[u8], password: &[u8], iteration: u64) -> Vec<u8> {
    concat_slices(&[prev, salt, password, &iteration.to_le_bytes()])
}

fn default_slowkey_options(
    scrypt_implementation: ScryptImplementation, argon2_implementation: Argon2idImplementation, iterations: usize,
    length: usize,
) -> SlowKeyOptions {
    SlowKeyOptions {
        iterations,
        length,
        scrypt: ScryptOptions::new_with_implementation(
            ScryptOptions::DEFAULT_LOG_N,
            ScryptOptions::DEFAULT_R,
            ScryptOptions::DEFAULT_P,
            scrypt_implementation,
        ),
        argon2id: Argon2idOptions::new_with_implementation(
            Argon2idOptions::DEFAULT_M_COST,
            Argon2idOptions::DEFAULT_T_COST,
            argon2_implementation,
        ),
        balloon_hash: BalloonHashOptions::default(),
    }
}

fn slowkey_params(opts: &SlowKeyOptions, sanity: bool) -> String {
    format!(
        "iterations={};length={};scrypt_log_n={};scrypt_r={};scrypt_p={};argon2_m_cost={};argon2_t_cost={};balloon_s_cost={};balloon_t_cost={};sanity={}",
        opts.iterations,
        opts.length,
        opts.scrypt.log_n(),
        opts.scrypt.r(),
        opts.scrypt.p(),
        opts.argon2id.m_cost(),
        opts.argon2id.t_cost(),
        opts.balloon_hash.s_cost(),
        opts.balloon_hash.t_cost(),
        sanity
    )
}

fn scrypt_implementation_name(implementation: ScryptImplementation) -> &'static str {
    match implementation {
        ScryptImplementation::Libsodium => "libsodium",
        ScryptImplementation::RustCrypto => "rust-crypto",
    }
}

fn argon2_implementation_name(implementation: Argon2idImplementation) -> &'static str {
    match implementation {
        Argon2idImplementation::Libsodium => "libsodium",
        Argon2idImplementation::RustCrypto => "rust-crypto",
    }
}

fn bench_fast(name: &str, algorithm: &str, implementation: &str, params: &str, mut f: impl FnMut()) -> BenchResult {
    eprintln!("Benchmarking {name}...");
    let batch = calibrate_batch(&mut f);
    for _ in 0..HASH_WARMUP {
        run_batch(batch, &mut f);
    }

    let mut samples_ns = Vec::with_capacity(HASH_SAMPLES);
    for _ in 0..HASH_SAMPLES {
        let elapsed = run_batch(batch, &mut f);
        samples_ns.push(elapsed / batch as u128);
    }

    result_from_samples(
        name,
        algorithm,
        implementation,
        params,
        HASH_SAMPLES,
        HASH_WARMUP,
        &samples_ns,
    )
}

fn bench_slow(
    name: &str, algorithm: &str, implementation: &str, params: &str, samples: usize, mut f: impl FnMut(),
) -> BenchResult {
    eprintln!("Benchmarking {name}...");
    for _ in 0..SLOW_WARMUP {
        f();
    }

    let mut samples_ns = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        f();
        samples_ns.push(start.elapsed().as_nanos());
    }

    result_from_samples(
        name,
        algorithm,
        implementation,
        params,
        samples,
        SLOW_WARMUP,
        &samples_ns,
    )
}

fn calibrate_batch(f: &mut impl FnMut()) -> u64 {
    let mut batch = 1u64;
    loop {
        let elapsed = run_batch(batch, f);
        if elapsed >= HASH_BATCH_TARGET_NS || batch >= 1 << 20 {
            return batch;
        }
        batch *= 2;
    }
}

fn run_batch(batch: u64, f: &mut impl FnMut()) -> u128 {
    let start = Instant::now();
    for _ in 0..batch {
        f();
    }
    start.elapsed().as_nanos()
}

fn result_from_samples(
    name: &str, algorithm: &str, implementation: &str, params: &str, samples: usize, warmup: usize, samples_ns: &[u128],
) -> BenchResult {
    let stats = summarize(samples_ns);
    eprintln!(
        "  {name}: median={}  mean={}  min={}  max={}",
        format_duration_ns(stats.median_ns),
        format_duration_ns(stats.mean_ns),
        format_duration_ns(stats.min_ns),
        format_duration_ns(stats.max_ns)
    );

    BenchResult {
        name: name.to_string(),
        algorithm: algorithm.to_string(),
        implementation: implementation.to_string(),
        params: params.to_string(),
        samples,
        warmup,
        mean_ns: stats.mean_ns,
        median_ns: stats.median_ns,
        min_ns: stats.min_ns,
        max_ns: stats.max_ns,
        stddev_ns: stats.stddev_ns,
    }
}

struct SampleStats {
    mean_ns: u128,
    median_ns: u128,
    min_ns: u128,
    max_ns: u128,
    stddev_ns: u128,
}

fn summarize(samples_ns: &[u128]) -> SampleStats {
    assert!(!samples_ns.is_empty());

    let mut sorted = samples_ns.to_vec();
    sorted.sort_unstable();

    let min_ns = sorted[0];
    let max_ns = sorted[sorted.len() - 1];
    let median_ns = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2]
    } else {
        (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2
    };

    let sum: u128 = sorted.iter().sum();
    let mean_ns = sum / sorted.len() as u128;
    let stddev_ns = if sorted.len() == 1 {
        0
    } else {
        let mean = mean_ns as f64;
        let variance = sorted
            .iter()
            .map(|value| {
                let delta = *value as f64 - mean;
                delta * delta
            })
            .sum::<f64>()
            / (sorted.len() - 1) as f64;
        variance.sqrt().round() as u128
    };

    SampleStats {
        mean_ns,
        median_ns,
        min_ns,
        max_ns,
        stddev_ns,
    }
}

fn format_duration_ns(ns: u128) -> String {
    if ns >= 1_000_000_000 {
        format!("{:.3} s", ns as f64 / 1_000_000_000.0)
    } else if ns >= 1_000_000 {
        format!("{:.3} ms", ns as f64 / 1_000_000.0)
    } else if ns >= 1_000 {
        format!("{:.3} us", ns as f64 / 1_000.0)
    } else {
        format!("{ns} ns")
    }
}

fn results_to_csv(results: &[BenchResult]) -> String {
    let mut output =
        String::from("name,algorithm,implementation,params,samples,warmup,mean_ns,median_ns,min_ns,max_ns,stddev_ns\n");
    for result in results {
        output.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&result.name),
            csv_escape(&result.algorithm),
            csv_escape(&result.implementation),
            csv_escape(&result.params),
            result.samples,
            result.warmup,
            result.mean_ns,
            result.median_ns,
            result.min_ns,
            result.max_ns,
            result.stddev_ns
        ));
    }
    output
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_odd_sample_count() {
        let stats = summarize(&[30, 10, 20]);
        assert_eq!(stats.min_ns, 10);
        assert_eq!(stats.max_ns, 30);
        assert_eq!(stats.median_ns, 20);
        assert_eq!(stats.mean_ns, 20);
    }

    #[test]
    fn summarize_even_sample_count() {
        let stats = summarize(&[10, 20, 30, 40]);
        assert_eq!(stats.median_ns, 25);
        assert_eq!(stats.mean_ns, 25);
    }

    #[test]
    fn format_duration_uses_readable_units() {
        assert_eq!(format_duration_ns(95), "95 ns");
        assert_eq!(format_duration_ns(1_230), "1.230 us");
        assert_eq!(format_duration_ns(2_224_939_792), "2.225 s");
    }

    #[test]
    fn csv_is_stable_and_escaped() {
        let csv = results_to_csv(&[BenchResult {
            name: "SlowKey/libsodium/libsodium".to_string(),
            algorithm: "SlowKey".to_string(),
            implementation: "scrypt=libsodium;argon2id=libsodium".to_string(),
            params: "iterations=1;length=32".to_string(),
            samples: 5,
            warmup: 1,
            mean_ns: 10,
            median_ns: 9,
            min_ns: 8,
            max_ns: 12,
            stddev_ns: 1,
        }]);

        assert_eq!(
            csv,
            "name,algorithm,implementation,params,samples,warmup,mean_ns,median_ns,min_ns,max_ns,stddev_ns\n\
SlowKey/libsodium/libsodium,SlowKey,scrypt=libsodium;argon2id=libsodium,iterations=1;length=32,5,1,10,9,8,12,1\n"
        );
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
    }
}
