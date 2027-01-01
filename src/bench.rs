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
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    hint::black_box,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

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
            let mut hasher = Keccak512::new();
            hasher.update(black_box(&initial_sha3_input));
            black_box(hasher.finalize());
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

    eprint!("{}", recommendation(&results));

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

pub fn compare(baseline_path: &Path, candidate_path: &Path) {
    let baseline = read_csv(baseline_path);
    let candidate = read_csv(candidate_path);
    print!(
        "{}",
        comparison_table(baseline_path, candidate_path, &baseline, &candidate)
    );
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

fn read_csv(path: &Path) -> Vec<BenchResult> {
    let contents =
        fs::read_to_string(path).unwrap_or_else(|err| panic!("Failed to read CSV file {}: {err}", path.display()));
    parse_csv(&contents).unwrap_or_else(|err| panic!("Failed to parse CSV file {}: {err}", path.display()))
}

fn parse_csv(contents: &str) -> Result<Vec<BenchResult>, String> {
    let mut lines = contents.lines().filter(|line| !line.is_empty());
    let header = lines.next().ok_or_else(|| "CSV file is empty".to_string())?;
    if header != "name,algorithm,implementation,params,samples,warmup,mean_ns,median_ns,min_ns,max_ns,stddev_ns" {
        return Err(format!("unexpected CSV header: {header}"));
    }

    let mut results = Vec::new();
    for (index, line) in lines.enumerate() {
        let fields = parse_csv_line(line).map_err(|err| format!("line {}: {err}", index + 2))?;
        if fields.len() != 11 {
            return Err(format!(
                "line {}: expected 11 columns, found {}",
                index + 2,
                fields.len()
            ));
        }

        results.push(BenchResult {
            name: fields[0].clone(),
            algorithm: fields[1].clone(),
            implementation: fields[2].clone(),
            params: fields[3].clone(),
            samples: parse_usize(&fields[4], index + 2, "samples")?,
            warmup: parse_usize(&fields[5], index + 2, "warmup")?,
            mean_ns: parse_u128(&fields[6], index + 2, "mean_ns")?,
            median_ns: parse_u128(&fields[7], index + 2, "median_ns")?,
            min_ns: parse_u128(&fields[8], index + 2, "min_ns")?,
            max_ns: parse_u128(&fields[9], index + 2, "max_ns")?,
            stddev_ns: parse_u128(&fields[10], index + 2, "stddev_ns")?,
        });
    }

    if results.is_empty() {
        return Err("CSV file contains no benchmark rows".to_string());
    }

    Ok(results)
}

fn parse_csv_line(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            },
            '"' => in_quotes = true,
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            },
            _ => current.push(ch),
        }
    }

    if in_quotes {
        return Err("unterminated quoted field".to_string());
    }

    fields.push(current);
    Ok(fields)
}

fn parse_usize(value: &str, line: usize, column: &str) -> Result<usize, String> {
    value
        .parse()
        .map_err(|_| format!("line {line}: invalid {column} value '{value}'"))
}

fn parse_u128(value: &str, line: usize, column: &str) -> Result<u128, String> {
    value
        .parse()
        .map_err(|_| format!("line {line}: invalid {column} value '{value}'"))
}

fn comparison_table(
    baseline_path: &Path, candidate_path: &Path, baseline: &[BenchResult], candidate: &[BenchResult],
) -> String {
    let mut candidate_by_name = candidate
        .iter()
        .map(|result| (result.name.as_str(), result))
        .collect::<BTreeMap<_, _>>();

    let mut rows = Vec::new();
    for baseline_result in baseline {
        match candidate_by_name.remove(baseline_result.name.as_str()) {
            Some(candidate_result) => {
                if baseline_result.params != candidate_result.params
                    || baseline_result.samples != candidate_result.samples
                {
                    eprintln!(
                        "Warning: {} has different params or sample counts between the two CSV files",
                        baseline_result.name
                    );
                }
                rows.push(ComparisonRow::matched(baseline_result, candidate_result));
            },
            None => rows.push(ComparisonRow::missing_candidate(baseline_result)),
        }
    }

    for candidate_result in candidate_by_name.into_values() {
        rows.push(ComparisonRow::missing_baseline(candidate_result));
    }

    let name_width = rows
        .iter()
        .map(|row| row.name.len())
        .max()
        .unwrap_or(4)
        .max("name".len());
    let baseline_width = column_width("baseline", rows.iter().map(|row| row.baseline.as_str()));
    let candidate_width = column_width("candidate", rows.iter().map(|row| row.candidate.as_str()));
    let delta_width = column_width("delta", rows.iter().map(|row| row.delta.as_str()));
    let change_width = column_width("change", rows.iter().map(|row| row.change.as_str()));

    let mut output = String::new();
    output.push_str(&format!(
        "Comparing median times\nbaseline:  {}\ncandidate: {}\nNegative values mean the candidate is faster.\n\n",
        baseline_path.display(),
        candidate_path.display()
    ));
    output.push_str(&format!(
        "{:<name_width$}  {:>baseline_width$}  {:>candidate_width$}  {:>delta_width$}  {:>change_width$}\n",
        "name", "baseline", "candidate", "delta", "change"
    ));
    output.push_str(&format!(
        "{:-<name_width$}  {:-<baseline_width$}  {:-<candidate_width$}  {:-<delta_width$}  {:-<change_width$}\n",
        "", "", "", "", ""
    ));

    for row in rows {
        output.push_str(&format!(
            "{:<name_width$}  {:>baseline_width$}  {:>candidate_width$}  {:>delta_width$}  {:>change_width$}\n",
            row.name, row.baseline, row.candidate, row.delta, row.change
        ));
    }

    output
}

fn column_width<'a>(header: &str, values: impl Iterator<Item = &'a str>) -> usize {
    values.map(str::len).max().unwrap_or(0).max(header.len())
}

struct ComparisonRow {
    name: String,
    baseline: String,
    candidate: String,
    delta: String,
    change: String,
}

impl ComparisonRow {
    fn matched(baseline: &BenchResult, candidate: &BenchResult) -> Self {
        let delta_ns = candidate.median_ns as i128 - baseline.median_ns as i128;
        Self {
            name: baseline.name.clone(),
            baseline: format_duration_ns(baseline.median_ns),
            candidate: format_duration_ns(candidate.median_ns),
            delta: format_delta_ns(delta_ns),
            change: format_delta_pct(baseline.median_ns, candidate.median_ns),
        }
    }

    fn missing_candidate(baseline: &BenchResult) -> Self {
        Self {
            name: baseline.name.clone(),
            baseline: format_duration_ns(baseline.median_ns),
            candidate: "-".to_string(),
            delta: "-".to_string(),
            change: "missing".to_string(),
        }
    }

    fn missing_baseline(candidate: &BenchResult) -> Self {
        Self {
            name: candidate.name.clone(),
            baseline: "-".to_string(),
            candidate: format_duration_ns(candidate.median_ns),
            delta: "-".to_string(),
            change: "new".to_string(),
        }
    }
}

fn format_delta_ns(delta_ns: i128) -> String {
    if delta_ns == 0 {
        "0 ns".to_string()
    } else if delta_ns > 0 {
        format!("+{}", format_duration_ns(delta_ns as u128))
    } else {
        format!("-{}", format_duration_ns(delta_ns.unsigned_abs()))
    }
}

fn format_delta_pct(baseline_ns: u128, candidate_ns: u128) -> String {
    if baseline_ns == 0 {
        "n/a".to_string()
    } else {
        let pct = (candidate_ns as f64 - baseline_ns as f64) / baseline_ns as f64 * 100.0;
        format!("{pct:+.2}%")
    }
}

fn recommendation(results: &[BenchResult]) -> String {
    let scrypt_libsodium = result_by_name(results, "Scrypt/libsodium");
    let scrypt_rust_crypto = result_by_name(results, "Scrypt/rust-crypto");
    let argon2_libsodium = result_by_name(results, "Argon2id/libsodium");
    let argon2_rust_crypto = result_by_name(results, "Argon2id/rust-crypto");
    let balloon = result_by_name(results, "BalloonHash");

    let slowkey_combos = [
        result_by_name(results, "SlowKey/libsodium/libsodium"),
        result_by_name(results, "SlowKey/libsodium/rust-crypto"),
        result_by_name(results, "SlowKey/rust-crypto/libsodium"),
        result_by_name(results, "SlowKey/rust-crypto/rust-crypto"),
    ];
    let default_slowkey = slowkey_combos[0];
    let fastest_slowkey = *slowkey_combos
        .iter()
        .min_by_key(|result| result.median_ns)
        .expect("SlowKey combinations");

    let recommended_scrypt = faster_result(scrypt_libsodium, scrypt_rust_crypto);
    let recommended_argon2 = faster_result(argon2_libsodium, argon2_rust_crypto);
    let limiter = iteration_limiter(recommended_scrypt, recommended_argon2, balloon);
    let flags = recommended_flags(fastest_slowkey);
    let command = if flags.is_empty() {
        "slowkey derive".to_string()
    } else {
        format!("slowkey derive {flags}")
    };

    let mut output = String::new();
    output.push_str("Recommended settings for this machine\n");
    output.push_str(&format!("  Machine: {}\n", machine_description()));
    output.push_str("  Based on median times from this bench run, with default KDF parameters.\n\n");
    output.push_str(&format!(
        "  Scrypt:      {:<12} {}   (libsodium {}, rust-crypto {})\n",
        recommended_scrypt.implementation,
        format_duration_ns(recommended_scrypt.median_ns),
        format_duration_ns(scrypt_libsodium.median_ns),
        format_duration_ns(scrypt_rust_crypto.median_ns)
    ));
    output.push_str(&format!(
        "  Argon2id:    {:<12} {}   (libsodium {}, rust-crypto {})\n",
        recommended_argon2.implementation,
        format_duration_ns(recommended_argon2.median_ns),
        format_duration_ns(argon2_libsodium.median_ns),
        format_duration_ns(argon2_rust_crypto.median_ns)
    ));
    output.push_str(&format!(
        "  BalloonHash:              {}\n",
        format_duration_ns(balloon.median_ns)
    ));
    output.push_str(&format!("  Iteration limiter: {limiter}\n\n"));
    output.push_str(&format!(
        "  Default SlowKey:  {:<24} {}\n",
        "libsodium/libsodium",
        format_duration_ns(default_slowkey.median_ns)
    ));
    output.push_str(&format!(
        "  Fastest SlowKey:  {:<24} {}",
        fastest_slowkey
            .implementation
            .replace("scrypt=", "")
            .replace(";argon2id=", "/"),
        format_duration_ns(fastest_slowkey.median_ns)
    ));
    if fastest_slowkey.name != default_slowkey.name {
        output.push_str(&format!(
            "  ({})",
            format_delta_pct(default_slowkey.median_ns, fastest_slowkey.median_ns)
        ));
    }
    output.push('\n');
    output.push_str(&format!("  Use: {command}\n"));
    if fastest_slowkey.name == default_slowkey.name {
        output.push_str("  Default backends are the fastest measured SlowKey combination on this machine.\n");
    }
    output.push('\n');
    output
}

fn result_by_name<'a>(results: &'a [BenchResult], name: &str) -> &'a BenchResult {
    results
        .iter()
        .find(|result| result.name == name)
        .unwrap_or_else(|| panic!("benchmark results are missing '{name}'"))
}

fn faster_result<'a>(left: &'a BenchResult, right: &'a BenchResult) -> &'a BenchResult {
    if right.median_ns < left.median_ns {
        right
    } else {
        left
    }
}

fn iteration_limiter(scrypt: &BenchResult, argon2: &BenchResult, balloon: &BenchResult) -> &'static str {
    if balloon.median_ns >= scrypt.median_ns && balloon.median_ns >= argon2.median_ns {
        "BalloonHash"
    } else if argon2.median_ns >= scrypt.median_ns {
        "Argon2id"
    } else {
        "Scrypt"
    }
}

fn recommended_flags(slowkey: &BenchResult) -> String {
    let mut flags = Vec::new();
    if slowkey.implementation.contains("scrypt=rust-crypto") {
        flags.push("--scrypt-rc");
    }
    if slowkey.implementation.contains("argon2id=rust-crypto") {
        flags.push("--argon2-rc");
    }
    flags.join(" ")
}

fn machine_description() -> String {
    let os = env::consts::OS;
    let arch = env::consts::ARCH;
    match cpu_brand() {
        Some(brand) => format!("{os} {arch} ({brand})"),
        None => format!("{os} {arch}"),
    }
}

fn cpu_brand() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        command_stdout("sysctl", &["-n", "machdep.cpu.brand_string"])
    }

    #[cfg(target_os = "linux")]
    {
        linux_cpu_brand()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
fn command_stdout(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }

    let brand = String::from_utf8(output.stdout).ok()?;
    let brand = brand.trim();
    if brand.is_empty() {
        None
    } else {
        Some(brand.to_string())
    }
}

#[cfg(target_os = "linux")]
fn linux_cpu_brand() -> Option<String> {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").ok()?;
    for key in ["model name", "Model", "Hardware", "cpu model"] {
        for line in cpuinfo.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.trim() == key {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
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

    #[test]
    fn parse_csv_round_trip() {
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

        let parsed = parse_csv(&csv).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "SlowKey/libsodium/libsodium");
        assert_eq!(parsed[0].median_ns, 9);
    }

    #[test]
    fn comparison_table_shows_absolute_and_percent_changes() {
        let baseline = parse_csv(
            "name,algorithm,implementation,params,samples,warmup,mean_ns,median_ns,min_ns,max_ns,stddev_ns\n\
Scrypt/libsodium,Scrypt,libsodium,log_n=20,5,1,2000000000,2000000000,2000000000,2000000000,0\n\
SHA2-256,SHA2,,output_bits=256,20,3,28,28,26,30,1\n",
        )
        .unwrap();
        let candidate = parse_csv(
            "name,algorithm,implementation,params,samples,warmup,mean_ns,median_ns,min_ns,max_ns,stddev_ns\n\
Scrypt/libsodium,Scrypt,libsodium,log_n=20,5,1,1800000000,1800000000,1800000000,1800000000,0\n\
SHA2-256,SHA2,,output_bits=256,20,3,28,28,26,30,1\n",
        )
        .unwrap();

        let table = comparison_table(
            Path::new("baseline.csv"),
            Path::new("optimized.csv"),
            &baseline,
            &candidate,
        );

        assert!(table.contains("Scrypt/libsodium"));
        assert!(table.contains("2.000 s"));
        assert!(table.contains("1.800 s"));
        assert!(table.contains("-200.000 ms"));
        assert!(table.contains("-10.00%"));
        assert!(table.contains("0 ns"));
        assert!(table.contains("+0.00%"));
        assert!(table.contains("Negative values mean the candidate is faster."));
    }

    fn sample_result(name: &str, implementation: &str, median_ns: u128) -> BenchResult {
        BenchResult {
            name: name.to_string(),
            algorithm: name.split('/').next().unwrap_or(name).to_string(),
            implementation: implementation.to_string(),
            params: String::new(),
            samples: 5,
            warmup: 1,
            mean_ns: median_ns,
            median_ns,
            min_ns: median_ns,
            max_ns: median_ns,
            stddev_ns: 0,
        }
    }

    struct RecommendationTimes {
        scrypt_libsodium: u128,
        scrypt_rust_crypto: u128,
        argon2_libsodium: u128,
        argon2_rust_crypto: u128,
        balloon: u128,
        slow_ll: u128,
        slow_lr: u128,
        slow_rl: u128,
        slow_rr: u128,
    }

    fn recommendation_fixture(times: RecommendationTimes) -> Vec<BenchResult> {
        vec![
            sample_result("Scrypt/libsodium", "libsodium", times.scrypt_libsodium),
            sample_result("Scrypt/rust-crypto", "rust-crypto", times.scrypt_rust_crypto),
            sample_result("Argon2id/libsodium", "libsodium", times.argon2_libsodium),
            sample_result("Argon2id/rust-crypto", "rust-crypto", times.argon2_rust_crypto),
            sample_result("BalloonHash", "rust-crypto", times.balloon),
            sample_result(
                "SlowKey/libsodium/libsodium",
                "scrypt=libsodium;argon2id=libsodium",
                times.slow_ll,
            ),
            sample_result(
                "SlowKey/libsodium/rust-crypto",
                "scrypt=libsodium;argon2id=rust-crypto",
                times.slow_lr,
            ),
            sample_result(
                "SlowKey/rust-crypto/libsodium",
                "scrypt=rust-crypto;argon2id=libsodium",
                times.slow_rl,
            ),
            sample_result(
                "SlowKey/rust-crypto/rust-crypto",
                "scrypt=rust-crypto;argon2id=rust-crypto",
                times.slow_rr,
            ),
        ]
    }

    #[test]
    fn recommendation_prefers_fastest_slowkey_combo() {
        let text = recommendation(&recommendation_fixture(RecommendationTimes {
            scrypt_libsodium: 2_200_000_000,
            scrypt_rust_crypto: 2_050_000_000,
            argon2_libsodium: 2_650_000_000,
            argon2_rust_crypto: 2_400_000_000,
            balloon: 370_000_000,
            slow_ll: 2_580_000_000,
            slow_lr: 2_420_000_000,
            slow_rl: 2_560_000_000,
            slow_rr: 2_330_000_000,
        }));

        assert!(text.contains("Recommended settings for this machine"));
        assert!(text.contains("Scrypt:      rust-crypto"));
        assert!(text.contains("Argon2id:    rust-crypto"));
        assert!(text.contains("Iteration limiter: Argon2id"));
        assert!(text.contains("Fastest SlowKey:  rust-crypto/rust-crypto"));
        assert!(text.contains("Use: slowkey derive --scrypt-rc --argon2-rc"));
        assert!(text.contains("-9.69%"));
    }

    #[test]
    fn recommendation_keeps_defaults_when_they_are_fastest() {
        let text = recommendation(&recommendation_fixture(RecommendationTimes {
            scrypt_libsodium: 2_000_000_000,
            scrypt_rust_crypto: 2_200_000_000,
            argon2_libsodium: 2_100_000_000,
            argon2_rust_crypto: 2_400_000_000,
            balloon: 370_000_000,
            slow_ll: 2_200_000_000,
            slow_lr: 2_350_000_000,
            slow_rl: 2_300_000_000,
            slow_rr: 2_450_000_000,
        }));

        assert!(text.contains("Scrypt:      libsodium"));
        assert!(text.contains("Argon2id:    libsodium"));
        assert!(text.contains("Fastest SlowKey:  libsodium/libsodium"));
        assert!(text.contains("Use: slowkey derive\n"));
        assert!(text.contains("Default backends are the fastest measured SlowKey combination on this machine."));
    }

    #[test]
    fn recommendation_can_mix_backends() {
        let text = recommendation(&recommendation_fixture(RecommendationTimes {
            scrypt_libsodium: 2_000_000_000,
            scrypt_rust_crypto: 2_200_000_000,
            argon2_libsodium: 2_500_000_000,
            argon2_rust_crypto: 2_200_000_000,
            balloon: 370_000_000,
            slow_ll: 2_550_000_000,
            slow_lr: 2_250_000_000,
            slow_rl: 2_600_000_000,
            slow_rr: 2_300_000_000,
        }));

        assert!(text.contains("Fastest SlowKey:  libsodium/rust-crypto"));
        assert!(text.contains("Use: slowkey derive --argon2-rc"));
        assert!(!text.contains("--scrypt-rc"));
    }

    #[test]
    fn parse_csv_rejects_empty_and_invalid_files() {
        assert_eq!(parse_csv("").unwrap_err(), "CSV file is empty");
        assert!(parse_csv("not,a,header\n")
            .unwrap_err()
            .contains("unexpected CSV header"));
        assert_eq!(
            parse_csv(
                "name,algorithm,implementation,params,samples,warmup,mean_ns,median_ns,min_ns,max_ns,stddev_ns\n"
            )
            .unwrap_err(),
            "CSV file contains no benchmark rows"
        );
        assert!(parse_csv(
            "name,algorithm,implementation,params,samples,warmup,mean_ns,median_ns,min_ns,max_ns,stddev_ns\n\
             a,b,c,d,1,0,1,1,1,1\n"
        )
        .unwrap_err()
        .contains("expected 11 columns"));
        assert!(parse_csv(
            "name,algorithm,implementation,params,samples,warmup,mean_ns,median_ns,min_ns,max_ns,stddev_ns\n\
             a,b,c,d,nope,0,1,1,1,1,0\n"
        )
        .unwrap_err()
        .contains("invalid samples"));
    }

    #[test]
    fn parse_csv_line_unescapes_quotes_and_rejects_unterminated_fields() {
        assert_eq!(
            parse_csv_line("\"a,b\",\"c\"\"d\"").unwrap(),
            vec!["a,b".to_string(), "c\"d".to_string()]
        );
        assert_eq!(
            parse_csv_line("\"unterminated").unwrap_err(),
            "unterminated quoted field"
        );
    }
}
