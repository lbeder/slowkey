# SlowKey: Advanced Key Derivation Tool Using Scrypt, Argon2id, SHA2, and SHA3

[![Build Status](https://github.com/lbeder/slowkey/actions/workflows/ci.yml/badge.svg)](https://github.com/lbeder/slowkey/actions/workflows/ci.yml)

SlowKey is a memory-hard [key derivation](https://en.wikipedia.org/wiki/Key_derivation_function) tool. Each iteration runs [Scrypt](https://en.wikipedia.org/wiki/Scrypt), [Argon2id](https://en.wikipedia.org/wiki/Argon2), and [Balloon hashing](https://en.wikipedia.org/wiki/Balloon_hashing) in parallel, then folds the results together with [SHA-512](https://en.wikipedia.org/wiki/SHA-2) and [SHA3-512 / Keccak-512](https://en.wikipedia.org/wiki/SHA-3).

The default working set is about 3.1 GiB: roughly 1 GiB for Scrypt, 2 GiB for Argon2id, and 128 MiB for Balloon Hash. `--sanity` doubles that.

For OS, CPU, and long-run tuning, see the [Performance & Efficiency Guide](OPTIMIZATION.md).

## Table of Contents

- [Overview](#overview)
- [Key Derivation Scheme](#key-derivation-scheme)
  - [Definitions](#definitions)
  - [Inputs and Output](#inputs-and-output)
  - [Default Parameters](#default-parameters)
  - [Scheme](#scheme)
- [Build](#build)
- [Usage](#usage)
  - [General](#general)
  - [Deriving](#deriving)
  - [Daisy-Chain Derivation](#daisy-chain-derivation)
  - [Checkpoints](#checkpoints)
  - [Outputs](#outputs)
  - [Secrets](#secrets)
  - [Benchmarks](#benchmarks-command)
  - [Stability Tests](#stability-tests-command)
- [Examples](#examples)
  - [Derive a Key](#derive-a-key)
  - [Salt Normalization](#salt-normalization)
  - [Checkpoint Operations](#checkpoint-operations)
  - [Output Files](#output-files)
- [Benchmarks](#benchmarks)
- [Stability Tests](#stability-tests)
- [Sanity Mode](#sanity-mode)
- [License](#license)

## Overview

SlowKey is meant for long, deliberate stretches: file encryption keys, offline password hardening, and other cases where a derivation is allowed to take seconds, minutes, or longer.

Each family covers a different part of the design:

| Primitive | Role in SlowKey | Default backend |
| --- | --- | --- |
| Scrypt | Memory-hard KDF with sequential mixing | libsodium (`--scrypt-rc` selects rust-crypto) |
| Argon2id | Memory-hard KDF and Password Hashing Competition winner | libsodium (`--argon2-rc` selects rust-crypto) |
| Balloon Hash | Sequential memory-hard hash | rust-crypto |
| SHA-512 | First half of the double hash | Rust |
| Keccak-512 | Second half of the double hash; this is the SHA-3 submission, not FIPS 202 SHA3-512 | Rust |

Using three memory-hard functions plus two hash families keeps the construction from depending on a single primitive. After every iteration the Scrypt, Argon2id, and Balloon Hash outputs are concatenated and hashed, so the next iteration starts from a fixed-length state.

File encryption keys for checkpoints, outputs, and secrets are themselves hardened with one SlowKey iteration and a fixed parameter set. That hardening is independent of later changes to the global defaults.

ECC memory is useful for long runs, including on-die ECC when full-system ECC is unavailable. Re-running the same derivation, preferably on a second machine, is still required: a matching result is the practical check that the stretch completed correctly.

## Key Derivation Scheme

### Definitions

- `concat(...)`: concatenate byte strings.
- `SHA2(data)`: SHA-512.
- `SHA3(data)`: Keccak-512, the original SHA-3 submission implemented by the `sha3` crate's `Keccak512`.
- `le64(n)`: 64-bit little-endian encoding of the 0-based iteration index.
- `Scrypt(password, salt)`, `Argon2id(password, salt)`, `BalloonHash(password, salt)`: memory-hard hashes. In this scheme the `password` argument is the per-iteration buffer, and `salt` is the SlowKey salt.
- `truncate(data, length)`: keep the first `length` bytes.

### Inputs and Output

| Name | Meaning |
| --- | --- |
| `password` | User password, raw bytes or `0x`-prefixed hex |
| `salt` | SlowKey salt. The working salt is always 16 bytes. Empty input becomes 16 zero bytes. Any other length is replaced by `SHA-512(salt)[0..16]` |
| `iterations` | Number of memory-hard rounds, at least 1 |
| `length` | Derived-key length in bytes, from 9 to 64 inclusive. Default 32 |
| `result` | Final derived key |

Interactive prompts accept either raw text or hex that starts with `0x`.

### Default Parameters

| Parameter | Default | Approximate memory |
| --- | --- | --- |
| Scrypt `log_n`, `r`, `p` | 20, 8, 1 | 1 GiB |
| Argon2id `m_cost`, `t_cost`, `p_cost` | 2,097,152 KiB, 2, 1 | 2 GiB |
| Balloon Hash `s_cost`, `t_cost` | 131,072, 1 | 128 MiB |
| Output length | 32 bytes | |

The three KDFs run concurrently, so a normal derivation needs about 3.1 GiB plus process overhead.

### Scheme

```mermaid
flowchart TD
    password[password] --> initSha2
    salt[16-byte salt] --> initSha2
    initSha2["SHA-512 of salt + password"] --> initSha3
    password --> initSha3
    salt --> initSha3
    initSha3["Keccak-512 of SHA-512 + salt + password"] --> state0[state]
    state0 --> loopStart{more iterations?}
    loopStart -->|yes| kdfInput["kdfInput = state + salt + password + le64(i)"]
    salt --> kdfInput
    password --> kdfInput
    kdfInput --> scrypt[Scrypt]
    kdfInput --> argon2[Argon2id]
    kdfInput --> balloon[Balloon Hash]
    salt --> scrypt
    salt --> argon2
    salt --> balloon
    scrypt --> mix["mix = Scrypt + Argon2id + Balloon + salt + password + le64(i)"]
    argon2 --> mix
    balloon --> mix
    mix --> iterSha2["SHA-512 of mix + salt + password + le64(i)"]
    iterSha2 --> iterSha3["Keccak-512 of SHA-512 + salt + password + le64(i)"]
    iterSha3 --> trunc["truncate to length"]
    trunc --> stateN[state]
    stateN --> loopStart
    loopStart -->|no| result[derived key]
```

The same flow as pseudocode:

```text
function deriveKey(password, salt, iterations, length):
    state = SHA3(concat(SHA2(concat(salt, password)), salt, password))

    for i from 0 to iterations - 1:
        kdfInput = concat(state, salt, password, le64(i))

        scryptOut  = Scrypt(kdfInput, salt)
        argon2Out  = Argon2id(kdfInput, salt)
        balloonOut = BalloonHash(kdfInput, salt)

        mix = concat(scryptOut, argon2Out, balloonOut, salt, password, le64(i))
        state = truncate(
            SHA3(concat(SHA2(concat(mix, salt, password, le64(i))), salt, password, le64(i))),
            length
        )

    return state
```

The first iteration uses index `0`. Checkpoint files store that same 0-based index internally and print the 1-based iteration number.

## Build

You need a recent Rust toolchain and a C compiler for the vendored libsodium build.

```sh
cargo build --release
```

Release builds use a tighter CPU baseline than the generic triples:

| Target | CPU baseline |
| --- | --- |
| macOS ARM64 | Apple Silicon default, including NEON, SHA-2, and SHA-3 |
| macOS x64 and Linux x64 | `x86-64-v3` (AVX2 and related features) |
| Linux ARM64 | ARMv8.2-A with the SHA-2 crypto extensions |

Linux x64 therefore needs a CPU with AVX2, such as Intel Haswell or AMD Excavator and later. Linux ARM64 needs an ARMv8.2-A CPU with SHA-2 support.

### macOS ARM64

```sh
cargo build --release --target aarch64-apple-darwin
```

### macOS x64

```sh
cargo build --release --target x86_64-apple-darwin
```

### Linux x64

Install the x64 Linux target on a Mac:

```sh
rustup target add x86_64-unknown-linux-gnu
```

Install a community-provided macOS cross-compiler:

```sh
brew tap messense/macos-cross-toolchains
brew install x86_64-unknown-linux-gnu
```

```sh
export CC_x86_64_unknown_linux_gnu=x86_64-unknown-linux-gnu-gcc
export CXX_x86_64_unknown_linux_gnu=x86_64-unknown-linux-gnu-g++
export AR_x86_64_unknown_linux_gnu=x86_64-unknown-linux-gnu-ar
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-unknown-linux-gnu-gcc
cargo build --release --target x86_64-unknown-linux-gnu
```

### Linux ARM64

```sh
rustup target add aarch64-unknown-linux-gnu
```

```sh
brew tap messense/macos-cross-toolchains
brew install aarch64-unknown-linux-gnu
```

```sh
export CC_aarch64_unknown_linux_gnu=aarch64-unknown-linux-gnu-gcc
export CXX_aarch64_unknown_linux_gnu=aarch64-unknown-linux-gnu-g++
export AR_aarch64_unknown_linux_gnu=aarch64-unknown-linux-gnu-ar
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-unknown-linux-gnu-gcc
cargo build --release --target aarch64-unknown-linux-gnu
```

## Usage

SlowKey asks for salts, passwords, and encryption keys on the terminal. Salts and passwords are confirmed. New file-encryption keys are confirmed as well. Secrets printed to the terminal are written in black-on-black; highlight the line to read or copy them. If a terminal's selection colors hide that text, change the selection background, or copy the region and paste it into another window.

Every command except `bench` prints a `SlowKey v<version>` banner.

### General

```text
Usage: slowkey <COMMAND>

Commands:
  derive          Derive a key using using Scrypt, Argon2, Balloon Hash, SHA2, and SHA3
  checkpoint      Checkpoint operations
  output          Output operations
  secrets         Secrets operations
  bench           Run benchmarks
  stability-test  Run stability tests
  daisy-derive    Daisy-chain derivation through multiple secrets files

Options:
  -h, --help  Print help
```

### Deriving

`derive` is the core command. `--iterations` is required.

```text
Derive a key using using Scrypt, Argon2, Balloon Hash, SHA2, and SHA3

Usage: slowkey derive [OPTIONS] --iterations <ITERATIONS>

Options:
  -i, --iterations <ITERATIONS>
          Number of iterations (must be greater than 1 and lesser than or equal to 4294967295)
  -l, --length <LENGTH>
          Length of the derived result (must be greater than 9 and lesser than or equal to 64) [default: 32]
      --scrypt-log-n <SCRYPT_LOG_N>
          Scrypt CPU/memory cost parameter (must be lesser than or equal 63) [default: 20]
      --scrypt-r <SCRYPT_R>
          Scrypt block size parameter, which fine-tunes sequential memory read size and performance (must be greater than 0 and lesser than or equal to 4294967295) [default: 8]
      --scrypt-p <SCRYPT_P>
          Scrypt parallelization parameter (must be greater than 0 and lesser than or equal 4294967295) [default: 1]
      --scrypt-rc
          Use rust-crypto's Scrypt implementation instead of libsodium (default)
      --argon2-m-cost <ARGON2_M_COST>
          Argon2 number of 1 KiB memory block (must be greater than 8 and lesser than or equal 4294967295) [default: 2097152]
      --argon2-t-cost <ARGON2_T_COST>
          Argon2 number of iterations (must be greater than 2 and lesser than or equal 4294967295) [default: 2]
      --argon2-rc
          Use rust-crypto's Argon2id implementation instead of libsodium (default)
      --balloon-s-cost <BALLOON_S_COST>
          Balloon Hash space (memory) cost number of 1 KiB memory block (must be greater than 1 and lesser than or equal 4294967295) [default: 131072]
      --balloon-t-cost <BALLOON_T_COST>
          Balloon Hash number of iterations (must be greater than 1 and lesser than or equal 4294967295) [default: 1]
      --output <OUTPUT>
          Optional file path for storing the encrypted output
      --checkpoint-dir <CHECKPOINT_DIR>
          Optional directory for storing encrypted checkpoints, each appended with an iteration-specific suffix. For each iteration i, the corresponding checkpoint file is named "checkpoint.i", indicating the iteration number at which the checkpoint was created
      --checkpoint-interval <CHECKPOINT_INTERVAL>
          Frequency of saving encrypted checkpoints to disk, specified as the number of iterations between each save [default: 1]
      --max-checkpoints-to-keep <MAX_CHECKPOINTS_TO_KEEP>
          Specifies the number of most recent checkpoints to keep, while automatically deleting older ones [default: 1]
      --base64
          Show the result in Base64 (in addition to hex)
      --base58
          Show the result in Base58 (in addition to hex)
      --iteration-moving-window <ITERATION_MOVING_WINDOW>
          Iteration time sampling moving window size [default: 10]
      --sanity
          Perform an optional sanity check by computing the algorithm twice and verifying the results
      --secrets <SECRETS>
          Optional path to a secrets file containing password and salt
  -h, --help
          Print help
```

The `--help` strings say "greater than" for several minima. The accepted values are:

| Option | Accepted values |
| --- | --- |
| `--iterations` | 1 through 4,294,967,295 |
| `--length` | 9 through 64 |
| `--scrypt-log-n` | 1 through 63 |
| `--scrypt-r`, `--scrypt-p` | 1 through 4,294,967,295 |
| `--argon2-m-cost` | 8 and above |
| `--argon2-t-cost` | 2 and above |
| `--balloon-s-cost`, `--balloon-t-cost` | 1 and above |

Useful flags:

- `--secrets` loads the password and salt from an encrypted file
- `--output` writes the derived key to an encrypted file
- `--checkpoint-dir` enables resume after interruption
- `--sanity` recomputes every iteration and aborts on mismatch
- `--base64` and `--base58` print extra encodings of the same key

Checkpoint files are named `checkpoint.<iteration>.<hash>`. For a 10-iteration run the fifth checkpoint is `checkpoint.05.<hash>`.

### Daisy-Chain Derivation

`daisy-derive` walks a list of encrypted secrets files. The first file is opened with a key you type. Each derived key is normalized, hardened, and then used to open the next secrets file.

```mermaid
flowchart LR
    key0[initial encryption key] --> s1[secrets file 1]
    s1 --> d1[SlowKey derive]
    d1 --> h1[normalize and harden]
    h1 --> s2[secrets file 2]
    s2 --> d2[SlowKey derive]
    d2 --> h2[normalize and harden]
    h2 --> s3[secrets file 3]
    s3 --> d3[SlowKey derive]
    d3 --> out[final derived key]
```

If a derived key is not already 32 bytes, SlowKey SHA-512 hashes it and keeps the first 32 bytes, then runs the same one-iteration hardening used for other file keys.

```text
Daisy-chain derivation through multiple secrets files

Usage: slowkey daisy-derive [OPTIONS] --iterations <ITERATIONS> --secrets <SECRETS>

Options:
  -i, --iterations <ITERATIONS>
          Number of iterations (must be greater than 1 and lesser than or equal to 4294967295)
  -l, --length <LENGTH>
          Length of the derived result (must be greater than 9 and lesser than or equal to 64) [default: 32]
      --scrypt-log-n <SCRYPT_LOG_N>
          Scrypt CPU/memory cost parameter (must be lesser than or equal 63) [default: 20]
      --scrypt-r <SCRYPT_R>
          Scrypt block size parameter, which fine-tunes sequential memory read size and performance (must be greater than 0 and lesser than or equal to 4294967295) [default: 8]
      --scrypt-p <SCRYPT_P>
          Scrypt parallelization parameter (must be greater than 0 and lesser than or equal 4294967295) [default: 1]
      --scrypt-rc
          Use rust-crypto's Scrypt implementation instead of libsodium (default)
      --argon2-m-cost <ARGON2_M_COST>
          Argon2 number of 1 KiB memory block (must be greater than 8 and lesser than or equal 4294967295) [default: 2097152]
      --argon2-t-cost <ARGON2_T_COST>
          Argon2 number of iterations (must be greater than 2 and lesser than or equal 4294967295) [default: 2]
      --argon2-rc
          Use rust-crypto's Argon2id implementation instead of libsodium (default)
      --balloon-s-cost <BALLOON_S_COST>
          Balloon Hash space (memory) cost number of 1 KiB memory block (must be greater than 1 and lesser than or equal 4294967295) [default: 131072]
      --balloon-t-cost <BALLOON_T_COST>
          Balloon Hash number of iterations (must be greater than 1 and lesser than or equal 4294967295) [default: 1]
      --output <OUTPUT>
          Optional file path for storing the encrypted output
      --output-dir <OUTPUT_DIR>
          Optional directory for storing encrypted outputs for each secrets file in the chain. Each output file will be named "output_" followed by the secrets file name
      --base64
          Show the result in Base64 (in addition to hex)
      --base58
          Show the result in Base58 (in addition to hex)
      --iteration-moving-window <ITERATION_MOVING_WINDOW>
          Iteration time sampling moving window size [default: 10]
      --sanity
          Perform an optional sanity check by computing the algorithm twice and verifying the results
      --fast-forward
          Fast-forward mode: skip derivation for secrets files that have existing outputs in the output directory. Requires --output-dir to be specified
      --verify
          Verify output files during fast-forward mode using the password and salt from the secrets file
      --secrets <SECRETS>
          List of secrets files to daisy chain in sequential order (mandatory). Use --secrets <file1> --secrets <file2> ... to specify multiple files
  -h, --help
          Print help
```

```sh
slowkey daisy-derive -i 1000 --secrets secret1.dat --secrets secret2.dat --secrets secret3.dat --output-dir ~/outputs --output final_output.dat
```

That run:

1. Prompts for the key that decrypts `secret1.dat`
2. Derives a key from the password and salt in `secret1.dat`
3. Writes `~/outputs/output_secret1.dat` when `--output-dir` is set
4. Hardens that key and uses it to decrypt `secret2.dat`
5. Repeats derivation and optional output saving for each later secrets file
6. Writes the final key to `--output` when that flag is set

`--output-dir` files are encrypted with the same key you entered for the first secrets file. `secrets show --with-output` and `secrets reencrypt --with-output` can consume those files later.

#### Fast-Forward Mode

`--fast-forward` skips a derivation when `output_<secrets-file-name>` already exists in `--output-dir` and decrypts with the provided output key. `--output-dir` is required.

```sh
slowkey daisy-derive -i 1000 --secrets secret1.dat --secrets secret2.dat --secrets secret3.dat --output-dir ~/outputs --fast-forward
```

`--verify` also checks that a reused output matches the password and salt in the corresponding secrets file:

```sh
slowkey daisy-derive -i 1000 --secrets secret1.dat --secrets secret2.dat --secrets secret3.dat --output-dir ~/outputs --fast-forward --verify
```

If an existing output cannot be decrypted, SlowKey stops. If a file is missing, that step and every later step are derived normally. Fast-forward reuses the key stored in the output file, even if the current `-i` or algorithm flags differ from the run that created it. Delete the output files you want to recompute.

The secrets file is still decrypted on a fast-forwarded step, because later steps need that password and salt only after the previous key is known. Fast-forward skips the SlowKey stretch for that file.

### Checkpoints

```text
Checkpoint operations

Usage: slowkey checkpoint <COMMAND>

Commands:
  show       Print a checkpoint
  restore    Continue derivation process from an existing checkpoint
  reencrypt  Reencrypt a checkpoint

Options:
  -h, --help  Print help
```

#### Showing a Checkpoint

```text
Print a checkpoint

Usage: slowkey checkpoint show [OPTIONS] --input <INPUT>

Options:
      --input <INPUT>      Path to an existing checkpoint
      --verify             Verify that the password and salt match the checkpoint
      --secrets <SECRETS>  Optional path to a secrets file containing password and salt
      --base64             Show the result in Base64 (in addition to hex)
      --base58             Show the result in Base58 (in addition to hex)
  -h, --help               Print help
```

#### Restoring from a Checkpoint

Pass the full iteration count you want to finish at. The checkpoint stores the completed iteration, not the original target.

```text
Continue derivation process from an existing checkpoint

Usage: slowkey checkpoint restore [OPTIONS] --iterations <ITERATIONS>

Options:
  -i, --iterations <ITERATIONS>
          Number of iterations (must be greater than 1 and lesser than or equal to 4294967295)
      --output <OUTPUT>
          Optional file path for storing the encrypted output
      --checkpoint-dir <CHECKPOINT_DIR>
          Optional directory for storing encrypted checkpoints, each appended with an iteration-specific suffix. For each iteration i, the corresponding checkpoint file is named "checkpoint.i", indicating the iteration number at which the checkpoint was created
      --checkpoint-interval <CHECKPOINT_INTERVAL>
          Frequency of saving encrypted checkpoints to disk, specified as the number of iterations between each save [default: 1]
      --max-checkpoints-to-keep <MAX_CHECKPOINTS_TO_KEEP>
          Specifies the number of most recent checkpoints to keep, while automatically deleting older ones [default: 1]
      --input <INPUT>
          Path to an existing checkpoint from which to resume the derivation process
      --interactive
          Input checkpoint data interactively (instead of providing the path to an existing checkpoint)
      --base64
          Show the result in Base64 (in addition to hex)
      --base58
          Show the result in Base58 (in addition to hex)
      --iteration-moving-window <ITERATION_MOVING_WINDOW>
          Iteration time sampling moving window size [default: 10]
      --sanity
          Perform an optional sanity check by computing the algorithm twice and verifying the results
      --secrets <SECRETS>
          Optional path to a secrets file containing password and salt
  -h, --help
          Print help
```

#### Reencrypting a Checkpoint

```text
Reencrypt a checkpoint

Usage: slowkey checkpoint reencrypt --input <INPUT> --output <OUTPUT>

Options:
      --input <INPUT>    Path to an existing checkpoint
      --output <OUTPUT>  Path to the new checkpoint
  -h, --help             Print help
```

### Outputs

```text
Output operations

Usage: slowkey output <COMMAND>

Commands:
  show       Print an output file
  reencrypt  Reencrypt an output file

Options:
  -h, --help  Print help
```

#### Showing an Output

```text
Print an output file

Usage: slowkey output show [OPTIONS] --input <INPUT>

Options:
      --input <INPUT>      Path to an existing output
      --verify             Verify that the password and salt match the output
      --secrets <SECRETS>  Optional path to a secrets file containing password and salt
      --base64             Show the result in Base64 (in addition to hex)
      --base58             Show the result in Base58 (in addition to hex)
  -h, --help               Print help
```

#### Reencrypting an Output

The `--help` text currently labels the destination as a checkpoint path. The flag still writes the new output file.

```text
Reencrypt an output file

Usage: slowkey output reencrypt --input <INPUT> --output <OUTPUT>

Options:
      --input <INPUT>    Path to an existing output
      --output <OUTPUT>  Path to the new checkpoint
  -h, --help             Print help
```

### Secrets

Secrets files store the password and salt encrypted at rest, so they do not have to be typed for every run.

```text
Secrets operations

Usage: slowkey secrets <COMMAND>

Commands:
  generate   Generate and encrypt multiple secrets
  show       Show the contents of an encrypted secrets file
  reencrypt  Reencrypt a secrets file with a new key

Options:
  -h, --help  Print help
```

#### Generating Secrets

```text
Generate and encrypt multiple secrets

Usage: slowkey secrets generate [OPTIONS] --count <COUNT> --output-dir <OUTPUT_DIR> --prefix <PREFIX>

Options:
  -c, --count <COUNT>            Number of secrets to generate
  -o, --output-dir <OUTPUT_DIR>  Output directory for the secrets files
  -p, --prefix <PREFIX>          Prefix for the secrets files (generated files will end with ".dat")
  -r, --random                   Generate random secrets instead of prompting for each
  -h, --help                     Print help
```

`--prefix secret --count 3` writes `secret1.dat`, `secret2.dat`, and `secret3.dat`. The numeric suffix is zero-padded to the width of `count`.

`--random` asks for extra entropy and mixes it with OS randomness. Some terminals cap a line at 4095 characters. After Enter, SlowKey echoes the entropy and its length; check both if you pasted a long string.

#### Showing a Secret

```text
Show the contents of an encrypted secrets file

Usage: slowkey secrets show [OPTIONS] --input <INPUT>

Options:
      --input <INPUT>              Path to an existing secrets file
      --with-output <WITH_OUTPUT>  Optional path to an output file. If provided, the output's derived key will be used as the decryption key for the secrets file
  -h, --help                       Print help
```

`--with-output` decrypts the output file, hardens that derived key, and uses the result as the secrets-file key. That is the same relationship `daisy-derive` uses between one step's output and the next secrets file.

#### Reencrypting a Secret

```text
Reencrypt a secrets file with a new key

Usage: slowkey secrets reencrypt [OPTIONS] --input <INPUT> --output <OUTPUT>

Options:
      --input <INPUT>              Path to an existing secrets file
      --output <OUTPUT>            Path to the new secrets file
      --with-output <WITH_OUTPUT>  Optional path to an output file. If provided, the output's derived key will be used as the new encryption key for the secrets file
  -h, --help                       Print help
```

### Benchmarks Command

```text
Run benchmarks

Usage: slowkey bench [OPTIONS] [COMMAND]

Commands:
  compare  Compare two benchmark CSV files and print absolute and percent changes

Options:
      --csv <CSV>          Optional path to write benchmark results as CSV. Results are always printed to stdout
      --samples <SAMPLES>  Number of timed samples to collect for each memory-hard algorithm and SlowKey benchmark [default: 5]
  -h, --help               Print help
```

```text
Compare two benchmark CSV files and print absolute and percent changes

Usage: slowkey bench compare <BASELINE> <CANDIDATE>

Arguments:
  <BASELINE>   Baseline benchmark CSV file
  <CANDIDATE>  Candidate benchmark CSV file

Options:
  -h, --help  Print help
```

### Stability Tests Command

```text
Run stability tests

Usage: slowkey stability-test [OPTIONS] --tasks <TASKS>

Options:
  -t, --tasks <TASKS>            Number of tasks
  -i, --iterations <ITERATIONS>  Number of iterations to perform (must be greater than 0 and lesser than or equal 2000) [default: 2000]
      --scrypt-rc                Use rust-crypto's Scrypt implementation instead of libsodium (default)
      --argon2-rc                Use rust-crypto's Argon2id implementation instead of libsodium (default)
  -h, --help                     Print help
```

## Examples

The password `password` and salt `saltsaltsaltsalt` are used throughout. Derived keys, checkpoint payloads, and fingerprints below were reproduced with SlowKey 2.22.1 and the default algorithm parameters. Timings vary by machine.

File-encryption keys that are not already 32 bytes are SHA-512 hashed and truncated to 32 bytes, then hardened with one SlowKey iteration:

- iterations: 1
- length: 32
- Scrypt: `log_n = 20`, `r = 8`, `p = 1`
- Argon2id: `m_cost = 2,097,152` KiB, `t_cost = 2`
- Balloon Hash: `s_cost = 131,072`, `t_cost = 1`
- salt: 16 zero bytes

### Derive a Key

```sh
slowkey derive -i 10
```

```text
Please input all data either in raw or hex format starting with the 0x prefix

SlowKey Parameters:
  Iterations: 10
  Length: 32
  Scrypt: (implementation: libsodium, log_n: 20, r: 8, p: 1)
  Argon2id: (implementation: libsodium, version: 19, m_cost: 2097152, t_cost: 2)
  Balloon Hash: (hash: SHA512, s_cost: 131072, t_cost: 1)

✔ Enter your salt · ********

Salt hint is: "s...t" (length: 16)

✔ Enter your password · ********

Password hint is: "p...d" (length: 8)

Fingerprint: 438AD0BD7EF347F5

████████████████████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░        3/10       30%    (19s)

Iteration time moving average (10): 2s 546ms, last iteration time: 2s 536ms
```

The fingerprint identifies the parameter set, salt, and password. It does not include the Scrypt or Argon2id backend.

Final result:

```text
Output is (please highlight to see): 0xda158bedf00e5abba900e0c027c249912e3ad5ce54304fdb54f1939ddb14232a

Start time: 2024-12-13 19:20:53
End time: 2024-12-13 19:21:18
Total running time: 25s
Average iteration time: 2s 526ms
```

A secrets file can supply the same password and salt:

```sh
slowkey derive -i 10 --secrets ~/my_secrets.dat
```

```text
Please input all data either in raw or hex format starting with the 0x prefix

SlowKey Parameters:
  Iterations: 10
  Length: 32
  Scrypt: (implementation: libsodium, log_n: 20, r: 8, p: 1)
  Argon2id: (implementation: libsodium, version: 19, m_cost: 2097152, t_cost: 2)
  Balloon Hash: (hash: SHA512, s_cost: 131072, t_cost: 1)

Loading password and salt from a secrets file: ~/my_secrets.dat

✔ Enter your secrets encryption key · ********

Hardening the secrets encryption key using SlowKey

Loaded password and salt from secrets file

Fingerprint: 438AD0BD7EF347F5

Output is (please highlight to see): 0xda158bedf00e5abba900e0c027c249912e3ad5ce54304fdb54f1939ddb14232a
```

`--base64` and `--base58` print the same 32-byte key in extra encodings. Standard Base64 keeps the trailing `=` padding:

```sh
slowkey derive -i 10 --base64 --base58
```

```text
Output is (please highlight to see): 0xda158bedf00e5abba900e0c027c249912e3ad5ce54304fdb54f1939ddb14232a
Output (base64) is (please highlight to see): 2hWL7fAOWrupAODAJ8JJkS461c5UME/bVPGTndsUIyo=
Output (base58) is (please highlight to see): FgJwB6BRc5wYjbeQnWh2q8egP3WVxK9hRqLsojvELRiR
```

### Salt Normalization

A salt shorter than 8 characters does not print a hint. A 4-byte salt `salt` produces:

```text
✔ Enter your salt · ********

Warning: Salt is too short, therefore password hint won't be shown

Warning: Salt's length 4 is shorter than 16; hashing with SHA512 and truncating to 16 bytes
```

A 20-byte salt prints its original length, then the same style of warning:

```text
✔ Enter your salt · ********

Salt hint is: "s...t" (length: 20)

Warning: Salt's length 20 is longer than 16; hashing with SHA512 and truncating to 16 bytes
```

### Checkpoint Operations

Checkpoints store the parameter set, the current iteration output, and, after the first iteration, the previous iteration output. Resume still needs the password and salt. A checkpoint taken at the last requested iteration does not replace the final derive output until you restore or finish the run.

Create a checkpoint every 5 iterations and keep the two newest files:

```sh
slowkey derive -i 10 --checkpoint-interval 5 --max-checkpoints-to-keep 2 --checkpoint-dir ~/checkpoints
```

```text
SlowKey Parameters:
  Iterations: 10
  Length: 32
  Scrypt: (implementation: libsodium, log_n: 20, r: 8, p: 1)
  Argon2id: (implementation: libsodium, version: 19, m_cost: 2097152, t_cost: 2)
  Balloon Hash: (hash: SHA512, s_cost: 131072, t_cost: 1)

✔ Enter your salt · ********

Salt hint is: "s...t" (length: 16)

✔ Enter your password · ********

Password hint is: "p...d" (length: 8)

Fingerprint: 438AD0BD7EF347F5

✔ Enter your checkpoint encryption key · ********

Hardening the checkpoint encryption key using SlowKey

Checkpoint will be created every 5 iterations and saved to the "~/checkpoints" checkpoints directory

Created checkpoint #5 with data hash 0xc33f06fe6bdaac774ab473181aa4fe46a3baadee4b8f4dc02be2248dea5308c0
```

That writes `~/checkpoints/checkpoint.05.c33f06fe6bdaac774ab473181aa4fe46a3baadee4b8f4dc02be2248dea5308c0`. The suffix is a hash of the checkpoint payload.

Inspect it:

```sh
slowkey checkpoint show --input ~/checkpoints/checkpoint.05.c33f06fe6bdaac774ab473181aa4fe46a3baadee4b8f4dc02be2248dea5308c0
```

```text
Checkpoint:
  Version: 2:
  Iteration: 5:
  Data (please highlight to see): 0x7ce6792307959432459050b666260a72c7105d18e66c31cc59d3044fb827f482
  Previous Iteration's Data (please highlight to see): 0xf131df94fd3c0294685d19097f9c331bd41abafdcc972695cce89d0d21707ec2

SlowKey Parameters:
  Length: 32
  Scrypt: (log_n: 20, r: 8, p: 1)
  Argon2id: (version: 19, m_cost: 2097152, t_cost: 2)
  Balloon Hash: (hash: SHA512, s_cost: 131072, t_cost: 1)
```

`--verify` recomputes the checkpoint iteration from the previous payload and checks the password and salt:

```sh
slowkey checkpoint show --input ~/checkpoints/checkpoint.05.c33f06fe6bdaac774ab473181aa4fe46a3baadee4b8f4dc02be2248dea5308c0 --verify
```

```text
Verifying the checkpoint...

The password, salt and internal data are correct
```

Resume to the original 10-iteration result:

```sh
slowkey checkpoint restore -i 10 --input ~/checkpoints/checkpoint.05.c33f06fe6bdaac774ab473181aa4fe46a3baadee4b8f4dc02be2248dea5308c0
```

```text
The password, salt and internal data are correct

Fingerprint: 438AD0BD7EF347F5

Output is (please highlight to see): 0xda158bedf00e5abba900e0c027c249912e3ad5ce54304fdb54f1939ddb14232a
```

The same checkpoint can continue to a higher iteration count. The fingerprint changes because it includes `iterations`:

```sh
slowkey checkpoint restore -i 20 --input ~/checkpoints/checkpoint.05.c33f06fe6bdaac774ab473181aa4fe46a3baadee4b8f4dc02be2248dea5308c0
```

```text
SlowKey Parameters:
  Iterations: 20
  Length: 32
  Scrypt: (implementation: libsodium, log_n: 20, r: 8, p: 1)
  Argon2id: (implementation: libsodium, version: 19, m_cost: 2097152, t_cost: 2)
  Balloon Hash: (hash: SHA512, s_cost: 131072, t_cost: 1)

Fingerprint: E823C61AFA28A459

Output is (please highlight to see): 0x9e1a4e794f9c4f62a753f12b8c6971629579822c326c7ffcfdb8605a6146f94b
```

`--interactive` reads the checkpoint fields from the terminal. Version defaults to 2. Previous data is requested only when the printed iteration is greater than 1.

Treat checkpoint files as sensitive. Restoring from a checkpoint skips the work already stored in that file.

### Output Files

`--output` asks for the output encryption key before the derivation starts, then writes the finished key:

```sh
slowkey derive -i 10 --output ~/output.enc
```

```text
✔ Enter your output encryption key · ********

Hardening the output encryption key using SlowKey

SlowKey Parameters:
  Iterations: 10
  Length: 32
  Scrypt: (implementation: libsodium, log_n: 20, r: 8, p: 1)
  Argon2id: (implementation: libsodium, version: 19, m_cost: 2097152, t_cost: 2)
  Balloon Hash: (hash: SHA512, s_cost: 131072, t_cost: 1)

Fingerprint: 438AD0BD7EF347F5

Output is (please highlight to see): 0xda158bedf00e5abba900e0c027c249912e3ad5ce54304fdb54f1939ddb14232a

Saved encrypted output to "~/output.enc"
```

```sh
slowkey output show --input ~/output.enc
```

```text
Output:
  Version: 2:
  Data (please highlight to see): 0xda158bedf00e5abba900e0c027c249912e3ad5ce54304fdb54f1939ddb14232a
  Previous Iteration's Data (please highlight to see): 0x339f2d3942a0eafba023a76b70148efd0b57aa760c17e61a2047b11c771d7e9b

SlowKey Parameters:
  Iterations: 10
  Length: 32
  Scrypt: (implementation: libsodium, log_n: 20, r: 8, p: 1)
  Argon2id: (implementation: libsodium, version: 19, m_cost: 2097152, t_cost: 2)
  Balloon Hash: (hash: SHA512, s_cost: 131072, t_cost: 1)

Fingerprint: 438AD0BD7EF347F5
```

`--verify` derives the last iteration from the stored previous data and checks the password and salt:

```sh
slowkey output show --input ~/output.enc --verify
```

```text
Verifying the output...

The password, salt and internal data are correct
```

## Benchmarks

```sh
slowkey bench
```

The suite uses production input sizes. It covers SHA-512 and Keccak-512 on the initial buffers, the double hash for the initial step and an iteration step, both Scrypt backends, both Argon2id backends, Balloon Hash, SlowKey with every backend combination, a two-iteration run, checkpoint resume, sanity mode, fingerprinting, checkpoint hashing, and ChaCha20-Poly1305 encrypt/decrypt.

Progress goes to stderr. CSV results go to stdout and, with `--csv`, to a file:

```sh
slowkey bench --csv baseline.csv
slowkey bench --samples 5 --csv optimized.csv
slowkey bench compare baseline.csv optimized.csv
```

`compare` matches rows by `name` and prints median times with absolute and percent changes. A negative delta means the candidate is faster. CSV columns are `name`, `algorithm`, `implementation`, `params`, `samples`, `warmup`, `mean_ns`, `median_ns`, `min_ns`, `max_ns`, and `stddev_ns`. Times are integer nanoseconds. Use the same `--samples` value for both files.

GitHub CI runs the same release bench on Linux x64, Linux ARM64, macOS ARM64, macOS x64, and Windows x64, then uploads `slowkey-bench-<arch>` artifacts with the CSV results and host CPU and memory details.

## Stability Tests

`stability-test` repeats default-parameter derivations and checks each iteration against precomputed results. More tasks increase CPU and memory load, which makes hardware faults more likely to show up and also more likely to get the process killed. Pick a task count that fits the machine's cores and RAM.

```sh
slowkey stability-test -t 8
slowkey stability-test -t 8 --scrypt-rc --argon2-rc
```

```text
Setting up a stability test task pool with 8 tasks, each running 2000 iterations
```

The default is 2000 iterations. Stopping earlier still provides a partial check. A clean stability test does not replace a second independent derivation of the real password and salt.

Overheating RAM can produce silent errors even with on-die ECC. Keep the machine cool, and treat any mismatch as a hardware or configuration problem until a second run on another system agrees.

## Sanity Mode

`--sanity` runs Scrypt, Argon2id, and Balloon Hash twice, then recomputes the iteration double hash, and aborts if any pair of results differs. That is about 6.2 GiB with the default parameters.

Sanity mode checks the current machine during a real derivation. It still does not replace a second run, preferably on another system. Depending on the OS scheduler, `--sanity` can take about as long as a normal derivation or noticeably longer.

## License

SlowKey is available under the [MIT License](LICENSE).
