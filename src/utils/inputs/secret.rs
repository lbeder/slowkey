use super::version::Version;
use crate::{
    log,
    utils::chacha20poly1305::{ChaCha20Poly1305, Nonce},
};
use crossterm::style::Stylize;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

#[derive(PartialEq, Debug, Clone)]
pub struct SecretOptions {
    pub path: PathBuf,
    pub key: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SecretInnerData {
    pub password: String,
    pub salt: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SecretData {
    pub version: Version,
    pub data: SecretInnerData,
}

impl SecretData {
    pub fn print(&self) {
        let output = format!(
            "{}:\n  {}: {}\n  {} (please highlight to see): {}\n  {} (please highlight to see): {}",
            "Secrets".yellow(),
            "Version".green(),
            u8::from(self.version.clone()),
            "Salt".green(),
            self.data.salt.as_str().black().on_black(),
            "Password".green(),
            self.data.password.as_str().black().on_black()
        );

        log!("{}\n", output);
    }
}

pub struct Secret {
    path: PathBuf,
    cipher: ChaCha20Poly1305,
}

impl Secret {
    pub fn new(opts: &SecretOptions) -> Self {
        Self {
            path: opts.path.clone(),
            cipher: ChaCha20Poly1305::new(&opts.key),
        }
    }

    pub fn open(&self) -> SecretData {
        if !self.path.exists() {
            panic!("Secrets file \"{}\" does not exist", self.path.to_str().unwrap());
        }

        if !self.path.is_file() {
            panic!("Secrets file \"{}\" is not a file", self.path.to_str().unwrap());
        }

        let file = File::open(&self.path).unwrap();
        let mut reader = BufReader::new(file);

        // Read the first byte (version)
        let mut version_byte = [0u8; 1];
        reader.read_exact(&mut version_byte).unwrap();
        let version = Version::from(version_byte[0]);

        // Return the struct based on the version
        match version {
            Version::V1 => {
                let mut encrypted_data = Vec::new();
                reader.read_to_end(&mut encrypted_data).unwrap();

                let encrypted_bytes = match hex::decode(encrypted_data) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        panic!(
                            "Failed to decode encrypted data from secrets file \"{}\": {}\nThe file may be corrupted.",
                            self.path.display(),
                            e
                        );
                    },
                };

                let data = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.cipher.decrypt(&encrypted_bytes)
                })) {
                    Ok(d) => d,
                    Err(_) => {
                        panic!(
                            "Failed to decrypt secrets file \"{}\".\nThis usually means the encryption key is incorrect.",
                            self.path.display()
                        );
                    },
                };

                SecretData { version, data }
            },
        }
    }

    pub fn save(&self, data: &SecretData) {
        if let Some(parent) = self.path.parent() {
            if !parent.exists() {
                std::fs::create_dir_all(parent).unwrap();
            }
        }

        if self.path.exists() {
            panic!("Secrets file \"{}\" already exists", self.path.to_str().unwrap());
        }

        let file = File::create(&self.path).unwrap();
        let mut writer = BufWriter::new(file);

        // Write the version as u8 first
        let version_byte: u8 = data.version.clone().into();
        writer.write_all(&[version_byte]).unwrap();

        let encrypted_data = self.cipher.encrypt(Nonce::Random, &data.data);

        writer.write_all(hex::encode(encrypted_data).as_bytes()).unwrap();
        writer.flush().unwrap();
    }

    pub fn reencrypt(input_path: &Path, key: Vec<u8>, output_path: &Path, new_key: Vec<u8>) {
        if !input_path.exists() {
            panic!("Input path \"{}\" does not exist", input_path.display());
        }

        if input_path.is_dir() {
            panic!("Input path \"{}\" is a directory", input_path.display());
        }

        if output_path.exists() {
            panic!("Output path \"{}\" already exists", output_path.display());
        }

        let input_secret = Secret::new(&SecretOptions {
            path: input_path.to_path_buf(),
            key,
        });

        let decrypted_data = input_secret.open();

        let output_secret = Secret::new(&SecretOptions {
            path: output_path.to_path_buf(),
            key: new_key,
        });

        output_secret.save(&decrypted_data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
    const NEW_KEY: &[u8] = b"fedcba9876543210fedcba9876543210";

    fn temp_file(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "slowkey-secret-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn sample_secret() -> SecretData {
        SecretData {
            version: Version::V1,
            data: SecretInnerData {
                password: "password".to_string(),
                salt: "saltsaltsaltsalt".to_string(),
            },
        }
    }

    #[test]
    fn secret_round_trip() {
        let path = temp_file("round-trip");
        let secret = Secret::new(&SecretOptions {
            path: path.clone(),
            key: KEY.to_vec(),
        });
        secret.save(&sample_secret());

        let opened = secret.open();
        assert_eq!(opened.data.password, "password");
        assert_eq!(opened.data.salt, "saltsaltsaltsalt");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn secret_reencrypt_round_trip() {
        let input = temp_file("input");
        let output = temp_file("reencrypted");
        Secret::new(&SecretOptions {
            path: input.clone(),
            key: KEY.to_vec(),
        })
        .save(&sample_secret());

        Secret::reencrypt(&input, KEY.to_vec(), &output, NEW_KEY.to_vec());
        let opened = Secret::new(&SecretOptions {
            path: output.clone(),
            key: NEW_KEY.to_vec(),
        })
        .open();
        assert_eq!(opened.data.password, "password");
        assert_eq!(opened.data.salt, "saltsaltsaltsalt");

        let _ = std::fs::remove_file(input);
        let _ = std::fs::remove_file(output);
    }

    #[test]
    #[should_panic(expected = "already exists")]
    fn secret_save_rejects_existing_file() {
        let path = temp_file("exists");
        std::fs::write(&path, b"taken").unwrap();
        Secret::new(&SecretOptions {
            path: path.clone(),
            key: KEY.to_vec(),
        })
        .save(&sample_secret());
    }
}
