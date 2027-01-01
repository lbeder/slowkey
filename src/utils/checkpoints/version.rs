use serde::{Deserialize, Serialize};

#[repr(u8)]
#[derive(Serialize, Deserialize, Clone)]
pub enum Version {
    V2 = 2,
}

impl From<u8> for Version {
    fn from(value: u8) -> Self {
        match value {
            2 => Version::V2,
            _ => panic!("Invalid version!"),
        }
    }
}

impl From<Version> for u8 {
    fn from(version: Version) -> u8 {
        version as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_version_round_trips() {
        assert_eq!(u8::from(Version::from(2)), 2);
    }

    #[test]
    #[should_panic(expected = "Invalid version")]
    fn checkpoint_version_rejects_unknown_value() {
        let _ = Version::from(1);
    }
}
