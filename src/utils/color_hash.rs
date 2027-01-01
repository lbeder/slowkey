use std::io::Cursor;

use byteorder::{BigEndian, ReadBytesExt};
use crossterm::style::Color;

pub fn color_hash(data: &[u8; 32]) -> Color {
    let v = Cursor::new(data).read_u32::<BigEndian>().unwrap();

    let b = (v & 0xFF) as u8;
    let g = ((v >> 8) & 0xFF) as u8;
    let r = ((v >> 16) & 0xFF) as u8;

    Color::Rgb { r, g, b }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_hash_uses_the_first_four_bytes_as_rgb() {
        let mut data = [0u8; 32];
        data[0] = 0x11;
        data[1] = 0x22;
        data[2] = 0x33;
        data[3] = 0x44;
        assert_eq!(
            color_hash(&data),
            Color::Rgb {
                r: 0x22,
                g: 0x33,
                b: 0x44
            }
        );
    }
}
