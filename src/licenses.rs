//! The licenses of the libraries built into this program. They travel inside
//! it, because it's often handed on as a single file. Collected by
//! `scripts/licenses.py`.

use std::io::Read;

static PACKED: &[u8] = include_bytes!("../data/licenses.txt.gz");

pub fn text() -> String {
    let mut out = include_str!("../LICENSE").to_string();
    out.push('\n');
    let _ = flate2::read::GzDecoder::new(PACKED).read_to_string(&mut out);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_program_carries_its_licenses() {
        let text = super::text();
        for part in
            ["Permission is hereby granted", "Apache License", "Mozilla Public License", "tokio 1.", "musl libc"]
        {
            assert!(text.contains(part), "{part}");
        }
        assert!(text.contains("Copyright notices for The Rust Standard Library"));
    }
}
