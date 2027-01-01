use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=WAYMESH_RELAY_PATH");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("relay.bin");
    let Some(path) = env::var_os("WAYMESH_RELAY_PATH").map(PathBuf::from) else {
        fs::write(output, []).unwrap();
        return;
    };
    assert!(path.is_absolute(), "WAYMESH_RELAY_PATH must be absolute");
    assert!(!path.to_string_lossy().contains(['\n', '\r']));
    println!("cargo:rerun-if-changed={}", path.display());
    let meta = path.metadata().expect("Cannot read relay metadata");
    assert!(
        meta.is_file() && (64..=128 * 1024 * 1024).contains(&meta.len()),
        "Invalid relay file"
    );
    let elf = fs::read(path).expect("Cannot read relay");
    assert!(
        elf.len() >= 64
            && elf.starts_with(b"\x7fELF\x02\x01\x01")
            && matches!(elf[7], 0 | 3)
            && matches!(elf[16..18], [2 | 3, 0])
            && elf[18..20] == [62, 0]
            && elf[20..24] == [1, 0, 0, 0]
            && elf[24..32] != [0; 8]
            && elf[52..54] == [64, 0]
            && elf[54..56] == [56, 0],
        "Expected an x86-64 Linux ELF executable"
    );
    let offset = u64::from_le_bytes(elf[32..40].try_into().unwrap());
    let count = u16::from_le_bytes(elf[56..58].try_into().unwrap());
    assert!(
        offset >= 64
            && offset.saturating_add(u64::from(count) * 56) <= elf.len() as u64
            && elf[offset as usize..]
                .chunks_exact(56)
                .take(usize::from(count))
                .any(|p| p[0..4] == [1, 0, 0, 0] && p[4] & 1 != 0),
        "Expected an executable load segment"
    );
    fs::write(output, elf).unwrap();
}
