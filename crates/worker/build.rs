use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

const PIN: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

fn main() {
    println!("cargo::rerun-if-env-changed=WAYMESH_WINTUN_PATH");
    println!("cargo::rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("wintun.dll");
    let Some(path) = env::var_os("WAYMESH_WINTUN_PATH").map(PathBuf::from) else {
        return fs::write(out, []).unwrap();
    };
    assert!(
        path.is_absolute(),
        "WAYMESH_WINTUN_PATH requires an absolute path"
    );
    assert!(!path.to_string_lossy().contains(['\n', '\r']));
    println!("cargo::rerun-if-changed={}", path.display());
    let bytes = fs::read(path).expect("cannot read Wintun build input");
    assert!(
        bytes.len() == 427_552 && format!("{:x}", Sha256::digest(&bytes)) == PIN,
        "expected the pinned Wintun 0.14.1 AMD64 DLL"
    );
    fs::write(out, bytes).unwrap();
}
