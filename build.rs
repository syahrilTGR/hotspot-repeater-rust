//! Sematkan ikon app + manifest DPI ke exe Windows lewat windres
//! (mingw). Target non-Windows tidak melakukan apa-apa. Resource
//! id 1 = ikon utama (jendela/taskbar/tray memuatnya dengan
//! LoadIconW(hinstance, MAKEINTRESOURCE(1))).

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/app.manifest");
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("windows") {
        return;
    }
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rc = manifest_dir.join("assets/app.rc");
    let res = out_dir.join("app.res");
    // windres dari toolchain mingw yang sama dengan linker
    // (.cargo/config.toml); fallback nama generik di PATH.
    let candidates = [
        "x86_64-w64-mingw32-windres",
        "x86_64-w64-mingw32-windres",
        "windres",
    ];
    let mut last_err = String::new();
    for windres in candidates {
        match Command::new(windres)
            .arg(&rc)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&res)
            .current_dir(&manifest_dir)
            .status()
        {
            Ok(status) if status.success() => {
                println!("cargo:rustc-link-arg={}", res.display());
                return;
            }
            Ok(status) => last_err = format!("{windres} exit {status}"),
            Err(e) => last_err = format!("{windres}: {e}"),
        }
    }
    panic!("windres gagal menyematkan ikon/manifest: {last_err}");
}
