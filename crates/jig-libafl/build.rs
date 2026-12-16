/* SPDX-License-Identifier: MIT */
//! Link the libunicorn the installed Python `unicorn` wheel already ships.
//!
//! jig-core does not link Unicorn itself. It calls the function pointers the
//! host passes in `JigBind`. This spike is that host, so the binary needs
//! `uc_open` and the rest. CI installs the Python package before `cargo test`,
//! which is where the wheel's `libunicorn.so.2` comes from.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let so = std::env::var_os("JIG_UNICORN_LIB")
        .map(PathBuf::from)
        .or_else(find_via_python)
        .filter(|path| path.is_file());
    let Some(so) = so else {
        panic!(
            "libunicorn.so.2 not found. Install the Python unicorn package \
             (pip install 'unicorn>=2.1') or set JIG_UNICORN_LIB to that file."
        );
    };
    let dir = so.parent().unwrap_or_else(|| Path::new("."));
    println!("cargo:rerun-if-env-changed=JIG_UNICORN_LIB");
    println!("cargo:rustc-link-arg={}", so.display());
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}", dir.display());
}

fn find_via_python() -> Option<PathBuf> {
    for program in ["python3", "python"] {
        let output = Command::new(program)
            .args([
                "-c",
                "import pathlib, unicorn\n\
                 root = pathlib.Path(unicorn.__file__).resolve().parent\n\
                 so = root / 'lib' / 'libunicorn.so.2'\n\
                 print(so if so.is_file() else '')",
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8(output.stdout).ok()?;
        let path = text.trim();
        if !path.is_empty() {
            return Some(PathBuf::from(path));
        }
    }
    None
}
