use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=winres/rsrc.rc");
    println!("cargo:rerun-if-changed=winres/gbf-dock.ico");
    println!("cargo:rerun-if-changed=winres/app.manifest");
    println!("cargo:rerun-if-changed=assets/ui.html");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "msvc" {
        if try_msvc_rc(&out_dir) {
            return;
        }
        if try_gnu_windres(&out_dir) {
            return;
        }
        println!("cargo:warning=neither rc.exe nor windres found; building without embedded icon/manifest");
    } else {
        if try_gnu_windres(&out_dir) {
            return;
        }
        println!("cargo:warning=windres not found or failed; building without embedded icon/manifest");
    }
}

fn find_windows_sdk_rc() -> Vec<PathBuf> {
    let mut results = Vec::new();
    for root in [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ] {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver_dir in versions {
            let candidate = ver_dir.join("x64").join("rc.exe");
            if candidate.is_file() {
                results.push(candidate);
            }
        }
    }
    results
}

fn try_msvc_rc(out_dir: &Path) -> bool {
    let res_path = out_dir.join("rsrc.res");
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(rc) = env::var("RC") {
        if !rc.trim().is_empty() {
            candidates.push(PathBuf::from(rc));
        }
    }
    candidates.push(PathBuf::from("rc.exe"));
    candidates.extend(find_windows_sdk_rc());

    for rc in candidates {
        if let Ok(status) = Command::new(&rc)
            .args([
                "/nologo",
                "/DEMBED_MANIFEST",
                "/I",
                "winres",
                "/fo",
                &res_path.to_string_lossy(),
                "winres/rsrc.rc",
            ])
            .status()
        {
            if status.success() {
                println!("cargo:rustc-link-arg-bin=GBF-Dock={}", res_path.display());
                return true;
            }
        }
    }
    false
}

fn try_gnu_windres(out_dir: &Path) -> bool {
    let obj_path = out_dir.join("rsrc.o");
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(w) = env::var("WINDRES") {
        if !w.trim().is_empty() {
            candidates.push(w);
        }
    }
    candidates.push("windres".to_string());

    for candidate in candidates {
        if let Ok(status) = Command::new(&candidate)
            .args([
                "-I",
                "winres",
                "-i",
                "winres/rsrc.rc",
                "-O",
                "coff",
                "-o",
                &obj_path.to_string_lossy(),
            ])
            .status()
        {
            if status.success() {
                println!("cargo:rustc-link-arg-bin=GBF-Dock={}", obj_path.display());
                return true;
            }
        }
    }
    false
}
