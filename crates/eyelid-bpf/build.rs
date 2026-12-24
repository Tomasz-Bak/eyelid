use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_clang() -> Option<PathBuf> {
    // 1. Explicit environment override
    if let Ok(path) = env::var("CLANG") {
        let p = PathBuf::from(path);
        if is_clang(&p) {
            return Some(p);
        }
    }

    // 2. Search directories in PATH
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("clang");
            if is_clang(&candidate) {
                return Some(candidate);
            }
        }
    }

    // 3. Search versioned LLVM paths (/usr/lib/llvm/*/bin/clang)
    for ver in (16..=30).rev() {
        let candidate = PathBuf::from(format!("/usr/lib/llvm/{}/bin/clang", ver));
        if is_clang(&candidate) {
            return Some(candidate);
        }
    }

    // 4. Fallback system binaries
    for candidate_str in ["/usr/bin/clang", "/usr/local/bin/clang"] {
        let candidate = PathBuf::from(candidate_str);
        if is_clang(&candidate) {
            return Some(candidate);
        }
    }

    None
}

fn is_clang(path: &Path) -> bool {
    Command::new(path)
        .arg("--version")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let bpf_src_dir = manifest_dir.join("src").join("bpf");

    println!("cargo:rerun-if-env-changed=CLANG");
    println!("cargo:rerun-if-changed=build.rs");
    println!(
        "cargo:rerun-if-changed={}",
        bpf_src_dir.join("vmlinux_defs.h").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        bpf_src_dir.join("maps.bpf.h").display()
    );

    let clang = match find_clang() {
        Some(c) => c,
        None => {
            panic!(
                "clang compiler not found! Clang 16+ is required to compile eBPF programs.\n\
                 Ensure clang is in PATH or set CLANG=/path/to/clang."
            );
        }
    };

    let bpf_sources = ["process.bpf.c", "socket.bpf.c"];

    for src_name in &bpf_sources {
        let src_path = bpf_src_dir.join(src_name);
        println!("cargo:rerun-if-changed={}", src_path.display());

        let obj_name = src_name.strip_suffix(".c").unwrap_or(src_name).to_string() + ".o";
        let out_obj_path = out_dir.join(&obj_name);

        let status = Command::new(&clang)
            .arg("-target")
            .arg("bpf")
            .arg("-O2")
            .arg("-g")
            .arg("-Wall")
            .arg("-Werror")
            .arg("-I")
            .arg(&bpf_src_dir)
            .arg("-c")
            .arg(&src_path)
            .arg("-o")
            .arg(&out_obj_path)
            .status()
            .unwrap_or_else(|e| panic!("Failed to execute clang on {}: {}", src_path.display(), e));

        if !status.success() {
            panic!(
                "Clang compilation of {} failed with status {}",
                src_path.display(),
                status
            );
        }
    }
}
