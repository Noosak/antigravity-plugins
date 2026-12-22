use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn update_hash(hasher: &mut Sha256, root: &Path, path: &Path) {
    let bytes = fs::read(path)
        .unwrap_or_else(|e| panic!("failed reading '{}' for src hash: {e}", path.display()));
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    hasher.update(rel.as_bytes());
    hasher.update(b"\0");
    // Normalize CRLF -> LF so hash matches across Windows and Linux checkouts.
    let normalized: Vec<u8> = bytes.into_iter().filter(|&b| b != b'\r').collect();
    hasher.update(&normalized);
    hasher.update(b"\0");
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");

    let mut hasher = Sha256::new();
    update_hash(&mut hasher, &manifest_dir, &manifest_dir.join("Cargo.toml"));
    let lock = manifest_dir.join("Cargo.lock");
    if lock.is_file() {
        update_hash(&mut hasher, &manifest_dir, &lock);
    }
    update_hash(&mut hasher, &manifest_dir, &manifest_dir.join("build.rs"));

    let mut rs_files = Vec::new();
    collect_rs_files(&manifest_dir.join("src"), &mut rs_files);
    rs_files.sort();
    for f in rs_files {
        update_hash(&mut hasher, &manifest_dir, &f);
    }

    let digest = hasher.finalize();
    let hex16: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    println!("cargo:rustc-env=AGY_GATE_SRC_HASH={hex16}");
}
