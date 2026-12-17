#[path = "build_support/darwin_tcp.rs"]
mod darwin_tcp;

fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "freebsd" {
        println!("cargo:rerun-if-changed=src/mount/freebsd_gate.c");
        cc::Build::new()
            .file("src/mount/freebsd_gate.c")
            .compile("freebsd_gate");
    }
    if matches!(os.as_str(), "freebsd" | "openbsd") {
        println!("cargo:rerun-if-changed=src/source/bsd_disk.c");
        cc::Build::new()
            .file("src/source/bsd_disk.c")
            .compile("bsd_disk");
    }
    if os == "macos" {
        println!("cargo:rerun-if-changed=build_support/darwin_tcp.rs");
        darwin_tcp::generate();
        println!("cargo:rustc-link-lib=framework=IOKit");
        println!("cargo:rustc-link-lib=framework=DiskArbitration");
    }
}
