fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_abi = std::env::var("CARGO_CFG_TARGET_ABI").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let dll = match target_arch.as_str() {
        "x86_64" => "winfsp-x64.dll",
        "x86" => "winfsp-x86.dll",
        "aarch64" => "winfsp-a64.dll",
        other => panic!("unsupported Windows target architecture for WinFsp: {other}"),
    };

    // Apply `/DELAYLOAD` directly to final `crodef-ffi` targets (`crodef_ffi.dll`, tests)
    // because Cargo `rustc-link-arg` from `crodef-win-winfsp/build.rs` is not transitive.
    match (target_env.as_str(), target_abi.as_str()) {
        ("msvc", _) => {
            println!("cargo:rustc-link-lib=dylib=delayimp");
            println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}");
        }
        ("gnu", "llvm") => {
            println!("cargo:rustc-link-arg=-Wl,--delayload={dll}");
        }
        ("gnu", _) => {
            println!(
                "cargo:warning=DELAYLOAD is not supported on *-pc-windows-gnu; {dll} will be loaded at process start."
            );
        }
        (other_env, other_abi) => {
            panic!(
                "unsupported Windows target env/abi for WinFsp delayload: {other_env}/{other_abi}"
            );
        }
    }
}
