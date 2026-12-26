//! Build script for `pqvcs-cli` (`ord`).
//!
//! On Windows MSVC targets, delay-load `advapi32.dll`, `bcrypt.dll`,
//! `bcryptprimitives.dll`, and (when `hosted-client` is enabled) `ws2_32.dll`
//! for the `ord` binary so fast local commands do not eagerly load security,
//! crypto, or Winsock DLLs at process startup.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        println!("cargo:rustc-link-arg-bin=ord=/DELAYLOAD:advapi32.dll");
        println!("cargo:rustc-link-arg-bin=ord=/DELAYLOAD:bcrypt.dll");
        println!("cargo:rustc-link-arg-bin=ord=/DELAYLOAD:bcryptprimitives.dll");
        if std::env::var_os("CARGO_FEATURE_HOSTED_CLIENT").is_some() {
            println!("cargo:rustc-link-arg-bin=ord=/DELAYLOAD:ws2_32.dll");
        }
        println!("cargo:rustc-link-arg-bin=ord=delayimp.lib");
    }
}
