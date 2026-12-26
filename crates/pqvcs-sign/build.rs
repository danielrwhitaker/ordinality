//! Build script for `pqvcs-sign`.
//!
//! On Windows MSVC targets, delay-load `bcrypt.dll`, `bcryptprimitives.dll`,
//! and (when `https-transport` is enabled) `ws2_32.dll` for the `pqvcs-sign`
//! binary so offline invocations and help/version queries do not eagerly load
//! crypto or Winsock DLLs at process startup.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        println!("cargo:rustc-link-arg-bin=pqvcs-sign=/DELAYLOAD:bcrypt.dll");
        println!("cargo:rustc-link-arg-bin=pqvcs-sign=/DELAYLOAD:bcryptprimitives.dll");
        if std::env::var_os("CARGO_FEATURE_HTTPS_TRANSPORT").is_some() {
            println!("cargo:rustc-link-arg-bin=pqvcs-sign=/DELAYLOAD:ws2_32.dll");
        }
        println!("cargo:rustc-link-arg-bin=pqvcs-sign=delayimp.lib");
    }
}
