//! No-op build script that anchors host `syn` (`full`, `visit-mut`) feature
//! unification under Cargo resolver v2 across single-crate, test, interim, and
//! workspace builds.

use syn as _;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
