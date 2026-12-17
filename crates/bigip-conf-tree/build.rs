// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Compiles the model and tmsh parts of the catalogue, which the text reader
//! loads at run time.

fn main() {
    let catalogue = bigip_catalogue::compile(&bigip_catalogue::own_inputs())
        .unwrap_or_else(|error| panic!("the catalogue does not compile: {error}"));
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("model.catalogue"), catalogue.to_text())
        .expect("the build can write OUT_DIR");
    println!("cargo::rerun-if-changed=build.rs");
}
