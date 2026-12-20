use std::env;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(openmac_target_esp32s3)");
    println!("cargo:rerun-if-env-changed=OPENMAC_IDF_TARGET");

    let target = env::var("TARGET").unwrap_or_default();
    let idf_target = env::var("OPENMAC_IDF_TARGET").unwrap_or_default();
    if target == "xtensa-esp32s3-none-elf" || idf_target == "esp32s3" {
        println!("cargo:rustc-cfg=openmac_target_esp32s3");
    }
}
