// ML-DSA-87 from vendored mldsa-native, portable C only (see vendor/README.md).
fn main() {
    println!("cargo:rerun-if-changed=vendor/mldsa-native");
    cc::Build::new()
        .file("vendor/mldsa-native/mldsa/mldsa_native.c")
        .include("vendor/mldsa-native/mldsa")
        .define("MLD_CONFIG_PARAMETER_SET", "87")
        .define("MLD_CONFIG_NAMESPACE_PREFIX", "ribo_mldsa87")
        .define("MLD_CONFIG_NO_RANDOMIZED_API", None)
        .opt_level(3)
        .compile("ribo_mldsa87");
}
