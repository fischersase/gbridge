use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_dir = manifest_dir.join("../../../protocol");
    let proto_file = proto_dir.join("gbridge.proto");

    println!("cargo:rerun-if-changed={}", proto_file.display());

    // Compile `.proto` in pure Rust so Linux/Windows CI builds never require a system `protoc`.
    let file_descriptors = protox::compile([&proto_file], [&proto_dir])?;

    let mut config = prost_build::Config::new();
    config.compile_fds(file_descriptors)?;
    Ok(())
}
