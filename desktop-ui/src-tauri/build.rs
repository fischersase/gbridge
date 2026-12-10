fn main() {
    // Give the Windows MSVC main/OS threads an 8 MB stack (matching Linux's 8 MB default instead
    // of Windows' 1 MB default) so TLS handshakes + base64 payloads never trigger 0xC00000FD.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:8388608");
    }
    tauri_build::build();
}
