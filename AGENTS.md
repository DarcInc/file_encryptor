# file_encryptor

## Structure

Single Rust binary in `src/main.rs`. No tests, no subcrates, no CI config.

## Commands

- Build: `cargo build`
- Run: `cargo run`
- Clippy: `cargo clippy`
- Format: `cargo fmt`

## Notes

- Edition 2024. Dependencies (`rcgen`, `rustls`, `clap`) are declared but not yet wired up in code — `main.rs` is still a stub.
- Only `/target` is in `.gitignore`.
- After code changes are complete run `cargo build` and fix any errors from the build.
- After all errors are fixed, run `cargo clippy` and fix any errors from that.
- Do not install any new rust versions or update rust versions.
