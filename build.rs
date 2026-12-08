fn main() {
    let out_dir = format!("{}/protos", std::env::var("OUT_DIR").unwrap());

    std::fs::create_dir_all(&out_dir).unwrap();

    protobuf_codegen::Codegen::new()
        .pure()
        .out_dir(out_dir)
        .inputs(["protos/rendezvous.proto"])
        .include("protos")
        .customize(protobuf_codegen::Customize::default().tokio_bytes(true))
        .run()
        .expect("Codegen failed.");

    load_itkrug_env();
}

/// IT-Krug Fernwartung branding/CallerProof config.
///
/// This fork's branding strings and CallerProof signing keypair used to be hardcoded `pub const`
/// literals in src/config.rs. That meant the production signing *private key* was committed to
/// git in plaintext. This crate is pushed to a GitHub remote the MSP controls, and even for a
/// private repo, committing secrets to git history is bad practice (it survives repo deletion in
/// forks/clones/CI caches, can leak via a flipped visibility toggle, etc).
///
/// So instead these 6 values are now read at build time from a local, git-ignored `.env` file at
/// the crate root (see `.gitignore` and `.env.example`) and injected into the compiled binary via
/// `cargo:rustc-env`, which src/config.rs then reads with the `env!()` macro.
///
/// IMPORTANT: this is NOT a secrecy improvement for the compiled binary itself. `env!()` bakes
/// the value into the binary at compile time exactly as the old literal did -- anyone with the
/// built .exe can still extract the private key with `strings`/a disassembler, same as before.
/// The only thing this buys is "the value is no longer sitting in git history / readable by
/// anyone with repo access." Treat the compiled binary as having the same exposure as before.
///
/// This crate fork is only ever built by this one MSP, for this one branded client, from a
/// checkout that is expected to have a hand-provisioned `.env` -- it is not meant to support
/// arbitrary downstream consumers building this crate for unrelated purposes. So failing the
/// build outright when `.env` or one of the 6 keys is missing is intentional and desired: it is
/// far better to fail loudly at build time than to silently ship a binary with a blank/placeholder
/// production signing key.
fn load_itkrug_env() {
    const KEYS: &[&str] = &[
        "ITKRUG_APP_NAME",
        "ITKRUG_RENDEZVOUS_SERVER",
        "ITKRUG_RS_PUB_KEY",
        "ITKRUG_CALLER_PROOF_TECHNICIAN_ID",
        "ITKRUG_CALLER_PROOF_PUBLIC_KEY_B64",
        "ITKRUG_CALLER_PROOF_PRIVATE_KEY_B64",
    ];

    let env_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".env");
    println!("cargo:rerun-if-changed=.env");

    let contents = std::fs::read_to_string(&env_path).unwrap_or_else(|e| {
        panic!(
            "hbb_common build.rs: failed to read required `.env` file at {:?} ({e}).\n\
             This file holds the IT-Krug Fernwartung branding/CallerProof signing config and is \
             intentionally git-ignored (never committed). Create it by copying `.env.example` \
             (in this same directory) to `.env` and filling in real values for all keys: {:?}",
            env_path, KEYS
        )
    });

    let mut values: std::collections::HashMap<&str, String> = std::collections::HashMap::new();

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        // Allow optional surrounding quotes around the value, and strip inline comments/whitespace.
        let value = value.trim();
        let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
        let value = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')).unwrap_or(value);

        if let Some(&known_key) = KEYS.iter().find(|&&k| k == key) {
            values.insert(known_key, value.to_owned());
        }
    }

    for &key in KEYS {
        match values.get(key) {
            Some(value) if !value.is_empty() => {
                println!("cargo:rustc-env={}={}", key, value);
            }
            _ => {
                panic!(
                    "hbb_common build.rs: required key `{key}` is missing or empty in {:?}.\n\
                     See `.env.example` in this same directory for the full list of required \
                     keys and what each one is for.",
                    env_path
                );
            }
        }
    }
}
