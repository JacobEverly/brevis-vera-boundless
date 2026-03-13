//! Sign a JPEG with C2PA using a test EC P-256 certificate.
//!
//! Usage:
//!   cargo run -p bv-capture --example sign_c2pa -- <source.jpg> <dest.jpg> <cert.pem> <key.pem>

use std::io::Cursor;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "Usage: {} <source.jpg> <dest.jpg> <cert.pem> <key.pem>",
            args[0]
        );
        std::process::exit(1);
    }
    let source = &args[1];
    let dest = &args[2];
    let cert_path = &args[3];
    let key_path = &args[4];

    let cert_pem = std::fs::read(cert_path).expect("read cert");
    let key_pem = std::fs::read(key_path).expect("read key");

    let signer =
        c2pa::create_signer::from_keys(&cert_pem, &key_pem, c2pa::SigningAlg::Es256, None)
            .expect("create signer");

    let manifest_json = r#"{
        "claim_generator": "BrevisVera/DemoSigner/1.0",
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [
                        { "action": "c2pa.created" }
                    ]
                }
            }
        ]
    }"#;

    let source_bytes = std::fs::read(source).expect("read source");
    let mut src_cursor = Cursor::new(&source_bytes);
    let mut dest_buf = Cursor::new(Vec::new());

    let mut builder = c2pa::Builder::from_json(manifest_json).expect("build manifest");
    builder
        .sign(&*signer, "image/jpeg", &mut src_cursor, &mut dest_buf)
        .expect("sign");

    let output = dest_buf.into_inner();
    std::fs::write(dest, &output).expect("write dest");
    println!("Signed: {} -> {} ({} bytes)", source, dest, output.len());
}
