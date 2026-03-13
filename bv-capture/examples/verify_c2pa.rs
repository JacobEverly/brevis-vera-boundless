//! Verify C2PA metadata on a signed JPEG.
//!
//! Usage:
//!   cargo run -p bv-capture --example verify_c2pa -- <signed.jpg>

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: {} <signed.jpg>", args[0]);
        std::process::exit(1);
    }
    let path = &args[1];
    let bytes = std::fs::read(path).expect("read file");

    // Extract
    let prov = bv_capture::extract_c2pa_from_bytes(&bytes).expect("extract_c2pa");
    println!("=== C2PA Provenance ===");
    println!("Device:      {}", prov.device);
    println!("Subject org: {}", prov.cert_subject_org);
    println!("Subject CN:  {:?}", prov.cert_subject_cn);
    println!("Issuer org:  {:?}", prov.cert_issuer_org);
    println!("Issuer CN:   {:?}", prov.cert_issuer_cn);
    println!("Actions:     {:?}", prov.actions);
    println!("Timestamp:   {:?}", prov.timestamp);
    println!("Fingerprint: {:?}", prov.cert_fingerprint);

    // Verify
    match bv_capture::verify_c2pa(&bytes) {
        Ok(_) => println!("\nC2PA verification: PASSED"),
        Err(e) => println!("\nC2PA verification: FAILED ({})", e),
    }

    // JUMBF labels
    match bv_capture::list_jumbf_labels(&bytes) {
        Ok(labels) => println!("\nJUMBF labels: {:?}", labels),
        Err(e) => println!("\nJUMBF labels: ERROR ({})", e),
    }

    // Raw hex around key offsets: cbor box header at 299835, after protected headers ~300900
    bv_capture::dump_jumbf_bytes_at(&bytes, &[299835, 299843, 300893, 300900, 300910]);

    // COSE components
    match bv_capture::extract_cose_components(&bytes) {
        Ok(Some(c)) => println!("\nCOSE extraction: SUCCESS ({} bytes protected, {} bytes claim, sig_r={:?}...)",
            c.protected_headers.len(), c.claim_cbor.len(), &c.signature_r[..4]),
        Ok(None) => println!("\nCOSE extraction: NOT FOUND"),
        Err(e) => println!("\nCOSE extraction: ERROR ({})", e),
    }

    // Debug COSE structure via ciborium
    debug_cose_ciborium(&bytes);

    // JUMBF tree
    match bv_capture::dump_jumbf_tree(&bytes) {
        Ok(tree) => println!("\nJUMBF tree:\n{}", tree),
        Err(e) => println!("\nJUMBF tree: ERROR ({})", e),
    }

    // Image dimensions
    let img = image::load_from_memory(&bytes).expect("decode image");
    println!("Dimensions:  {}x{}", img.width(), img.height());
    println!("RGBA bytes:  {} bytes", img.width() * img.height() * 4);
}

fn debug_cose_ciborium(jpeg_bytes: &[u8]) {
    use ciborium::Value;

    // Get raw JUMBF, find sig cbor via public API helpers
    let raw_cbor = match bv_capture::debug_find_sig_cbor_raw(jpeg_bytes) {
        Some(data) => data,
        None => {
            println!("\nCOSE debug: no sig cbor found");
            return;
        }
    };
    println!("\nCOSE debug: raw_cbor len={}", raw_cbor.len());
    let hex16: String = raw_cbor[..raw_cbor.len().min(32)]
        .iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
    println!("  first32: {hex16}");
    let tail16: String = raw_cbor[raw_cbor.len().saturating_sub(32)..]
        .iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
    println!("  last32:  {tail16}");

    // Parse with ciborium
    let val: Value = match ciborium::de::from_reader(std::io::Cursor::new(&raw_cbor)) {
        Ok(v) => v,
        Err(e) => {
            println!("  ciborium parse error: {e}");
            return;
        }
    };

    // Unwrap tag
    let (tag, arr) = match val {
        Value::Tag(t, inner) => match *inner {
            Value::Array(a) => (Some(t), a),
            _ => { println!("  tagged value is not array"); return; }
        },
        Value::Array(a) => (None, a),
        _ => { println!("  not array or tagged array"); return; }
    };
    println!("  tag={tag:?}, array_len={}", arr.len());

    for (i, elem) in arr.iter().enumerate() {
        match elem {
            Value::Bytes(b) => {
                let preview: String = b[..b.len().min(16)]
                    .iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ");
                println!("  [{i}] Bytes({}) first16=[{preview}]", b.len());
            }
            Value::Map(m) => {
                println!("  [{i}] Map({} entries)", m.len());
                for (ki, (k, v)) in m.iter().enumerate() {
                    let k_desc = describe_value(k);
                    let v_desc = describe_value(v);
                    println!("      key[{ki}]={k_desc}, val[{ki}]={v_desc}");
                }
            }
            Value::Null => println!("  [{i}] Null"),
            Value::Integer(n) => println!("  [{i}] Integer({n:?})"),
            Value::Text(s) => println!("  [{i}] Text({:?})", &s[..s.len().min(80)]),
            Value::Bool(b) => println!("  [{i}] Bool({b})"),
            Value::Array(a) => println!("  [{i}] Array({})", a.len()),
            Value::Tag(t, inner) => println!("  [{i}] Tag({t}, {})", describe_value(inner)),
            _ => println!("  [{i}] Other"),
        }
    }
}

fn describe_value(v: &ciborium::Value) -> String {
    use ciborium::Value;
    match v {
        Value::Bytes(b) => format!("Bytes({})", b.len()),
        Value::Integer(n) => format!("Int({n:?})"),
        Value::Text(s) => format!("Text({:?})", &s[..s.len().min(40)]),
        Value::Map(m) => format!("Map({})", m.len()),
        Value::Array(a) => format!("Array({})", a.len()),
        Value::Null => "Null".to_string(),
        Value::Bool(b) => format!("Bool({b})"),
        Value::Tag(t, _) => format!("Tag({t})"),
        _ => "Other".to_string(),
    }
}
