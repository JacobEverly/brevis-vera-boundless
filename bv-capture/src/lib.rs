//! C2PA provenance extraction, verification, and canonical image commitment.
//!
//! **Production pipeline:**
//! - `extract_c2pa()` — reads C2PA manifest from a real JPEG, extracts provenance metadata
//! - `verify_c2pa()` — verifies the C2PA manifest signature on JPEG bytes
//! - `extract_c2pa_raw_signature()` — extracts raw ECDSA components for in-guest verification
//! - `decode_rgba()` / `decode_rgba_from_bytes()` — canonical JPEG→RGBA decode
//! - `compute_commitment()` — SHA-256 canonical image commitment
//!
//! **Test-only utilities** (mock ECDSA, NOT used in the production pipeline):
//! - `sign_mock()`, `sign_image()`, `sign_commitment()`, `verify_signature()`, etc.
//!
//! The canonical commitment is `SHA-256([width: u32 BE][height: u32 BE][RGBA bytes])`.
//! The authoritative commitment is always the one computed inside the ZK guest —
//! the host computes the same value for the verifier's cross-check.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;
use std::sync::OnceLock;

use bv_core::{canonical_commitment_input, C2paProvenance};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_parser::prelude::*;

// ─── Trust anchor registry ───────────────────────────────────────────────────

/// Embedded Brevis Vera demo root CA certificate (canonical copy in assets/certs/).
const BREVIS_ROOT_CA_PEM: &str = include_str!("../../assets/certs/root_ca_cert.pem");

/// Embedded C2PA conformance trust list (18 root/intermediate CAs from Google,
/// DigiCert, SSL.com, Adobe, Irdeto, Trufo, vivo, Xiaomi, Tauth Labs).
const C2PA_TRUST_LIST_PEM: &str = include_str!("trust/c2pa_trust_list.pem");

/// Trust anchor entry: human-readable name + DER bytes for signature verification.
struct TrustAnchor {
    name: String,
    der: Vec<u8>,
}

/// Lazily-built map: SHA-256 fingerprint (lowercase hex) → TrustAnchor.
static TRUSTED_ROOTS: OnceLock<HashMap<String, TrustAnchor>> = OnceLock::new();

fn trusted_roots() -> &'static HashMap<String, TrustAnchor> {
    TRUSTED_ROOTS.get_or_init(|| {
        let mut map = HashMap::new();
        for pem_data in [BREVIS_ROOT_CA_PEM, C2PA_TRUST_LIST_PEM] {
            let mut remaining = pem_data.as_bytes();
            loop {
                // Skip whitespace and non-PEM comment lines (e.g. "Subject ..." labels).
                loop {
                    let pos = remaining.iter().position(|&b| !matches!(b, b'\n' | b'\r' | b' '));
                    remaining = match pos { Some(i) => &remaining[i..], None => break };
                    if remaining.starts_with(b"-----BEGIN") { break; }
                    // Skip this line.
                    let eol = remaining.iter().position(|&b| b == b'\n')
                        .map(|i| i + 1)
                        .unwrap_or(remaining.len());
                    remaining = &remaining[eol..];
                }
                if remaining.is_empty() || !remaining.starts_with(b"-----BEGIN") { break; }
                match x509_parser::pem::parse_x509_pem(remaining) {
                    Ok((rest, pem)) => {
                        let fp = hex::encode(Sha256::digest(&pem.contents));
                        let name = X509Certificate::from_der(&pem.contents).ok()
                            .and_then(|(_, c)| {
                                extract_dn_attr(c.subject(), "CN")
                                    .or_else(|| extract_dn_attr(c.subject(), "O"))
                            })
                            .unwrap_or_else(|| "Unknown CA".to_string());
                        map.insert(fp, TrustAnchor { name, der: pem.contents.clone() });
                        remaining = rest;
                    }
                    Err(_) => break,
                }
            }
        }
        map
    })
}

// ─── Errors ──────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum BvCaptureError {
    #[error("image decode failed: {0}")]
    ImageDecode(#[from] image::ImageError),

    #[error("signature parse failed: {0}")]
    SignatureParse(String),

    #[error("public key parse failed: {0}")]
    PublicKeyParse(String),

    #[error("private key parse failed: {0}")]
    PrivateKeyParse(String),

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("C2PA manifest not found in image")]
    C2paNotFound,

    #[error("C2PA error: {0}")]
    C2pa(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

// ─── Image decoding (canonical pipeline) ─────────────────────────────────────

/// Decode a JPEG or PNG file into a raw 8-bit RGBA pixel buffer.
/// Returns `(rgba_pixels, width, height)`.
///
/// This uses `image::open()` which reads from a file path.
pub fn decode_rgba(path: &Path) -> Result<(Vec<u8>, u32, u32), BvCaptureError> {
    let img = image::open(path)?;
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    Ok((rgba.into_raw(), width, height))
}

/// Decode JPEG or PNG bytes in memory to a raw 8-bit RGBA pixel buffer.
/// Returns `(rgba_pixels, width, height)`.
///
/// For PNG (edited image verification) this uses `image::load_from_memory`. For JPEG
/// (original images in the proving pipeline), use `decode_jpeg_to_rgba()` instead —
/// it uses `zune-jpeg` directly, matching the guest's canonical decoder.
pub fn decode_rgba_from_bytes(bytes: &[u8]) -> Result<(Vec<u8>, u32, u32), BvCaptureError> {
    let img = image::load_from_memory(bytes)?;
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    Ok((rgba.into_raw(), width, height))
}

// ─── Canonical JPEG decode (zune-jpeg) ────────────────────────────────────────

/// Decode JPEG bytes to RGBA using `zune-jpeg` directly.
///
/// This is the **canonical JPEG decoder** — the same crate (`zune-jpeg`) is used
/// in the ZK guest (no_std) to decode the C2PA-signed JPEG inside the circuit.
/// Both host and guest must produce bit-exact RGBA for the same JPEG input.
///
/// The `image` crate already uses `zune-jpeg` internally for JPEG decoding,
/// so `decode_rgba_from_bytes()` (via `image::load_from_memory`) should produce
/// identical RGBA output. However, for the production pipeline, prefer this function
/// to avoid any intermediate processing differences.
///
/// Output: 8-bit RGBA, 4 bytes per pixel (alpha = 255 for opaque JPEGs).
pub fn decode_jpeg_to_rgba(jpeg_bytes: &[u8]) -> Result<(Vec<u8>, u32, u32), BvCaptureError> {
    use zune_jpeg::zune_core::bytestream::ZCursor;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    use zune_jpeg::JpegDecoder;

    let options = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGBA);
    let cursor = ZCursor::new(jpeg_bytes);
    let mut decoder = JpegDecoder::new_with_options(cursor, options);
    let pixels = decoder
        .decode()
        .map_err(|e| BvCaptureError::C2pa(format!("zune-jpeg decode failed: {e:?}")))?;

    let (width, height) = decoder
        .dimensions()
        .ok_or_else(|| BvCaptureError::C2pa("zune-jpeg: no dimensions after decode".into()))?;

    Ok((pixels, width as u32, height as u32))
}

// ─── Commitment ──────────────────────────────────────────────────────────────

/// Compute the canonical image commitment for an RGBA pixel buffer.
///
/// `SHA-256([width: u32 BE][height: u32 BE][RGBA bytes])`
///
/// Width and height are included so the same pixel data at different dimensions
/// produces a different commitment. The authoritative `original_hash` is the one
/// computed inside the ZK guest; this function produces the same value for the
/// verifier's cross-check.
pub fn compute_commitment(pixels: &[u8], width: u32, height: u32) -> [u8; 32] {
    Sha256::digest(canonical_commitment_input(width, height, pixels)).into()
}

// ─── C2PA provenance extraction ──────────────────────────────────────────────

/// Extract C2PA provenance metadata from a real C2PA-signed JPEG file.
///
/// Reads the JUMBF manifest embedded in the JPEG and extracts device model,
/// timestamp, certificate issuer, and action assertions.
///
/// Returns `None` if no C2PA manifest is found (the image is not C2PA-signed).
pub fn extract_c2pa(path: &Path) -> Result<C2paProvenance, BvCaptureError> {
    let bytes = std::fs::read(path)?;
    extract_c2pa_from_bytes(&bytes)
}

/// Extract C2PA provenance metadata from in-memory JPEG bytes.
pub fn extract_c2pa_from_bytes(jpeg_bytes: &[u8]) -> Result<C2paProvenance, BvCaptureError> {
    let mut cursor = Cursor::new(jpeg_bytes);
    let reader = c2pa::Reader::from_stream("image/jpeg", &mut cursor)
        .map_err(|e| BvCaptureError::C2pa(e.to_string()))?;

    let manifest = reader
        .active_manifest()
        .ok_or(BvCaptureError::C2paNotFound)?;

    // c2pa v0.75 uses claim_generator_info (array of objects) in v2 claims;
    // claim_generator() returns None for v2 manifests, so fall back to info[0].name.
    let device = manifest
        .claim_generator()
        .and_then(|s| {
            let p = s.split('/').next().unwrap_or("");
            if p.is_empty() { None } else { Some(p.to_string()) }
        })
        .or_else(|| {
            manifest
                .claim_generator_info
                .as_ref()
                .and_then(|v| v.first())
                .map(|i| i.name.clone())
        })
        .unwrap_or_else(|| "Unknown".to_string());

    let timestamp = manifest.time();

    // manifest.issuer() returns the subject O= field (misleadingly named)
    let cert_subject_org = manifest.issuer().unwrap_or_else(|| "Unknown".to_string());
    let cert_subject_cn = manifest.common_name();

    // Parse the raw cert chain PEM for issuer, validity, and fingerprint
    let cert_details = manifest
        .signature_info()
        .map(|sig| parse_cert_chain(sig.cert_chain()))
        .unwrap_or_default();

    let actions = extract_actions(manifest);

    Ok(C2paProvenance {
        device,
        timestamp,
        cert_subject_org,
        cert_subject_cn,
        cert_issuer_org: cert_details.issuer_org,
        cert_issuer_cn: cert_details.issuer_cn,
        cert_valid_from: cert_details.valid_from,
        cert_valid_until: cert_details.valid_until,
        cert_fingerprint: cert_details.fingerprint,
        actions,
    })
}

/// Verify the C2PA manifest signature on in-memory JPEG bytes.
///
/// Returns the provenance metadata if the signature is valid.
/// Returns an error if verification fails or no manifest is found.
///
/// Used by `bv verify` in the fallback (verifier-side ECDSA) path.
pub fn verify_c2pa(jpeg_bytes: &[u8]) -> Result<C2paProvenance, BvCaptureError> {
    let mut cursor = Cursor::new(jpeg_bytes);
    let reader = c2pa::Reader::from_stream("image/jpeg", &mut cursor)
        .map_err(|e| BvCaptureError::C2pa(e.to_string()))?;

    // Check validation status — any errors mean the signature is invalid
    if let Some(statuses) = reader.validation_status() {
        for status in statuses {
            let code = status.code();
            // Codes starting with "otgp." or "assertion." may indicate issues
            // but the c2pa crate's validation_status only contains failures
            if code.contains(".error") || code.contains("failure") {
                return Err(BvCaptureError::C2pa(format!(
                    "C2PA validation failed: {} - {}",
                    code,
                    status.explanation().unwrap_or("no explanation")
                )));
            }
        }
    }

    // If we get here, the manifest was parsed successfully.
    // The c2pa crate validates the signature during from_stream.
    extract_c2pa_from_bytes(jpeg_bytes)
}

/// Raw C2PA ECDSA signature components for in-guest P-256 verification.
///
/// All fields are fixed-size `[u8; 32]` — the host handles all DER/SEC1 parsing.
#[derive(Debug, Clone)]
pub struct C2paRawSignature {
    /// Hash of the C2PA claim (the signed message).
    pub claim_hash: [u8; 32],
    /// ECDSA signature r component.
    pub sig_r: [u8; 32],
    /// ECDSA signature s component.
    pub sig_s: [u8; 32],
    /// P-256 public key x coordinate.
    pub pubkey_x: [u8; 32],
    /// P-256 public key y coordinate.
    pub pubkey_y: [u8; 32],
}

/// Extract raw C2PA ECDSA signature components for in-guest verification.
///
/// **Status: STUB** — extracting raw COSE signature components from C2PA's JUMBF
/// manifest requires lower-level parsing (coset crate for COSE_Sign1, plus DER→scalar
/// conversion). If this proves too complex, fall back to verifier-side ECDSA.
///
/// Returns zeroed fields (fallback mode) until implemented.
pub fn extract_c2pa_raw_signature(
    _path: &Path,
) -> Result<Option<C2paRawSignature>, BvCaptureError> {
    // TODO: Implement raw COSE signature extraction for in-guest ECDSA.
    //
    // Steps needed:
    // 1. Parse JUMBF manifest from JPEG to find the COSE_Sign1 structure
    // 2. Extract the protected header + payload (claim hash) from COSE_Sign1
    // 3. Parse the DER-encoded ECDSA signature into (r, s) scalars
    // 4. Extract the signing certificate's public key and decompose SEC1 → (x, y)
    //
    // For now, return None to indicate fallback mode (verifier checks C2PA externally).
    Ok(None)
}

// ─── COSE component extraction (Part A) ───────────────────────────────────

/// Extracted COSE_Sign1 components from a C2PA-signed JPEG.
///
/// These raw components are passed to the ZK guest for in-circuit ECDSA verification.
/// The guest reconstructs the COSE Sig_structure1 TBS from `protected_headers` and
/// `claim_cbor`, hashes it with SHA-256, and verifies the ECDSA P-256 signature.
#[derive(Debug, Clone)]
pub struct CoseComponents {
    /// COSE protected headers (raw CBOR bytes from the COSE_Sign1 structure).
    pub protected_headers: Vec<u8>,
    /// C2PA claim CBOR (the COSE payload).
    pub claim_cbor: Vec<u8>,
    /// ECDSA P-256 signature r component (32 bytes, big-endian scalar).
    pub signature_r: [u8; 32],
    /// ECDSA P-256 signature s component (32 bytes, big-endian scalar).
    pub signature_s: [u8; 32],
    /// Uncompressed EC P-256 public key (65 bytes: 0x04 || X || Y).
    pub pubkey: Vec<u8>,
    /// X.509 certificate chain (PEM-encoded: signing cert + intermediates).
    pub cert_chain_pem: Vec<u8>,
}

/// Parse COSE_Sign1 CBOR using ciborium's generic Value tree.
///
/// Used as a last-resort fallback when coset's typed deserializer fails (e.g. Sony cameras
/// with non-standard COSE header keys). Extracts only the two raw-bytes fields needed:
/// element 0 (protected headers bstr) and element 3 (signature bstr).
fn extract_cose_fields_via_ciborium(
    cbor: &[u8],
) -> Result<(Vec<u8>, [u8; 32], [u8; 32]), BvCaptureError> {
    use ciborium::Value;

    let val: Value = ciborium::de::from_reader(std::io::Cursor::new(cbor))
        .map_err(|e| BvCaptureError::C2pa(format!("ciborium COSE_Sign1 parse failed: {e}")))?;

    // Unwrap optional CBOR tag (tag 18 for COSE_Sign1).
    let arr = match val {
        Value::Tag(_, inner) => match *inner {
            Value::Array(a) => a,
            _ => return Err(BvCaptureError::C2pa("COSE_Sign1 tagged value is not array".into())),
        },
        Value::Array(a) => a,
        _ => return Err(BvCaptureError::C2pa("COSE_Sign1 is not an array or tagged array".into())),
    };
    if arr.len() != 4 {
        return Err(BvCaptureError::C2pa(format!(
            "COSE_Sign1 array has {} elements, expected 4",
            arr.len()
        )));
    }

    // Element 0: protected headers (bstr containing CBOR-encoded header map).
    let protected_headers = match &arr[0] {
        Value::Bytes(b) => b.clone(),
        _ => return Err(BvCaptureError::C2pa("COSE_Sign1 protected headers is not bstr".into())),
    };

    // Element 3: signature (bstr, 64 bytes for ECDSA P-256 = r||s).
    // Note: some cameras (Sony) store the actual signature outside the COSE array
    // (e.g. in a sony.original.signature box). In that case element 3 is not a bstr.
    let sig_bytes = match &arr[3] {
        Value::Bytes(b) => b.clone(),
        _ => return Err(BvCaptureError::C2pa(
            "COSE_Sign1 signature element is not a bstr — camera may use non-standard \
             signature storage (e.g. Sony sony.original.signature)".into()
        )),
    };
    if sig_bytes.len() != 64 {
        return Err(BvCaptureError::C2pa(format!(
            "expected 64-byte P-256 signature, got {} bytes",
            sig_bytes.len()
        )));
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig_bytes[..32]);
    s.copy_from_slice(&sig_bytes[32..]);

    Ok((protected_headers, r, s))
}

/// Extract COSE_Sign1 components from a C2PA-signed JPEG for in-guest ECDSA verification.
///
/// Parses the JUMBF manifest to find the COSE_Sign1 structure, extracts:
/// - Protected headers (raw CBOR)
/// - Claim CBOR (the COSE payload, from a separate JUMBF box)
/// - ECDSA P-256 signature (r, s) scalars
/// - Signing certificate's uncompressed public key
/// - Certificate chain PEM
///
/// Returns `None` if no C2PA manifest is found.
pub fn extract_cose_components(
    jpeg_bytes: &[u8],
) -> Result<Option<CoseComponents>, BvCaptureError> {
    // 1. Extract JUMBF data from JPEG APP11 markers
    let jumbf = match jumbf::extract_jumbf_from_jpeg(jpeg_bytes) {
        Some(data) => data,
        None => return Ok(None),
    };

    // 2. Parse JUMBF box tree
    let boxes = jumbf::parse_boxes(&jumbf);

    // 3. Find the signature COSE_Sign1 CBOR
    let sig_cbor = jumbf::find_box_by_uuid(&boxes, &jumbf::C2PA_SIGNATURE_UUID)
        .ok_or_else(|| BvCaptureError::C2pa("c2pa.signature box not found in JUMBF".into()))?;

    // 4. Parse COSE_Sign1 → extract (protected_headers_raw, signature_r, signature_s).
    //
    // We only need two raw byte fields from the COSE_Sign1 structure:
    //   - protected headers: the bstr (element 0 of the COSE array)
    //   - signature: the bstr (element 3), split into r||s
    //
    // Try coset first (works for well-formed / our own signed images). Fall back to
    // direct ciborium Value extraction for cameras (e.g. Sony) that produce
    // non-standard unprotected headers that confuse coset's typed deserializer.
    use coset::{CborSerializable, TaggedCborSerializable};

    let (protected_headers, signature_r, signature_s): (Vec<u8>, [u8; 32], [u8; 32]) = {
        // Helper: extract the two fields we need from a parsed CoseSign1.
        let from_coset = |sign1: coset::CoseSign1| -> Option<(Vec<u8>, [u8; 32], [u8; 32])> {
            let ph = sign1.protected.original_data.clone()?;
            let sig = &sign1.signature;
            if sig.len() != 64 { return None; }
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            r.copy_from_slice(&sig[..32]);
            s.copy_from_slice(&sig[32..]);
            Some((ph, r, s))
        };

        // First attempt: coset on the tree-walked cbor bytes.
        let coset_ok = coset::CoseSign1::from_tagged_slice(&sig_cbor)
            .or_else(|_| coset::CoseSign1::from_slice(&sig_cbor))
            .ok()
            .and_then(from_coset);

        if let Some(result) = coset_ok {
            result
        } else {
            // Fallback: read signature directly from raw JUMBF (bypasses the parent
            // boundary clamping that truncates the cbor box by ~32 bytes), then parse
            // using ciborium's generic Value API which is tolerant of non-standard headers.
            let raw_cbor = jumbf::find_sig_cbor_raw(&jumbf)
                .ok_or_else(|| BvCaptureError::C2pa(
                    "COSE_Sign1 parse failed and raw JUMBF fallback unavailable".into()
                ))?;
            // Try coset on the full untruncated bytes first.
            let coset_raw_ok = coset::CoseSign1::from_tagged_slice(&raw_cbor)
                .or_else(|_| coset::CoseSign1::from_slice(&raw_cbor))
                .ok()
                .and_then(from_coset);
            if let Some(result) = coset_raw_ok {
                result
            } else {
                // Last resort: parse COSE_Sign1 directly as a ciborium Value tree.
                // This handles cameras whose unprotected headers use non-integer keys
                // or other CBOR features that coset's typed deserializer rejects.
                extract_cose_fields_via_ciborium(&raw_cbor)?
            }
        }
    };

    // 5. Find the claim CBOR (separate box in JUMBF, detached payload)
    let claim_cbor = jumbf::find_box_by_uuid(&boxes, &jumbf::C2PA_CLAIM_UUID)
        .ok_or_else(|| BvCaptureError::C2pa("c2pa.claim box not found in JUMBF".into()))?;

    // 6. Extract cert chain PEM and public key via the c2pa crate's high-level API
    let mut cursor = Cursor::new(jpeg_bytes);
    let reader = c2pa::Reader::from_stream("image/jpeg", &mut cursor)
        .map_err(|e| BvCaptureError::C2pa(e.to_string()))?;
    let manifest = reader
        .active_manifest()
        .ok_or(BvCaptureError::C2paNotFound)?;

    let sig_info = manifest
        .signature_info()
        .ok_or_else(|| BvCaptureError::C2pa("no signature_info in manifest".into()))?;
    let cert_chain_pem = sig_info.cert_chain().as_bytes().to_vec();

    // Extract uncompressed public key (65 bytes: 0x04 || X || Y) from leaf cert
    let pubkey = extract_uncompressed_pubkey_from_pem(sig_info.cert_chain())?;

    Ok(Some(CoseComponents {
        protected_headers,
        claim_cbor,
        signature_r,
        signature_s,
        pubkey,
        cert_chain_pem,
    }))
}

// ─── Part B: JPEG split + asset binding ────────────────────────────────────

/// Split a C2PA-signed JPEG at the JUMBF manifest boundary.
///
/// Returns `(pre_manifest, post_manifest)` where the JUMBF APP11 markers are excluded.
/// Concatenating `pre ++ post` yields a valid JPEG that decodes to the same pixels
/// (APP11 markers are metadata — removing them doesn't affect pixel data).
///
/// The guest uses this split to compute `SHA256(pre || post)` for asset binding verification
/// without any JPEG marker parsing.
pub fn split_jpeg_at_manifest(jpeg_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), BvCaptureError> {
    let ranges = jumbf::find_jumbf_marker_ranges(jpeg_bytes);
    if ranges.is_empty() {
        return Err(BvCaptureError::C2pa(
            "no JUMBF APP11 markers found in JPEG".into(),
        ));
    }
    let start = ranges.first().unwrap().0;
    let end = ranges.last().unwrap().1;
    Ok((jpeg_bytes[..start].to_vec(), jpeg_bytes[end..].to_vec()))
}

/// Extract the `c2pa.hash.data` assertion CBOR from a JPEG's JUMBF manifest.
///
/// This assertion contains the expected hash of the JPEG with the manifest excluded.
/// The guest verifies that `SHA256(assertion_cbor)` appears in the authenticated claim CBOR,
/// and that `SHA256(pre || post)` appears in the assertion CBOR.
pub fn extract_data_hash_assertion(
    jpeg_bytes: &[u8],
) -> Result<Option<Vec<u8>>, BvCaptureError> {
    let jumbf_data = jumbf::extract_jumbf_from_jpeg(jpeg_bytes)
        .ok_or_else(|| BvCaptureError::C2pa("no JUMBF data in JPEG".into()))?;
    let boxes = jumbf::parse_boxes(&jumbf_data);
    Ok(jumbf::find_box_by_label(&boxes, "c2pa.hash.data"))
}

/// Extract the raw JUMBF box content of the `c2pa.hash.data` assertion.
///
/// Returns the raw bytes of the assertion superbox content (jumd + cbor child boxes
/// with their headers). This is what C2PA hashes for assertion references in the claim.
pub fn extract_data_hash_assertion_raw(
    jpeg_bytes: &[u8],
) -> Result<Option<Vec<u8>>, BvCaptureError> {
    let jumbf_data = jumbf::extract_jumbf_from_jpeg(jpeg_bytes)
        .ok_or_else(|| BvCaptureError::C2pa("no JUMBF data in JPEG".into()))?;
    Ok(jumbf::find_raw_box_content_by_label(&jumbf_data, "c2pa.hash.data").map(|s| s.to_vec()))
}

/// Exclusion range from a C2PA data hash assertion.
#[derive(Debug, Clone)]
pub struct DataHashExclusion {
    pub start: u64,
    pub length: u64,
}

/// Parsed details of a C2PA `c2pa.hash.data` assertion.
#[derive(Debug, Clone)]
pub struct DataHashDetails {
    pub exclusions: Vec<DataHashExclusion>,
    pub expected_hash: Vec<u8>,
    pub alg: String,
}

/// Parse the `c2pa.hash.data` assertion CBOR to extract exclusion ranges and expected hash.
pub fn parse_data_hash_details(
    jpeg_bytes: &[u8],
) -> Result<Option<DataHashDetails>, BvCaptureError> {
    let cbor = match extract_data_hash_assertion(jpeg_bytes)? {
        Some(data) => data,
        None => return Ok(None),
    };
    use ciborium::Value;
    let val: Value = ciborium::de::from_reader(Cursor::new(&cbor))
        .map_err(|e| BvCaptureError::C2pa(format!("data hash assertion CBOR parse failed: {e}")))?;
    let map = match val {
        Value::Map(m) => m,
        _ => return Err(BvCaptureError::C2pa("data hash assertion is not a CBOR map".into())),
    };
    let mut exclusions = Vec::new();
    let mut expected_hash = Vec::new();
    let mut alg = String::new();
    for (k, v) in &map {
        let key = match k {
            Value::Text(s) => s.as_str(),
            _ => continue,
        };
        match key {
            "exclusions" => {
                if let Value::Array(arr) = v {
                    for item in arr {
                        if let Value::Map(em) = item {
                            let mut start = 0u64;
                            let mut length = 0u64;
                            for (ek, ev) in em {
                                if let Value::Text(s) = ek {
                                    if let Value::Integer(n) = ev {
                                        let val: i128 = (*n).into();
                                        match s.as_str() {
                                            "start" => start = val as u64,
                                            "length" => length = val as u64,
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            exclusions.push(DataHashExclusion { start, length });
                        }
                    }
                }
            }
            "hash" => {
                if let Value::Bytes(b) = v {
                    expected_hash = b.clone();
                }
            }
            "alg" => {
                if let Value::Text(s) = v {
                    alg = s.clone();
                }
            }
            _ => {}
        }
    }
    Ok(Some(DataHashDetails { exclusions, expected_hash, alg }))
}

/// Compute the file hash using C2PA exclusion ranges (skip excluded byte ranges).
pub fn compute_data_hash_with_exclusions(
    jpeg_bytes: &[u8],
    exclusions: &[DataHashExclusion],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut pos = 0usize;
    // Sort exclusions by start offset
    let mut sorted: Vec<_> = exclusions.iter().collect();
    sorted.sort_by_key(|e| e.start);
    for excl in &sorted {
        let start = excl.start as usize;
        let end = (excl.start + excl.length) as usize;
        if start > pos && start <= jpeg_bytes.len() {
            hasher.update(&jpeg_bytes[pos..start]);
        }
        pos = end.min(jpeg_bytes.len());
    }
    if pos < jpeg_bytes.len() {
        hasher.update(&jpeg_bytes[pos..]);
    }
    hasher.finalize().into()
}

/// Extract the non-JUMBF C2PA exclusion ranges relative to pre_manifest.
///
/// Parses the `c2pa.hash.data` assertion, identifies the JUMBF exclusion range,
/// and returns the remaining exclusion ranges as (start, length) pairs relative
/// to the JPEG bytes before the JUMBF manifest.
pub fn extract_pre_hash_exclusions(
    jpeg_bytes: &[u8],
) -> Result<Vec<(u32, u32)>, BvCaptureError> {
    let details = match parse_data_hash_details(jpeg_bytes)? {
        Some(d) => d,
        None => return Ok(vec![]),
    };
    let marker_ranges = jumbf::find_jumbf_marker_ranges(jpeg_bytes);
    let jumbf_start = marker_ranges.first().map(|r| r.0 as u64).unwrap_or(0);
    let jumbf_end = marker_ranges.last().map(|r| r.1 as u64).unwrap_or(0);

    let mut result = Vec::new();
    for excl in &details.exclusions {
        // Skip the JUMBF exclusion range (handled by pre/post split)
        if excl.start >= jumbf_start && excl.start + excl.length <= jumbf_end {
            continue;
        }
        // Only include exclusions that fall within pre (before JUMBF start)
        if excl.start + excl.length <= jumbf_start {
            result.push((excl.start as u32, excl.length as u32));
        }
        // Exclusions in post would need offset adjustment — not yet needed
    }
    Ok(result)
}

/// List all assertion labels found in a JPEG's JUMBF manifest (for debugging).
pub fn list_jumbf_labels(jpeg_bytes: &[u8]) -> Result<Vec<String>, BvCaptureError> {
    let jumbf_data = jumbf::extract_jumbf_from_jpeg(jpeg_bytes)
        .ok_or_else(|| BvCaptureError::C2pa("no JUMBF data in JPEG".into()))?;
    let boxes = jumbf::parse_boxes(&jumbf_data);
    Ok(jumbf::list_all_labels(&boxes))
}

/// Dump the full JUMBF box tree for a JPEG (for debugging Sony/Canon parser issues).
/// Debug helper: extract the raw COSE_Sign1 CBOR from the signature box in the JUMBF.
pub fn debug_find_sig_cbor_raw(jpeg_bytes: &[u8]) -> Option<Vec<u8>> {
    let jumbf = jumbf::extract_jumbf_from_jpeg(jpeg_bytes)?;
    jumbf::find_sig_cbor_raw(&jumbf)
}

pub fn dump_jumbf_tree(jpeg_bytes: &[u8]) -> Result<String, BvCaptureError> {
    let jumbf_data = jumbf::extract_jumbf_from_jpeg(jpeg_bytes)
        .ok_or_else(|| BvCaptureError::C2pa("no JUMBF data in JPEG".into()))?;
    let boxes = jumbf::parse_boxes(&jumbf_data);
    let mut out = format!("JUMBF raw bytes: {}\n", jumbf_data.len());
    jumbf::dump_boxes(&boxes, 0, &mut out);
    Ok(out)
}

/// Dump raw bytes at specified absolute JUMBF offsets for debugging.
pub fn dump_jumbf_bytes_at(jpeg_bytes: &[u8], offsets: &[usize]) {
    let Some(jumbf) = jumbf::extract_jumbf_from_jpeg(jpeg_bytes) else { return; };
    for &off in offsets {
        if off + 16 <= jumbf.len() {
            let hex: Vec<String> = jumbf[off..off+16].iter().map(|b| format!("{:02x}", b)).collect();
            println!("  JUMBF[@{}]: {}", off, hex.join(" "));
        }
    }
}

/// Check if `needle` (a 32-byte hash) appears as a contiguous subsequence in `haystack`.
///
/// Used by the ZK guest to verify that a hash value appears in authenticated CBOR data.
/// Cryptographically sound: SHA-256 collision resistance makes false positives negligible.
pub fn contains_hash_subsequence(haystack: &[u8], needle: &[u8; 32]) -> bool {
    haystack
        .windows(32)
        .any(|window| window == needle.as_slice())
}

/// Extract uncompressed EC P-256 public key (65 bytes) from a PEM cert chain.
///
/// Parses the first (leaf) certificate, extracts the EC public key, and converts
/// it to uncompressed form (0x04 || X || Y).
fn extract_uncompressed_pubkey_from_pem(pem_chain: &str) -> Result<Vec<u8>, BvCaptureError> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem_chain.as_bytes())
        .map_err(|e| BvCaptureError::C2pa(format!("failed to parse cert PEM: {e}")))?;
    let (_, cert) = x509_parser::prelude::X509Certificate::from_der(&pem.contents)
        .map_err(|e| BvCaptureError::C2pa(format!("failed to parse X.509 cert: {e}")))?;

    // The SubjectPublicKeyInfo for EC keys has the public point as the bit string
    let spki = cert.public_key();
    let key_data = &*spki.subject_public_key.data;

    // For uncompressed EC P-256: should be 65 bytes starting with 0x04
    if key_data.len() == 65 && key_data[0] == 0x04 {
        return Ok(key_data.to_vec());
    }

    // If it's compressed (33 bytes starting with 0x02 or 0x03), decompress via p256
    if (key_data.len() == 33) && (key_data[0] == 0x02 || key_data[0] == 0x03) {
        let point = EncodedPoint::from_bytes(key_data)
            .map_err(|e| BvCaptureError::PublicKeyParse(e.to_string()))?;
        let vk = VerifyingKey::from_encoded_point(&point)
            .map_err(|e| BvCaptureError::PublicKeyParse(e.to_string()))?;
        return Ok(vk.to_encoded_point(false).as_bytes().to_vec());
    }

    Err(BvCaptureError::PublicKeyParse(format!(
        "unexpected EC public key format: {} bytes, first byte 0x{:02x}",
        key_data.len(),
        key_data.first().copied().unwrap_or(0)
    )))
}

// ─── Certificate chain verification ──────────────────────────────────────────

/// Result of verifying a C2PA X.509 certificate chain.
#[derive(Debug)]
pub struct CertChainVerifyResult {
    /// Leaf cert's EC P-256 pubkey == `c2pa_pubkey` from the ZK proof. Critical binding.
    pub leaf_pubkey_match: bool,
    /// Each cert's ECDSA signature verifies under the next cert's key (root: self-signed).
    pub chain_signatures_valid: bool,
    /// All certs are within their validity period (not_before ≤ now ≤ not_after).
    pub all_certs_time_valid: bool,
    /// Number of certs parsed from the PEM chain.
    pub cert_count: usize,
    /// Subject DN of the leaf (signing) cert (full string).
    pub leaf_subject: String,
    /// Issuer DN of the leaf cert (full string).
    pub leaf_issuer: String,
    /// Common name (CN) of the leaf cert subject.
    pub leaf_subject_cn: Option<String>,
    /// Organization (O) of the leaf cert subject.
    pub leaf_subject_org: Option<String>,
    /// Common name (CN) of the issuing CA.
    pub leaf_issuer_cn: Option<String>,
    /// Organization (O) of the issuing CA.
    pub leaf_issuer_org: Option<String>,
    /// SHA-256 fingerprint of the leaf cert DER bytes (lowercase hex).
    pub cert_fingerprint: Option<String>,
    /// RFC 2822 validity-start of the leaf cert.
    pub leaf_valid_from: String,
    /// RFC 2822 validity-end of the leaf cert.
    pub leaf_valid_until: String,
    /// Error message (chain parse or signature failure); `None` on full success.
    pub error: Option<String>,
    /// Root cert fingerprint matches a pinned trust anchor.
    pub root_trusted: bool,
    /// Name of the matched trust anchor CA (e.g. "Brevis Vera Root CA", "DigiCert ECC P384 Root for C2PA G1").
    pub trust_anchor_name: Option<String>,
}

/// Extract a named attribute ("CN" or "O") from an X.509 distinguished name.
fn extract_dn_attr(name: &x509_parser::x509::X509Name, attr: &str) -> Option<String> {
    match attr {
        "CN" => name.iter_common_name()
            .filter_map(|a| a.as_str().ok())
            .next()
            .map(|s| s.to_string()),
        "O" => name.iter_organization()
            .filter_map(|a| a.as_str().ok())
            .next()
            .map(|s| s.to_string()),
        _ => None,
    }
}

/// Verify a PEM-encoded X.509 certificate chain against the EC P-256 public key
/// committed by the ZK proof.
///
/// Checks:
/// 1. Leaf cert's EC P-256 public key == `expected_pubkey` (65-byte uncompressed).
/// 2. Each cert's signature verifies under the next cert's key; the last cert (root)
///    is verified as self-signed.
/// 3. All certs are within their `notBefore`/`notAfter` validity windows.
///
/// Trust-anchor validation (pinning the root to a known CA) is the caller's
/// responsibility — this function only checks internal chain consistency.
pub fn verify_cert_chain(cert_chain_pem: &[u8], expected_pubkey: &[u8]) -> CertChainVerifyResult {
    let mut result = CertChainVerifyResult {
        leaf_pubkey_match: false,
        chain_signatures_valid: false,
        all_certs_time_valid: false,
        cert_count: 0,
        leaf_subject: String::new(),
        leaf_issuer: String::new(),
        leaf_subject_cn: None,
        leaf_subject_org: None,
        leaf_issuer_cn: None,
        leaf_issuer_org: None,
        cert_fingerprint: None,
        leaf_valid_from: String::new(),
        leaf_valid_until: String::new(),
        error: None,
        root_trusted: false,
        trust_anchor_name: None,
    };

    let pem_str = match std::str::from_utf8(cert_chain_pem) {
        Ok(s) => s,
        Err(e) => {
            result.error = Some(format!("cert chain is not valid UTF-8: {e}"));
            return result;
        }
    };

    // Parse all DER byte arrays from the PEM chain (one per PEM block).
    let mut der_certs: Vec<Vec<u8>> = Vec::new();
    let mut remaining = pem_str.as_bytes();
    loop {
        // Skip leading whitespace/newlines between PEM blocks.
        let pos = remaining.iter().position(|&b| b != b'\n' && b != b'\r' && b != b' ');
        remaining = match pos {
            Some(i) => &remaining[i..],
            None => break,
        };
        if !remaining.starts_with(b"-----BEGIN") {
            break;
        }
        match x509_parser::pem::parse_x509_pem(remaining) {
            Ok((rest, pem)) => {
                der_certs.push(pem.contents.clone());
                remaining = rest;
            }
            Err(e) => {
                result.error = Some(format!("PEM parse error: {e}"));
                break;
            }
        }
    }

    if der_certs.is_empty() {
        result.error = Some("no X.509 certs found in PEM chain".to_string());
        return result;
    }
    result.cert_count = der_certs.len();

    // ── Leaf cert metadata ─────────────────────────────────────────────────
    match x509_parser::prelude::X509Certificate::from_der(&der_certs[0]) {
        Ok((_, leaf)) => {
            result.leaf_subject = leaf.subject().to_string();
            result.leaf_issuer = leaf.issuer().to_string();
            result.leaf_subject_cn = extract_dn_attr(leaf.subject(), "CN");
            result.leaf_subject_org = extract_dn_attr(leaf.subject(), "O");
            result.leaf_issuer_cn = extract_dn_attr(leaf.issuer(), "CN");
            result.leaf_issuer_org = extract_dn_attr(leaf.issuer(), "O");
            result.cert_fingerprint = Some(hex::encode(Sha256::digest(&der_certs[0])));
            result.leaf_valid_from = leaf.validity().not_before.to_rfc2822()
                .unwrap_or_else(|_| leaf.validity().not_before.to_string());
            result.leaf_valid_until = leaf.validity().not_after.to_rfc2822()
                .unwrap_or_else(|_| leaf.validity().not_after.to_string());

            // 1. Leaf cert pubkey == expected_pubkey
            let key_data = &*leaf.public_key().subject_public_key.data;
            let leaf_uncompressed: Option<Vec<u8>> = if key_data.len() == 65 && key_data[0] == 0x04 {
                Some(key_data.to_vec())
            } else if key_data.len() == 33 && (key_data[0] == 0x02 || key_data[0] == 0x03) {
                EncodedPoint::from_bytes(key_data).ok()
                    .and_then(|pt| VerifyingKey::from_encoded_point(&pt).ok())
                    .map(|vk| vk.to_encoded_point(false).as_bytes().to_vec())
            } else {
                None
            };
            result.leaf_pubkey_match = leaf_uncompressed.as_deref() == Some(expected_pubkey);
        }
        Err(e) => {
            result.error = Some(format!("leaf cert parse failed: {e}"));
            return result;
        }
    }

    // ── Validity period check ──────────────────────────────────────────────
    result.all_certs_time_valid = der_certs.iter().enumerate().all(|(i, der)| {
        match x509_parser::prelude::X509Certificate::from_der(der) {
            Ok((_, cert)) => cert.validity().is_valid(),
            Err(e) => {
                // Non-fatal: flag but don't overwrite an existing chain error.
                if result.error.is_none() {
                    result.error = Some(format!("cert[{i}] parse for validity check: {e}"));
                }
                false
            }
        }
    });

    // ── Chain signature verification ───────────────────────────────────────
    // cert[i] must be signed by cert[i+1]. For the last cert:
    //   - If self-signed (root included) → verify against itself.
    //   - If NOT self-signed (incomplete chain) → look for the issuer in our
    //     trust anchor store and verify against it (pinned intermediate or root).
    result.chain_signatures_valid = true;
    for i in 0..der_certs.len() {
        let cert_i = match x509_parser::prelude::X509Certificate::from_der(&der_certs[i]) {
            Ok((_, c)) => c,
            Err(e) => {
                result.chain_signatures_valid = false;
                result.error = Some(format!("cert[{i}] parse: {e}"));
                break;
            }
        };

        if i + 1 < der_certs.len() {
            // Not the last cert: verify against the next cert in chain.
            let cert_next = match x509_parser::prelude::X509Certificate::from_der(&der_certs[i + 1]) {
                Ok((_, c)) => c,
                Err(e) => {
                    result.chain_signatures_valid = false;
                    result.error = Some(format!("cert[{}] parse: {e}", i + 1));
                    break;
                }
            };
            if let Err(e) = cert_i.verify_signature(Some(cert_next.public_key())) {
                result.chain_signatures_valid = false;
                if result.error.is_none() {
                    result.error = Some(format!("cert[{i}] signature invalid: {e}"));
                }
                break;
            }
        } else {
            // Last cert: try self-signed first, then look up issuer in trust store.
            if cert_i.verify_signature(Some(cert_i.public_key())).is_ok() {
                // Self-signed root — OK.
            } else {
                // Incomplete chain: the last cert's issuer is external.
                // Check if the last cert itself is pinned in the trust store,
                // or find its issuer among trust anchors.
                let last_fp = hex::encode(Sha256::digest(&der_certs[i]));
                let pinned = trusted_roots().contains_key(&last_fp);

                if !pinned {
                    // Try to find an issuer cert in the trust store whose public key
                    // can verify this cert's signature.
                    let mut found_issuer = false;
                    for anchor in trusted_roots().values() {
                        if let Ok((_, anchor_cert)) = x509_parser::prelude::X509Certificate::from_der(&anchor.der) {
                            if cert_i.verify_signature(Some(anchor_cert.public_key())).is_ok() {
                                found_issuer = true;
                                break;
                            }
                        }
                    }
                    if !found_issuer {
                        result.chain_signatures_valid = false;
                        if result.error.is_none() {
                            result.error = Some(format!(
                                "cert[{i}] issuer not found: signed by '{}' which is not in the chain or trust store",
                                cert_i.issuer()
                            ));
                        }
                    }
                }
                // If pinned, we trust the cert directly — no signature check needed.
            }
        }
    }

    // ── Root trust anchor check ────────────────────────────────────────────
    // Check whether the last cert (or its issuer) is in the trust store.
    if let Some(last_der) = der_certs.last() {
        let last_fp = hex::encode(Sha256::digest(last_der));
        if let Some(anchor) = trusted_roots().get(&last_fp) {
            // The last cert itself is a trust anchor (pinned intermediate or self-signed root).
            result.root_trusted = true;
            result.trust_anchor_name = Some(anchor.name.clone());
        } else {
            // Check if any trust anchor can verify the last cert's signature (issuer in store).
            if let Ok((_, last_cert)) = x509_parser::prelude::X509Certificate::from_der(last_der) {
                for anchor in trusted_roots().values() {
                    if let Ok((_, anchor_cert)) = x509_parser::prelude::X509Certificate::from_der(&anchor.der) {
                        if last_cert.verify_signature(Some(anchor_cert.public_key())).is_ok() {
                            result.root_trusted = true;
                            result.trust_anchor_name = Some(anchor.name.clone());
                            break;
                        }
                    }
                }
            }
        }
    }

    result
}

// ─── JUMBF parser (C2PA manifest extraction from JPEG) ────────────────────

mod jumbf {
    //! Minimal JUMBF parser for extracting C2PA COSE_Sign1 and claim from JPEG.
    //!
    //! Handles:
    //! - JPEG APP11 marker scanning and multi-segment reassembly
    //! - ISO BMFF box tree parsing (jumb/jumd/cbor boxes)
    //! - C2PA signature and claim box identification by UUID

    use std::collections::BTreeMap;

    /// C2PA signature superbox UUID (identifies c2pa.signature in JUMBF)
    pub const C2PA_SIGNATURE_UUID: [u8; 16] = [
        0x63, 0x32, 0x63, 0x73, // "c2cs"
        0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
    ];

    /// C2PA claim superbox UUID (identifies c2pa.claim in JUMBF)
    pub const C2PA_CLAIM_UUID: [u8; 16] = [
        0x63, 0x32, 0x63, 0x6C, // "c2cl"
        0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
    ];

    /// A parsed JUMBF/ISO BMFF box.
    #[derive(Debug)]
    pub struct JumbfBox {
        pub box_type: [u8; 4],
        pub payload: Vec<u8>,
        pub children: Vec<JumbfBox>,
    }

    /// Extract raw JUMBF data from JPEG by scanning APP11 (0xEB) markers.
    ///
    /// Handles multi-segment JUMBF: groups segments by box instance number (En),
    /// sorts by sequence number (Z), and concatenates payloads.
    pub fn extract_jumbf_from_jpeg(data: &[u8]) -> Option<Vec<u8>> {
        if data.len() < 2 || data[0] != 0xFF || data[1] != 0xD8 {
            return None; // Not a JPEG
        }

        // Collect APP11 segments: (En, Z, payload)
        let mut segments: Vec<(u32, u32, Vec<u8>)> = Vec::new();
        let mut pos = 2;

        while pos + 1 < data.len() {
            // Find next marker
            if data[pos] != 0xFF {
                pos += 1;
                continue;
            }
            // Skip padding 0xFF bytes
            while pos + 1 < data.len() && data[pos + 1] == 0xFF {
                pos += 1;
            }
            if pos + 1 >= data.len() {
                break;
            }
            let marker = data[pos + 1];
            pos += 2;

            // Stop at SOS (Start of Scan) or EOI — all APP markers are before SOS
            if marker == 0xDA || marker == 0xD9 {
                break;
            }

            // Markers without length field
            if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                continue;
            }

            // Read segment length (2 bytes, includes itself)
            if pos + 1 >= data.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            if seg_len < 2 || pos + seg_len > data.len() {
                break;
            }

            if marker == 0xEB {
                // APP11 marker — check for JUMBF header
                let hdr = pos + 2; // skip Lp (length field)
                if hdr + 8 <= pos + seg_len {
                    let ci = u16::from_be_bytes([data[hdr], data[hdr + 1]]);
                    if ci == 0x4A50 {
                        // "JP" — this is a JUMBF segment
                        let en = u16::from_be_bytes([data[hdr + 2], data[hdr + 3]]) as u32;
                        let z = u32::from_be_bytes([
                            data[hdr + 4],
                            data[hdr + 5],
                            data[hdr + 6],
                            data[hdr + 7],
                        ]);
                        let payload = data[hdr + 8..pos + seg_len].to_vec();
                        segments.push((en, z, payload));
                    }
                }
            }

            pos += seg_len;
        }

        if segments.is_empty() {
            return None;
        }

        // Group by En, sort by Z, concatenate
        let mut groups: BTreeMap<u32, Vec<(u32, Vec<u8>)>> = BTreeMap::new();
        for (en, z, payload) in segments {
            groups.entry(en).or_default().push((z, payload));
        }

        // Use the first group (most common case: single JUMBF manifest)
        let (_, mut segs) = groups.into_iter().next()?;
        segs.sort_by_key(|(z, _)| *z);

        let mut result = Vec::new();
        for (i, (_, payload)) in segs.iter().enumerate() {
            if i == 0 {
                // First segment: payload starts with LBox+TBox (JUMBF box header).
                result.extend_from_slice(payload);
            } else {
                // Continuation segments duplicate LBox+TBox (8 bytes) at the start
                // of each packet payload. Skip these duplicated box header bytes
                // (matching the c2pa crate's JPEG XT APP11 reassembly convention).
                if payload.len() > 8 {
                    result.extend_from_slice(&payload[8..]);
                }
            }
        }

        Some(result)
    }

    /// Parse ISO BMFF boxes from raw JUMBF data.
    pub fn parse_boxes(data: &[u8]) -> Vec<JumbfBox> {
        let mut boxes = Vec::new();
        let mut offset = 0;

        while offset + 8 <= data.len() {
            let box_size = u32::from_be_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]) as usize;
            let box_type = [
                data[offset + 4],
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
            ];

            // Zero-padding: 8+ zero bytes between boxes (Sony/Canon JUMBF).
            // Standard JUMBF uses size=0 for "extends to end", but only with a valid
            // box type. All-zero header bytes are padding — skip them.
            if box_size == 0 && box_type == [0, 0, 0, 0] {
                let mut skip = offset + 8;
                while skip + 8 <= data.len()
                    && data[skip..skip + 4] == [0, 0, 0, 0]
                    && data[skip + 4..skip + 8] == [0, 0, 0, 0]
                {
                    skip += 8;
                }
                offset = skip;
                continue;
            }

            let actual_size = if box_size == 0 {
                data.len() - offset // extends to end
            } else if box_size == 1 && offset + 16 <= data.len() {
                // 64-bit extended size
                u64::from_be_bytes([
                    data[offset + 8],
                    data[offset + 9],
                    data[offset + 10],
                    data[offset + 11],
                    data[offset + 12],
                    data[offset + 13],
                    data[offset + 14],
                    data[offset + 15],
                ]) as usize
            } else {
                box_size
            };

            if actual_size < 8 {
                break;
            }
            // Some camera vendors (Sony) declare a box size that slightly exceeds the
            // parent container's boundary. Clamp rather than break so we still parse
            // the content we have. A standard parser would break here per ISO BMFF.
            let actual_size = actual_size.min(data.len() - offset);
            if actual_size < 8 {
                break;
            }

            let header_size = if box_size == 1 { 16 } else { 8 };
            let payload_data = &data[offset + header_size..offset + actual_size];

            // "jumb" (superbox) contains child boxes — parse recursively
            let (payload, children) = if &box_type == b"jumb" {
                (Vec::new(), parse_boxes(payload_data))
            } else {
                (payload_data.to_vec(), Vec::new())
            };

            boxes.push(JumbfBox {
                box_type,
                payload,
                children,
            });

            offset += actual_size;
        }

        boxes
    }

    /// Find the CBOR content of a C2PA superbox identified by its description UUID.
    ///
    /// Walks the JUMBF box tree looking for a `jumb` superbox whose `jumd` description
    /// starts with the given UUID. Returns the first `cbor` child's payload.
    pub fn find_box_by_uuid(boxes: &[JumbfBox], uuid: &[u8; 16]) -> Option<Vec<u8>> {
        for b in boxes {
            if &b.box_type == b"jumb" {
                // Check if this superbox's jumd child matches the UUID
                let has_matching_desc = b.children.iter().any(|child| {
                    &child.box_type == b"jumd" && child.payload.len() >= 16 && child.payload[..16] == uuid[..]
                });

                if has_matching_desc {
                    // Return the first cbor child, or first non-jumd child starting with COSE tag
                    for child in &b.children {
                        if &child.box_type == b"cbor" {
                            return Some(child.payload.clone());
                        }
                    }
                    // Fallback: first non-jumd child that looks like COSE_Sign1 (tag 18 = 0xD2)
                    for child in &b.children {
                        if &child.box_type != b"jumd"
                            && !child.payload.is_empty()
                            && child.payload[0] == 0xD2
                        {
                            return Some(child.payload.clone());
                        }
                    }
                }

                // Recurse into children
                if let Some(result) = find_box_by_uuid(&b.children, uuid) {
                    return Some(result);
                }
            }
        }
        None
    }

    /// Find byte ranges of all APP11 JUMBF marker segments in the JPEG.
    ///
    /// Returns `Vec<(start, end)>` where `start` is the offset of the `0xFF` marker byte
    /// and `end` is one past the last byte of that segment. The range
    /// `jpeg[start..end]` covers the entire APP11 segment including marker and length.
    pub fn find_jumbf_marker_ranges(data: &[u8]) -> Vec<(usize, usize)> {
        if data.len() < 2 || data[0] != 0xFF || data[1] != 0xD8 {
            return Vec::new();
        }

        let mut ranges = Vec::new();
        let mut pos = 2;

        while pos + 1 < data.len() {
            if data[pos] != 0xFF {
                pos += 1;
                continue;
            }
            let marker_start = pos;
            while pos + 1 < data.len() && data[pos + 1] == 0xFF {
                pos += 1;
            }
            if pos + 1 >= data.len() {
                break;
            }
            let marker = data[pos + 1];
            pos += 2;

            if marker == 0xDA || marker == 0xD9 {
                break;
            }
            if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                continue;
            }

            if pos + 1 >= data.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            if seg_len < 2 || pos + seg_len > data.len() {
                break;
            }

            if marker == 0xEB {
                let hdr = pos + 2;
                if hdr + 8 <= pos + seg_len {
                    let ci = u16::from_be_bytes([data[hdr], data[hdr + 1]]);
                    if ci == 0x4A50 {
                        // This is a JUMBF APP11 segment: marker_start .. pos + seg_len
                        ranges.push((marker_start, pos + seg_len));
                    }
                }
            }

            pos += seg_len;
        }

        ranges
    }

    /// Find the COSE_Sign1 CBOR bytes by scanning raw JUMBF data for the signature UUID.
    ///
    /// Some cameras (Sony) declare a signature box size that crosses the parent manifest
    /// boundary. `parse_boxes` (which respects parent bounds) may truncate the content,
    /// causing COSE parsing to fail. This function reads directly from the raw JUMBF
    /// stream so the full declared size is available regardless of parent box structure.
    pub fn find_sig_cbor_raw(jumbf: &[u8]) -> Option<Vec<u8>> {
        // Locate the signature UUID anywhere in the JUMBF data
        let uuid_pos = jumbf.windows(16).position(|w| w == &C2PA_SIGNATURE_UUID)?;
        // uuid_pos is start of UUID bytes inside the jumd payload
        // Layout: ... [jumb_hdr 8B][jumd_hdr 8B][uuid 16B...] ...
        if uuid_pos < 16 { return None; }
        let jumd_start = uuid_pos - 8; // jumd header starts 8 bytes before UUID
        let sig_jumb_start = jumd_start.checked_sub(8)?; // jumb header 8 bytes before jumd

        // Read the declared size of the signature jumb box
        if sig_jumb_start + 8 > jumbf.len() { return None; }
        let sig_size = u32::from_be_bytes([
            jumbf[sig_jumb_start],
            jumbf[sig_jumb_start + 1],
            jumbf[sig_jumb_start + 2],
            jumbf[sig_jumb_start + 3],
        ]) as usize;
        if sig_size < 8 { return None; }

        // Clamp to available data (handles Sony's 32-byte overflow beyond parent)
        let sig_jumb_end = (sig_jumb_start + sig_size).min(jumbf.len());
        let sig_content = &jumbf[sig_jumb_start + 8..sig_jumb_end];

        // Find cbor box inside signature jumb content
        let boxes = parse_boxes(sig_content);
        for b in &boxes {
            if &b.box_type == b"cbor" {
                // Trim any trailing padding bytes by parsing only the CBOR value's
                // true length (Sony appends ~32 zero bytes after the COSE_Sign1).
                return Some(cbor_trim_to_value(&b.payload).unwrap_or_else(|| b.payload.clone()));
            }
        }
        // Fallback: if no cbor box type found, check for raw COSE_Sign1
        for b in &boxes {
            if b.box_type != *b"jumd" && !b.payload.is_empty() {
                return Some(cbor_trim_to_value(&b.payload).unwrap_or_else(|| b.payload.clone()));
            }
        }
        None
    }

    /// Trim a byte slice to just the first CBOR value, discarding trailing padding.
    fn cbor_trim_to_value(data: &[u8]) -> Option<Vec<u8>> {
        let mut cursor = std::io::Cursor::new(data);
        ciborium::de::from_reader::<ciborium::Value, _>(&mut cursor).ok()?;
        let len = cursor.position() as usize;
        Some(data[..len].to_vec())
    }

    /// Extract the label string from a `jumd` (JUMBF description) box payload.
    ///
    /// Layout: `[UUID: 16 bytes][toggles: 1 byte][label: null-terminated UTF-8 if bit 0 set]`
    pub fn extract_jumd_label(payload: &[u8]) -> Option<String> {
        if payload.len() < 17 {
            return None;
        }
        let toggles = payload[16];
        if toggles & 0x01 == 0 {
            return None; // no label present
        }
        let label_start = 17;
        let null_pos = payload[label_start..].iter().position(|&b| b == 0)?;
        String::from_utf8(payload[label_start..label_start + null_pos].to_vec()).ok()
    }

    /// Find a JUMBF box by its `jumd` label string.
    ///
    /// Walks the box tree looking for a `jumb` superbox whose `jumd` description
    /// child has a label matching the given string. Returns the first `cbor` child's payload.
    pub fn find_box_by_label(boxes: &[JumbfBox], label: &str) -> Option<Vec<u8>> {
        for b in boxes {
            if &b.box_type == b"jumb" {
                let has_matching_label = b.children.iter().any(|child| {
                    &child.box_type == b"jumd"
                        && extract_jumd_label(&child.payload).as_deref() == Some(label)
                });

                if has_matching_label {
                    for child in &b.children {
                        if &child.box_type == b"cbor" {
                            return Some(child.payload.clone());
                        }
                    }
                }

                // Recurse into children
                if let Some(result) = find_box_by_label(&b.children, label) {
                    return Some(result);
                }
            }
        }
        None
    }

    /// Find the raw content bytes of a JUMBF superbox by its `jumd` label.
    ///
    /// Walks raw JUMBF data (not parsed boxes) and returns the content of the `jumb`
    /// superbox whose `jumd` child has the matching label. The content includes all
    /// child box headers — this is what C2PA hashes for assertion references.
    pub fn find_raw_box_content_by_label<'a>(data: &'a [u8], label: &str) -> Option<&'a [u8]> {
        let mut offset = 0;
        while offset + 8 <= data.len() {
            let box_size = u32::from_be_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]) as usize;
            let box_type = &data[offset + 4..offset + 8];

            let actual_size = if box_size == 0 {
                data.len() - offset
            } else if box_size == 1 && offset + 16 <= data.len() {
                u64::from_be_bytes([
                    data[offset + 8],
                    data[offset + 9],
                    data[offset + 10],
                    data[offset + 11],
                    data[offset + 12],
                    data[offset + 13],
                    data[offset + 14],
                    data[offset + 15],
                ]) as usize
            } else {
                box_size
            };

            if actual_size < 8 || offset + actual_size > data.len() {
                break;
            }

            let header_size = if box_size == 1 { 16 } else { 8 };
            let content = &data[offset + header_size..offset + actual_size];

            if box_type == b"jumb" {
                // Check first child for jumd with matching label
                if content.len() >= 8 {
                    let child_size = u32::from_be_bytes([
                        content[0], content[1], content[2], content[3],
                    ]) as usize;
                    let child_type = &content[4..8];
                    if child_type == b"jumd" && child_size >= 8 && child_size <= content.len() {
                        let jumd_payload = &content[8..child_size];
                        if extract_jumd_label(jumd_payload).as_deref() == Some(label) {
                            return Some(content);
                        }
                    }
                }
                // Recurse into children
                if let Some(result) = find_raw_box_content_by_label(content, label) {
                    return Some(result);
                }
            }

            offset += actual_size;
        }
        None
    }

    /// List all `jumd` labels found in the JUMBF box tree (for debugging).
    pub fn list_all_labels(boxes: &[JumbfBox]) -> Vec<String> {
        let mut labels = Vec::new();
        for b in boxes {
            if &b.box_type == b"jumd" {
                if let Some(label) = extract_jumd_label(&b.payload) {
                    labels.push(label);
                }
            }
            for child in &b.children {
                labels.extend(list_all_labels(std::slice::from_ref(child)));
            }
        }
        labels
    }

    /// Dump the JUMBF box tree as a formatted string (for debugging).
    pub fn dump_boxes(boxes: &[JumbfBox], depth: usize, out: &mut String) {
        for b in boxes {
            let indent = "  ".repeat(depth);
            let type_hex = hex::encode(&b.box_type);
            let box_type_str = String::from_utf8_lossy(&b.box_type);
            if &b.box_type == b"jumd" && b.payload.len() >= 16 {
                let uuid_hex = hex::encode(&b.payload[..16]);
                let label = extract_jumd_label(&b.payload);
                let toggles = if b.payload.len() > 16 { b.payload[16] } else { 0 };
                out.push_str(&format!(
                    "{}jumd[{}] uuid={} toggles=0x{:02x} label={:?}\n",
                    indent, type_hex, uuid_hex, toggles, label
                ));
            } else if b.children.is_empty() {
                let preview: String = b.payload.iter().take(16)
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push_str(&format!(
                    "{}{}[{}] ({} bytes) preview=[{}]\n",
                    indent, box_type_str, type_hex, b.payload.len(), preview
                ));
            } else {
                out.push_str(&format!("{}{}[{}]\n", indent, box_type_str, type_hex));
            }
            dump_boxes(&b.children, depth + 1, out);
        }
    }
}

// ─── Internal helpers ────────────────────────────────────────────────────────

#[derive(Default)]
struct CertDetails {
    issuer_org: Option<String>,
    issuer_cn: Option<String>,
    valid_from: Option<String>,
    valid_until: Option<String>,
    fingerprint: Option<String>,
}

/// Parse the leaf signing certificate from a PEM cert chain string.
///
/// Extracts issuer org/CN, validity period, and SHA-256 fingerprint.
/// Returns `CertDetails::default()` (all None) if parsing fails.
fn parse_cert_chain(pem_str: &str) -> CertDetails {
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(pem_str.as_bytes()) else {
        return CertDetails::default();
    };
    let Ok((_, cert)) = X509Certificate::from_der(&pem.contents) else {
        return CertDetails::default();
    };

    let issuer_org = cert
        .issuer()
        .iter_organization()
        .filter_map(|a| a.as_str().ok())
        .next()
        .map(|s| s.to_string());

    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .filter_map(|a| a.as_str().ok())
        .next()
        .map(|s| s.to_string());

    let valid_from = cert.validity().not_before.to_rfc2822()
        .ok()
        .or_else(|| Some(cert.validity().not_before.to_string()));
    let valid_until = cert.validity().not_after.to_rfc2822()
        .ok()
        .or_else(|| Some(cert.validity().not_after.to_string()));

    let fingerprint = Some(hex::encode(Sha256::digest(&pem.contents)));

    CertDetails { issuer_org, issuer_cn, valid_from, valid_until, fingerprint }
}

/// Extract action labels from a C2PA manifest's assertions.
///
/// Uses the typed API (`find_assertion` with `starts_with` matching) so both
/// `"c2pa.actions"` and `"c2pa.actions.v2"` labels are handled correctly.
fn extract_actions(manifest: &c2pa::Manifest) -> Vec<String> {
    manifest
        .find_assertion::<c2pa::assertions::Actions>(c2pa::assertions::Actions::LABEL)
        .map(|actions| actions.actions.iter().map(|a| a.action().to_string()).collect())
        .unwrap_or_default()
}

// ─── Mock ECDSA (test-only utilities) ────────────────────────────────────────
//
// These functions sign/verify the canonical image commitment using a raw P-256
// ECDSA key pair. They are NOT part of the production pipeline — the production
// pipeline uses real C2PA verification (`verify_c2pa`) instead.
//
// Kept for unit tests and fixture generation only.

use p256::{
    ecdsa::{
        signature::{Signer, Verifier},
        Signature, SigningKey, VerifyingKey,
    },
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    EncodedPoint,
};

/// Holds the canonical image commitment and a mock ECDSA signature.
/// **Test-only** — not used in the production pipeline.
#[derive(Debug, Clone)]
pub struct ProvenanceMetadata {
    pub image_commitment: [u8; 32],
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
}

/// Sign an image's canonical commitment. **Test-only.**
pub fn sign_image(
    image_path: &Path,
    signing_key: &SigningKey,
) -> Result<ProvenanceMetadata, BvCaptureError> {
    let (pixels, width, height) = decode_rgba(image_path)?;
    let commitment = compute_commitment(&pixels, width, height);
    Ok(sign_commitment(&commitment, signing_key))
}

/// Sign a pre-computed canonical commitment. **Test-only.**
pub fn sign_commitment(commitment: &[u8; 32], signing_key: &SigningKey) -> ProvenanceMetadata {
    let signature: Signature = signing_key.sign(commitment.as_slice());
    let sig_der = signature.to_der().as_bytes().to_vec();
    let pubkey_bytes = signing_key
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();

    ProvenanceMetadata {
        image_commitment: *commitment,
        signature: sig_der,
        public_key: pubkey_bytes,
    }
}

/// Generate a fresh random P-256 keypair, sign the image. **Test-only.**
pub fn sign_mock(image_path: &Path) -> Result<(ProvenanceMetadata, SigningKey), BvCaptureError> {
    let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
    let metadata = sign_image(image_path, &signing_key)?;
    Ok((metadata, signing_key))
}

/// Verify a DER-encoded ECDSA P-256 signature over a canonical commitment. **Test-only.**
pub fn verify_signature(
    commitment: &[u8; 32],
    sig_der: &[u8],
    pubkey_sec1_compressed: &[u8],
) -> Result<(), BvCaptureError> {
    let verifying_key = parse_pubkey(pubkey_sec1_compressed)?;
    let sig =
        Signature::from_der(sig_der).map_err(|e| BvCaptureError::SignatureParse(e.to_string()))?;
    verifying_key
        .verify(commitment.as_slice(), &sig)
        .map_err(|_| BvCaptureError::SignatureInvalid)
}

/// Decode an image, compute commitment, and verify the ECDSA signature. **Test-only.**
pub fn verify_image(
    image_path: &Path,
    sig_der: &[u8],
    pubkey_sec1_compressed: &[u8],
) -> Result<[u8; 32], BvCaptureError> {
    let (pixels, width, height) = decode_rgba(image_path)?;
    let commitment = compute_commitment(&pixels, width, height);
    verify_signature(&commitment, sig_der, pubkey_sec1_compressed)?;
    Ok(commitment)
}

// ─── Key parsing helpers (used by mock ECDSA, may also be useful for production) ─

/// Parse a SEC1-compressed public key (33 bytes) into a `VerifyingKey`.
fn parse_pubkey(pubkey_sec1_compressed: &[u8]) -> Result<VerifyingKey, BvCaptureError> {
    let point = EncodedPoint::from_bytes(pubkey_sec1_compressed)
        .map_err(|e| BvCaptureError::PublicKeyParse(e.to_string()))?;
    VerifyingKey::from_encoded_point(&point)
        .map_err(|e| BvCaptureError::PublicKeyParse(e.to_string()))
}

/// Parse a PEM-encoded PKCS#8 SubjectPublicKeyInfo public key to SEC1 compressed bytes.
pub fn pubkey_sec1_from_pem(pem: &str) -> Result<Vec<u8>, BvCaptureError> {
    let verifying_key = VerifyingKey::from_public_key_pem(pem)
        .map_err(|e| BvCaptureError::PublicKeyParse(e.to_string()))?;
    Ok(verifying_key.to_encoded_point(true).as_bytes().to_vec())
}

/// Parse a PEM-encoded PKCS#8 private key into a `SigningKey`.
pub fn signing_key_from_pem(pem: &str) -> Result<SigningKey, BvCaptureError> {
    SigningKey::from_pkcs8_pem(pem).map_err(|e| BvCaptureError::PrivateKeyParse(e.to_string()))
}

/// Encode a `SigningKey`'s public key as PEM (PKCS#8 SubjectPublicKeyInfo).
pub fn verifying_key_to_pem(signing_key: &SigningKey) -> String {
    use p256::pkcs8::EncodePublicKey;
    signing_key
        .verifying_key()
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .expect("serialization is infallible for P-256 keys")
}

/// Encode the DER signature as a lowercase hex string.
pub fn sig_to_hex(sig_der: &[u8]) -> String {
    hex::encode(sig_der)
}

/// Decode a hex string back to DER signature bytes.
pub fn sig_from_hex(hex_str: &str) -> Result<Vec<u8>, BvCaptureError> {
    hex::decode(hex_str).map_err(|e| BvCaptureError::SignatureParse(format!("hex decode: {e}")))
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;

    /// Write synthetic RGBA pixels to a temporary PNG file and return the path.
    fn make_temp_png(pixels: Vec<u8>, width: u32, height: u32) -> tempfile::NamedTempFile {
        use image::codecs::png::PngEncoder;
        use image::ImageEncoder;

        let tmp = tempfile::Builder::new()
            .suffix(".png")
            .tempfile()
            .expect("tempfile creation failed");

        let f = std::fs::File::create(tmp.path()).unwrap();
        PngEncoder::new(f)
            .write_image(&pixels, width, height, image::ExtendedColorType::Rgba8)
            .unwrap();
        tmp
    }

    #[test]
    fn test_compute_commitment_matches_canonical_layout() {
        let pixels = vec![1u8, 2, 3, 4]; // 1×1 RGBA
        let commitment = compute_commitment(&pixels, 1, 1);
        let expected: [u8; 32] = Sha256::digest(canonical_commitment_input(1, 1, &pixels)).into();
        assert_eq!(commitment, expected);
    }

    #[test]
    fn test_commitment_differs_by_dimension() {
        let pixels = vec![0u8; 4];
        let a = compute_commitment(&pixels, 1, 1);
        let b = compute_commitment(&pixels, 2, 1);
        assert_ne!(a, b);
    }

    #[test]
    fn test_decode_rgba_from_bytes_roundtrip() {
        let pixels = vec![100u8, 150, 200, 255, 50, 80, 110, 200]; // 2×1 RGBA
        let tmp = make_temp_png(pixels.clone(), 2, 1);
        let png_bytes = std::fs::read(tmp.path()).unwrap();
        let (decoded, w, h) = decode_rgba_from_bytes(&png_bytes).unwrap();
        assert_eq!(w, 2);
        assert_eq!(h, 1);
        assert_eq!(decoded, pixels);
    }

    // ── Mock ECDSA tests (test-only utilities) ──────────────────────────────

    #[test]
    fn test_sign_verify_roundtrip() {
        let pixels = vec![100u8, 150, 200, 255, 50, 80, 110, 200];
        let commitment = compute_commitment(&pixels, 2, 1);

        let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
        let meta = sign_commitment(&commitment, &signing_key);

        verify_signature(&meta.image_commitment, &meta.signature, &meta.public_key)
            .expect("fresh signature must verify");
    }

    #[test]
    fn test_verify_wrong_commitment_fails() {
        let pixels = vec![100u8, 150, 200, 255];
        let commitment = compute_commitment(&pixels, 1, 1);
        let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
        let meta = sign_commitment(&commitment, &signing_key);

        let mut tampered = meta.image_commitment;
        tampered[0] ^= 0xFF;
        assert!(
            verify_signature(&tampered, &meta.signature, &meta.public_key).is_err(),
            "signature over tampered commitment must fail"
        );
    }

    #[test]
    fn test_verify_wrong_key_fails() {
        let pixels = vec![100u8, 150, 200, 255];
        let commitment = compute_commitment(&pixels, 1, 1);

        let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
        let meta = sign_commitment(&commitment, &signing_key);

        let other_key = SigningKey::random(&mut rand::rngs::OsRng);
        let other_pubkey = other_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();

        assert!(
            verify_signature(&commitment, &meta.signature, &other_pubkey).is_err(),
            "wrong public key must fail verification"
        );
    }

    #[test]
    fn test_sign_mock_image_roundtrip() {
        let pixels = vec![200u8, 100, 50, 255, 10, 20, 30, 128]; // 2×1 RGBA
        let tmp = make_temp_png(pixels.clone(), 2, 1);

        let (meta, _key) = sign_mock(tmp.path()).expect("sign_mock failed");

        // Verify that commitment matches what we'd compute from raw pixels
        let expected_commitment = compute_commitment(&pixels, 2, 1);
        assert_eq!(meta.image_commitment, expected_commitment);

        // Full image verification pipeline
        verify_image(tmp.path(), &meta.signature, &meta.public_key)
            .expect("sign_mock → verify_image roundtrip must succeed");
    }

    #[test]
    fn test_hex_roundtrip() {
        let sig_bytes = vec![0x30u8, 0x44, 0x02, 0x20, 0xAB, 0xCD];
        let hex = sig_to_hex(&sig_bytes);
        let decoded = sig_from_hex(&hex).unwrap();
        assert_eq!(decoded, sig_bytes);
    }

    #[test]
    fn test_pem_roundtrip() {
        let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
        let pem = verifying_key_to_pem(&signing_key);
        let sec1 = pubkey_sec1_from_pem(&pem).unwrap();
        let expected = signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        assert_eq!(sec1, expected, "PEM → SEC1 roundtrip must be identity");
    }

    // ── C2PA integration tests ──────────────────────────────────────────────

    #[test]
    fn test_extract_c2pa_from_sample_jpg() {
        let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/sony_1.jpg");

        if !sample_path.exists() {
            eprintln!("Skipping C2PA test: assets/sony_1.jpg not found");
            return;
        }

        let provenance =
            extract_c2pa(&sample_path).expect("extract_c2pa should succeed on sony_1.jpg");

        // From assets/sample_c2pa_provenance.md:
        // Device: SONY_CAMERA, Issued by: SONY CORPORATION (SONY C2PA SUB CA1), Action: Created
        assert!(!provenance.device.is_empty(), "device should not be empty");
        assert!(
            !provenance.cert_subject_org.is_empty(),
            "cert_subject_org should not be empty"
        );
        assert!(
            !provenance.actions.is_empty(),
            "actions should not be empty — sony_1.jpg has a 'Created' action"
        );
        assert!(
            provenance.actions.iter().any(|a| a.contains("created")),
            "expected a 'c2pa.created' action, got: {:?}",
            provenance.actions
        );
        assert!(
            provenance.cert_issuer_org.as_deref().map(|s| s.contains("SONY")).unwrap_or(false),
            "expected cert issuer to be SONY, got: {:?}",
            provenance.cert_issuer_org
        );
        eprintln!(
            "C2PA provenance: device={}, subject_org={}, issuer_org={:?}, issuer_cn={:?}, \
             valid={:?}..{:?}, fingerprint={:?}, actions={:?}, time={:?}",
            provenance.device, provenance.cert_subject_org,
            provenance.cert_issuer_org, provenance.cert_issuer_cn,
            provenance.cert_valid_from, provenance.cert_valid_until,
            provenance.cert_fingerprint, provenance.actions, provenance.timestamp
        );
    }

    #[test]
    fn test_verify_c2pa_from_sample_jpg() {
        let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/sony_1.jpg");

        if !sample_path.exists() {
            eprintln!("Skipping C2PA verification test: assets/sony_1.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&sample_path).unwrap();
        let provenance =
            verify_c2pa(&jpeg_bytes).expect("verify_c2pa should succeed on sony_1.jpg");

        assert!(!provenance.device.is_empty());
        eprintln!(
            "C2PA verified: device={}, subject_org={}, issuer_org={:?}",
            provenance.device, provenance.cert_subject_org, provenance.cert_issuer_org
        );
    }

    #[test]
    fn test_extract_c2pa_raw_signature_returns_none_stub() {
        // Currently a stub — returns None to indicate fallback mode
        let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/sony_1.jpg");

        if !sample_path.exists() {
            return;
        }

        let result = extract_c2pa_raw_signature(&sample_path).unwrap();
        assert!(result.is_none(), "stub should return None (fallback mode)");
    }

    // ── COSE extraction tests ────────────────────────────────────────────────

    #[test]
    fn test_extract_cose_components_from_demo_mid() {
        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");

        if !demo_path.exists() {
            eprintln!("Skipping COSE extraction test: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();
        let cose = extract_cose_components(&jpeg_bytes)
            .expect("extract_cose_components failed")
            .expect("expected Some(CoseComponents), got None");

        // Protected headers should be non-empty CBOR
        assert!(!cose.protected_headers.is_empty(), "protected headers must not be empty");
        eprintln!("  protected_headers: {} bytes", cose.protected_headers.len());

        // Claim CBOR should be non-empty
        assert!(!cose.claim_cbor.is_empty(), "claim CBOR must not be empty");
        eprintln!("  claim_cbor: {} bytes", cose.claim_cbor.len());

        // Signature r and s should be non-zero
        assert_ne!(cose.signature_r, [0u8; 32], "signature_r must be non-zero");
        assert_ne!(cose.signature_s, [0u8; 32], "signature_s must be non-zero");
        eprintln!("  signature_r: {}", hex::encode(cose.signature_r));
        eprintln!("  signature_s: {}", hex::encode(cose.signature_s));

        // Public key should be 65 bytes (uncompressed P-256)
        assert_eq!(cose.pubkey.len(), 65, "pubkey must be 65 bytes (uncompressed)");
        assert_eq!(cose.pubkey[0], 0x04, "pubkey must start with 0x04");
        eprintln!("  pubkey: 04{}", hex::encode(&cose.pubkey[1..]));

        // Cert chain PEM should contain at least one certificate
        let pem_str = String::from_utf8_lossy(&cose.cert_chain_pem);
        assert!(
            pem_str.contains("BEGIN CERTIFICATE"),
            "cert_chain_pem must contain PEM certificates"
        );
        eprintln!("  cert_chain_pem: {} bytes", cose.cert_chain_pem.len());
    }

    #[test]
    fn test_cose_ecdsa_verification_native() {
        //! Native diff-test: extract COSE components from demo_mid.jpg,
        //! reconstruct COSE Sig_structure1, hash with SHA-256, and verify
        //! the ECDSA P-256 signature. This proves the extraction is correct
        //! and the same logic will work in the ZK guest.

        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");

        if !demo_path.exists() {
            eprintln!("Skipping ECDSA diff-test: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();
        let cose = extract_cose_components(&jpeg_bytes)
            .expect("extract_cose_components failed")
            .expect("expected Some(CoseComponents)");

        // 1. Reconstruct COSE Sig_structure1 using bv-core's hand-rolled CBOR encoder
        //    (same code that will run in the ZK guest)
        let sig_structure1 = bv_core::cbor_encode_sig_structure1(
            &cose.protected_headers,
            &cose.claim_cbor,
        );
        eprintln!("  Sig_structure1: {} bytes", sig_structure1.len());
        eprintln!("  Sig_structure1 SHA-256: {}", hex::encode(Sha256::digest(&sig_structure1)));

        // 2. Verify ECDSA P-256 signature using the extracted public key
        //    p256::Verifier::verify() hashes the message with SHA-256 internally
        let r = p256::FieldBytes::from_slice(&cose.signature_r);
        let s = p256::FieldBytes::from_slice(&cose.signature_s);
        let sig = p256::ecdsa::Signature::from_scalars(*r, *s)
            .expect("failed to construct P-256 signature from r||s");

        // Parse the uncompressed public key (65 bytes)
        let point = EncodedPoint::from_bytes(&cose.pubkey)
            .expect("failed to parse uncompressed pubkey");
        let vk = p256::ecdsa::VerifyingKey::from_encoded_point(&point)
            .expect("failed to create VerifyingKey from pubkey");

        // 3. Verify: pass raw Sig_structure1 bytes — verify() hashes internally
        use p256::ecdsa::signature::Verifier;
        vk.verify(&sig_structure1, &sig)
            .expect("ECDSA verification FAILED — Sig_structure1 or extraction is wrong");

        eprintln!("  ECDSA verification: PASSED");
        eprintln!("  This proves: extract_cose_components → cbor_encode_sig_structure1 → ECDSA P-256 verify is correct");

        // 4. Also verify the prehash path (what the ZK guest will use)
        //    The guest hashes with SHA-256 first, then calls verify_prehash
        let tbs_hash: [u8; 32] = Sha256::digest(&sig_structure1).into();
        use p256::ecdsa::signature::DigestVerifier;
        let digest = sha2::Sha256::new_with_prefix(&sig_structure1);
        vk.verify_digest(digest, &sig)
            .expect("ECDSA verify_digest FAILED — prehash path broken");
        eprintln!("  verify_digest: PASSED (confirms prehash path for ZK guest)");
        eprintln!("  TBS hash: {}", hex::encode(tbs_hash));
    }

    // ── verify_cert_chain: CN/O/fingerprint fields ────────────────────────

    #[test]
    fn test_verify_cert_chain_cn_org_fingerprint() {
        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");

        if !demo_path.exists() {
            eprintln!("Skipping cert chain test: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();
        let cose = extract_cose_components(&jpeg_bytes)
            .expect("extract_cose_components failed")
            .expect("expected Some(CoseComponents)");

        let chain = verify_cert_chain(&cose.cert_chain_pem, &cose.pubkey);
        assert!(chain.leaf_pubkey_match, "pubkey must match");
        assert!(chain.chain_signatures_valid, "chain signatures must be valid");
        assert!(chain.all_certs_time_valid, "all certs must be within validity period");

        // New fields: CN and O from subject and issuer
        let subject_cn = chain.leaf_subject_cn.as_deref().unwrap_or("");
        let subject_org = chain.leaf_subject_org.as_deref().unwrap_or("");
        let issuer_cn  = chain.leaf_issuer_cn.as_deref().unwrap_or("");
        let issuer_org = chain.leaf_issuer_org.as_deref().unwrap_or("");
        eprintln!("  Issued to: {subject_cn}, {subject_org}");
        eprintln!("  Issued by: {issuer_cn}, {issuer_org}");
        eprintln!("  SHA-256:   {}", chain.cert_fingerprint.as_deref().unwrap_or("?"));
        assert!(!subject_cn.is_empty(), "leaf subject CN must be populated");
        assert!(!subject_org.is_empty(), "leaf subject O must be populated");
        assert!(!issuer_cn.is_empty(), "leaf issuer CN must be populated");
        assert!(!issuer_org.is_empty(), "leaf issuer O must be populated");
        assert!(chain.cert_fingerprint.is_some(), "cert fingerprint must be Some");
        let fp = chain.cert_fingerprint.unwrap();
        assert_eq!(fp.len(), 64, "SHA-256 fingerprint must be 64 hex chars");
    }

    // ── zune-jpeg canonical decode tests ─────────────────────────────────

    #[test]
    fn test_zune_jpeg_decode_matches_image_crate() {
        //! Diff test: decode demo_mid.jpg with both the `image` crate
        //! (which uses zune-jpeg internally) and direct `zune-jpeg` call.
        //! They must produce identical RGBA output — this confirms the guest
        //! (using zune-jpeg directly) and host (using `image` crate) will agree.

        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");

        if !demo_path.exists() {
            eprintln!("Skipping zune-jpeg diff test: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();

        // Decode via image crate (current host pipeline)
        let (image_pixels, image_w, image_h) =
            decode_rgba_from_bytes(&jpeg_bytes).expect("image crate decode failed");

        // Decode via zune-jpeg directly (what the guest will use)
        let (zune_pixels, zune_w, zune_h) =
            decode_jpeg_to_rgba(&jpeg_bytes).expect("zune-jpeg decode failed");

        assert_eq!(
            (image_w, image_h),
            (zune_w, zune_h),
            "dimensions must match: image={}x{} vs zune={}x{}",
            image_w, image_h, zune_w, zune_h
        );

        if image_pixels == zune_pixels {
            eprintln!(
                "zune-jpeg diff test: IDENTICAL — {}x{}, {} bytes RGBA",
                zune_w, zune_h, zune_pixels.len()
            );
        } else {
            // Document the differences
            let mut diff_count = 0;
            let mut max_diff: u8 = 0;
            for (i, (a, b)) in image_pixels.iter().zip(zune_pixels.iter()).enumerate() {
                if a != b {
                    diff_count += 1;
                    let d = (*a as i16 - *b as i16).unsigned_abs() as u8;
                    if d > max_diff {
                        max_diff = d;
                    }
                    if diff_count <= 5 {
                        let pixel_idx = i / 4;
                        let channel = ["R", "G", "B", "A"][i % 4];
                        eprintln!(
                            "  pixel {} channel {}: image={} vs zune={}",
                            pixel_idx, channel, a, b
                        );
                    }
                }
            }
            // For Part B: host and guest MUST use the same decoder.
            // If there are differences, we must switch the host to zune-jpeg directly.
            panic!(
                "zune-jpeg vs image crate: {} differing bytes (max delta={}). \
                 Host must switch to decode_jpeg_to_rgba() for canonical decode.",
                diff_count, max_diff
            );
        }
    }

    #[test]
    fn test_canonical_decode_hash_regression() {
        //! Guards the canonical JPEG decode output against decoder drift.
        //! If this test breaks, the zune-jpeg version or decode pipeline changed
        //! and ALL existing proofs become unverifiable.
        use sha2::{Digest, Sha256};

        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");
        if !demo_path.exists() {
            eprintln!("Skipping: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();
        let (pixels, w, h) = decode_jpeg_to_rgba(&jpeg_bytes).unwrap();

        let commitment =
            Sha256::digest(bv_core::canonical_commitment_input(w, h, &pixels));
        let hash_hex = hex::encode(commitment);

        assert_eq!(
            hash_hex,
            "57411b5ef5ad217038cb0edcf3e6208cce723f78933f3840785d70410cc82a55",
            "Canonical decode hash changed! zune-jpeg version or decode pipeline may have drifted. \
             This breaks all existing proofs."
        );
    }

    // ── Part B: JUMBF byte range + asset binding tests ──────────────────

    #[test]
    fn test_list_jumbf_labels() {
        //! Diagnostic: dump all JUMBF box labels from demo_mid.jpg.
        //! Helps identify the correct label for the data hash assertion.

        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");

        if !demo_path.exists() {
            eprintln!("Skipping JUMBF label test: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();
        let labels = list_jumbf_labels(&jpeg_bytes).unwrap();
        eprintln!("JUMBF labels found: {:?}", labels);
        assert!(!labels.is_empty(), "expected at least one JUMBF label");
    }

    #[test]
    fn test_find_jumbf_byte_ranges() {
        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");

        if !demo_path.exists() {
            eprintln!("Skipping JUMBF byte range test: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();
        let ranges = jumbf::find_jumbf_marker_ranges(&jpeg_bytes);
        assert!(!ranges.is_empty(), "expected JUMBF APP11 markers");

        let total_jumbf: usize = ranges.iter().map(|(s, e)| e - s).sum();
        eprintln!(
            "JUMBF markers: {} segments, total {} bytes, range {}..{}",
            ranges.len(),
            total_jumbf,
            ranges.first().unwrap().0,
            ranges.last().unwrap().1
        );

        // All ranges should be non-overlapping and ordered
        for i in 1..ranges.len() {
            assert!(
                ranges[i].0 >= ranges[i - 1].1,
                "JUMBF ranges must be non-overlapping: {:?} overlaps {:?}",
                ranges[i - 1],
                ranges[i]
            );
        }
    }

    #[test]
    fn test_split_jpeg_decodes_same_pixels() {
        //! Split demo_mid.jpg at the JUMBF manifest boundary,
        //! concatenate pre + post, and verify the result decodes to
        //! identical RGBA pixels as the original.

        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");

        if !demo_path.exists() {
            eprintln!("Skipping JPEG split test: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();

        // Decode original
        let (orig_pixels, orig_w, orig_h) =
            decode_jpeg_to_rgba(&jpeg_bytes).expect("original decode failed");

        // Split and reassemble
        let (pre, post) = split_jpeg_at_manifest(&jpeg_bytes).expect("split failed");
        eprintln!(
            "Split: pre={} bytes, post={} bytes, original={} bytes",
            pre.len(),
            post.len(),
            jpeg_bytes.len()
        );

        let mut reassembled = pre;
        reassembled.extend_from_slice(&post);
        assert!(
            reassembled.len() < jpeg_bytes.len(),
            "reassembled should be smaller (manifest removed)"
        );

        // Decode reassembled
        let (split_pixels, split_w, split_h) =
            decode_jpeg_to_rgba(&reassembled).expect("reassembled decode failed");

        assert_eq!(
            (orig_w, orig_h),
            (split_w, split_h),
            "dimensions must match after split"
        );
        assert_eq!(
            orig_pixels, split_pixels,
            "pixels must be identical after manifest removal"
        );
        eprintln!(
            "Split JPEG decodes identically: {}x{}, {} bytes RGBA",
            split_w, split_h, split_pixels.len()
        );
    }

    #[test]
    fn test_asset_binding_hash_chain() {
        //! Full asset binding verification chain:
        //! 1. Split JPEG → compute SHA256(pre || post) = file_hash
        //! 2. Find data hash assertion → verify file_hash appears in it
        //! 3. Compute SHA256(assertion) = assertion_hash
        //! 4. Extract claim CBOR → verify assertion_hash appears in it
        //!
        //! This is the exact logic the ZK guest will execute (without CBOR parsing).

        let demo_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("assets/demo_mid.jpg");

        if !demo_path.exists() {
            eprintln!("Skipping asset binding test: assets/demo_mid.jpg not found");
            return;
        }

        let jpeg_bytes = std::fs::read(&demo_path).unwrap();

        // Step 1: Split JPEG and compute file hash
        let (pre, post) = split_jpeg_at_manifest(&jpeg_bytes).expect("split failed");
        let file_hash: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(&pre);
            h.update(&post);
            h.finalize().into()
        };
        eprintln!("File hash (SHA256 excl. manifest): {}", hex::encode(file_hash));

        // Step 2: Find data hash assertion (both CBOR-only and raw JUMBF box content)
        let assertion_cbor = extract_data_hash_assertion(&jpeg_bytes)
            .expect("extraction failed")
            .expect("c2pa.hash.data assertion not found in JUMBF");
        let assertion_raw = extract_data_hash_assertion_raw(&jpeg_bytes)
            .expect("raw extraction failed")
            .expect("c2pa.hash.data raw not found");
        eprintln!("Data hash assertion: CBOR={} bytes, raw box content={} bytes",
            assertion_cbor.len(), assertion_raw.len());

        // file_hash should appear in the assertion CBOR
        assert!(
            contains_hash_subsequence(&assertion_cbor, &file_hash),
            "file hash not found in assertion CBOR!\n\
             file_hash: {}\nassert (hex): {}",
            hex::encode(file_hash), hex::encode(&assertion_cbor)
        );
        eprintln!("  file_hash found in assertion CBOR: PASS");

        // Step 3: Compute assertion hash (C2PA hashes the raw JUMBF box content)
        let assertion_hash: [u8; 32] = Sha256::digest(&assertion_raw).into();
        eprintln!("Assertion hash (raw box content): {}", hex::encode(assertion_hash));

        // Also show what the CBOR-only hash would be (for debugging)
        let cbor_hash: [u8; 32] = Sha256::digest(&assertion_cbor).into();
        eprintln!("Assertion hash (CBOR-only): {}", hex::encode(cbor_hash));

        // Step 4: Verify assertion hash appears in claim CBOR
        let cose = extract_cose_components(&jpeg_bytes)
            .expect("COSE extraction failed")
            .expect("no COSE components");
        eprintln!("Claim CBOR: {} bytes", cose.claim_cbor.len());

        assert!(
            contains_hash_subsequence(&cose.claim_cbor, &assertion_hash),
            "assertion hash not found in claim CBOR!\n\
             raw_hash: {}\ncbor_hash: {}\n\
             claim_cbor (hex): {}",
            hex::encode(assertion_hash),
            hex::encode(cbor_hash),
            hex::encode(&cose.claim_cbor)
        );
        eprintln!("  assertion_hash found in claim CBOR: PASS");

        eprintln!("\nFull asset binding chain verified:");
        eprintln!("  ECDSA(claim) → claim authentic");
        eprintln!("  SHA256(assertion) in claim → assertion authentic");
        eprintln!("  SHA256(jpeg excl manifest) in assertion → file content authentic");
    }
}
