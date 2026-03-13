#![no_main]

//! Brevis Vera ZK guest program (risc0 port).
//!
//! Runs inside risc0 zkVM. Reads a `GuestInput` containing JPEG bytes (split at
//! JUMBF manifest boundary) + C2PA COSE components + transform params.
//!
//! **Part A:** Verifies ECDSA P-256 signature over the COSE Sig_structure1.
//! **Part B:** Verifies asset binding (JPEG content hash chain) and decodes JPEG -> RGBA.
//!
//! **Privacy model:** Only `GuestOutput` fields are public. The original JPEG bytes,
//! transform parameters, C2PA components, and assertions are all private witness.

use bv_core::{
    apply_transforms, cbor_encode_sig_structure1, contains_hash_subsequence,
    feed_canonical_commitment, GuestInput, GuestOutput,
};
use risc0_zkvm::guest::env;
use sha2::{Digest, Sha256};

risc0_zkvm::guest::entry!(main);

pub fn main() {
    // 1. Read private inputs from the host
    let input: GuestInput = env::read();

    let is_c2pa_present = !input.c2pa_protected_headers.is_empty()
        && !input.c2pa_claim_cbor.is_empty()
        && input.c2pa_signature_r != [0u8; 32];

    // -- Part A: ECDSA P-256 signature verification --
    if is_c2pa_present {
        // a) Reconstruct COSE Sig_structure1 using bv-core's hand-rolled CBOR encoder
        let sig_structure1 = cbor_encode_sig_structure1(
            &input.c2pa_protected_headers,
            &input.c2pa_claim_cbor,
        );

        // b) Construct signature from r||s scalars
        let r = p256::FieldBytes::from_slice(&input.c2pa_signature_r);
        let s = p256::FieldBytes::from_slice(&input.c2pa_signature_s);
        let sig = p256::ecdsa::Signature::from_scalars(*r, *s)
            .expect("invalid ECDSA signature scalars");

        // c) Parse uncompressed public key (65 bytes: 0x04 || X || Y)
        let point = p256::EncodedPoint::from_bytes(&input.c2pa_pubkey)
            .expect("invalid EC public key encoding");
        let vk = p256::ecdsa::VerifyingKey::from_encoded_point(&point)
            .expect("invalid EC public key");

        // d) Verify: ECDSA P-256(SHA-256) over the raw Sig_structure1 bytes
        use signature::Verifier;
        vk.verify(&sig_structure1, &sig)
            .expect("C2PA ECDSA signature verification failed");
    }

    // -- Part B: Asset binding verification --
    //
    // Verification chain (all checked with hash subsequence search, no CBOR parsing):
    //   ECDSA(claim) -> claim is authentic [Part A above]
    //   SHA256(data_hash_assertion) in claim -> assertion is authentic
    //   SHA256(pre || post) in assertion -> JPEG content is authentic
    if is_c2pa_present {
        // B.1: Verify data hash assertion is referenced in the authenticated claim
        let assertion_hash: [u8; 32] =
            Sha256::digest(&input.c2pa_data_hash_assertion_raw).into();
        assert!(
            contains_hash_subsequence(&input.c2pa_claim_cbor, &assertion_hash),
            "data hash assertion not referenced in authenticated claim"
        );

        // B.2: Compute file hash from split JPEG (manifest + aux exclusions removed)
        let file_hash: [u8; 32] = {
            let mut h = Sha256::new();
            // Hash pre_manifest, skipping C2PA exclusion ranges
            let mut pos = 0usize;
            let mut excls = input.c2pa_pre_hash_exclusions.clone();
            excls.sort_by(|a, b| a.0.cmp(&b.0));
            for (start, length) in &excls {
                let s = *start as usize;
                let e = s + *length as usize;
                if s > pos && s <= input.jpeg_pre_manifest.len() {
                    h.update(&input.jpeg_pre_manifest[pos..s]);
                }
                pos = e;
            }
            if pos < input.jpeg_pre_manifest.len() {
                h.update(&input.jpeg_pre_manifest[pos..]);
            }
            // Hash post_manifest (no additional exclusions)
            h.update(&input.jpeg_post_manifest);
            h.finalize().into()
        };
        assert!(
            contains_hash_subsequence(&input.c2pa_data_hash_assertion_raw, &file_hash),
            "file hash not found in data hash assertion"
        );
    }

    // -- Part B: JPEG decode -> RGBA --
    //
    // Reconstruct the JPEG (pre + post = valid JPEG without manifest markers)
    // and decode to RGBA pixels using zune-jpeg (integer-only IDCT, no_std).
    let (original_pixels, original_width, original_height) = {
        let mut jpeg = input.jpeg_pre_manifest;
        jpeg.extend_from_slice(&input.jpeg_post_manifest);

        use zune_jpeg::zune_core::bytestream::ZCursor;
        use zune_jpeg::zune_core::colorspace::ColorSpace;
        use zune_jpeg::zune_core::options::DecoderOptions;
        use zune_jpeg::JpegDecoder;

        let options = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGBA);
        let cursor = ZCursor::new(&jpeg);
        let mut decoder = JpegDecoder::new_with_options(cursor, options);
        let pixels = decoder.decode().expect("JPEG decode failed in guest");
        let (w, h) = decoder
            .dimensions()
            .expect("JPEG dimensions unavailable after decode");
        (pixels, w as u32, h as u32)
    };

    // 2. Hash original pixels -> original_hash (authoritative commitment)
    let original_hash: [u8; 32] = {
        let mut hasher = Sha256::new();
        feed_canonical_commitment(original_width, original_height, &original_pixels, |data| {
            hasher.update(data)
        });
        hasher.finalize().into()
    };

    // 3. Replay transforms using bv-core integer arithmetic (shared with host)
    let (output_pixels, output_w, output_h, transform_kinds) = apply_transforms(
        &original_pixels,
        original_width,
        original_height,
        &input.transforms,
    );

    // Shadow original buffer to prevent accidental reuse after crop
    #[allow(unused_variables)]
    let original_pixels = ();

    // 4. Hash output pixels -> output_hash (zero-copy streaming)
    let output_hash: [u8; 32] = {
        let mut hasher = Sha256::new();
        feed_canonical_commitment(output_w, output_h, &output_pixels, |data| {
            hasher.update(data)
        });
        hasher.finalize().into()
    };

    // 5. Commit public outputs
    env::commit(&GuestOutput {
        original_hash,
        output_hash,
        transforms_applied: transform_kinds,
        c2pa_pubkey: input.c2pa_pubkey,
    });
}
