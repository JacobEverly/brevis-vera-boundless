use serde::{Deserialize, Serialize};
use thiserror::Error;

// ─── Error ───────────────────────────────────────────────────────────────────

/// Validation errors for transform parameters.
/// Transform functions themselves panic on invalid input (acceptable in the guest —
/// a malicious prover crafting invalid params only fails their own proof).
/// Host-side code should call [`validate_crop`] before invoking transforms.
#[derive(Debug, Error)]
pub enum BvCoreError {
    #[error("crop region out of bounds: image {img_w}x{img_h}, crop ({x},{y}) {w}x{h}")]
    CropOutOfBounds {
        img_w: u32,
        img_h: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    },
}

/// Validate crop parameters against source dimensions. Returns `Ok(())` or a
/// descriptive error. Call this on the host before feeding params to the guest.
pub fn validate_crop(
    source_w: u32,
    source_h: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
) -> Result<(), BvCoreError> {
    if x.saturating_add(w) > source_w || y.saturating_add(h) > source_h || w == 0 || h == 0 {
        return Err(BvCoreError::CropOutOfBounds {
            img_w: source_w,
            img_h: source_h,
            x,
            y,
            w,
            h,
        });
    }
    Ok(())
}

// ─── Transform types ─────────────────────────────────────────────────────────

/// Which category of transform was applied — committed as a public proof output.
/// Parameters (crop coordinates, brighten value, etc.) are private witness, not committed.
/// This preserves editorial privacy: a verifier knows a crop happened but not what was cropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransformKind {
    Crop,
    Brighten,
    Grayscale,
}

/// Full transform specification including private parameters — used as guest input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransformParams {
    Crop {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    Brighten {
        value: i32,
    },
    /// Convert to grayscale using ITU-R BT.601 luma: Y = (R×299 + G×587 + B×114) / 1000.
    /// No parameters — the formula is fixed, so there is nothing private to hide.
    Grayscale,
}

impl TransformParams {
    pub fn kind(&self) -> TransformKind {
        match self {
            TransformParams::Crop { .. } => TransformKind::Crop,
            TransformParams::Brighten { .. } => TransformKind::Brighten,
            TransformParams::Grayscale => TransformKind::Grayscale,
        }
    }
}

// ─── Host↔Guest boundary types ───────────────────────────────────────────────

/// Written by the host to the guest's stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestInput {
    // ── Part B: JPEG bytes (split at JUMBF manifest boundary) ──
    /// JPEG bytes before the JUMBF manifest (APP11 markers removed).
    /// For images without C2PA: the entire JPEG file.
    pub jpeg_pre_manifest: Vec<u8>,
    /// JPEG bytes after the JUMBF manifest (APP11 markers removed).
    /// For images without C2PA: empty.
    pub jpeg_post_manifest: Vec<u8>,
    /// Ordered list of transforms to replay. Parameters are private witness.
    pub transforms: Vec<TransformParams>,
    // ── Part A: COSE/ECDSA components (extracted from JPEG by host) ──
    /// COSE protected headers (raw CBOR bytes from the COSE_Sign1 structure).
    pub c2pa_protected_headers: Vec<u8>,
    /// C2PA claim CBOR (the COSE payload — used to reconstruct Sig_structure1).
    pub c2pa_claim_cbor: Vec<u8>,
    /// ECDSA P-256 signature r component (32 bytes, big-endian scalar).
    pub c2pa_signature_r: [u8; 32],
    /// ECDSA P-256 signature s component (32 bytes, big-endian scalar).
    pub c2pa_signature_s: [u8; 32],
    /// Uncompressed EC P-256 public key (65 bytes: 0x04 || X || Y).
    pub c2pa_pubkey: Vec<u8>,
    // ── Part B: asset binding (raw JUMBF box content of c2pa.hash.data) ──
    /// Raw JUMBF box content of the c2pa.hash.data assertion (jumd + cbor with headers).
    /// SHA256(this) must appear in c2pa_claim_cbor; the file hash must appear in this.
    /// Empty when C2PA is not present (fallback mode).
    pub c2pa_data_hash_assertion_raw: Vec<u8>,
    /// Additional byte ranges within `jpeg_pre_manifest` to exclude from the file hash.
    /// C2PA data hash assertions specify exclusion ranges (bytes to skip when hashing).
    /// The JUMBF manifest exclusion is implicit (the pre/post split handles it).
    /// These are the remaining exclusion ranges, as (start_offset_in_pre, length) pairs.
    /// Empty when C2PA is not present or when there are no additional exclusions.
    pub c2pa_pre_hash_exclusions: Vec<(u32, u32)>,
}

/// Written by the guest to the public value stream — visible to the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestOutput {
    /// SHA-256([width_be][height_be][original_rgba]) — the authoritative commitment
    /// over the original pixel buffer.
    pub original_hash: [u8; 32],
    /// SHA-256([width_be][height_be][output_rgba]) — binds proof to the edited image.
    pub output_hash: [u8; 32],
    /// Which transform kinds were applied (no parameters — editorial privacy preserved).
    pub transforms_applied: Vec<TransformKind>,
    /// Uncompressed EC P-256 public key (65 bytes: 0x04 || X || Y).
    /// The verifier checks this chains to a trusted root certificate.
    pub c2pa_pubkey: Vec<u8>,
}

/// C2PA provenance metadata extracted from a real C2PA-signed JPEG.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2paProvenance {
    /// Device model / claim generator (e.g., "SONY_CAMERA").
    pub device: String,
    /// Capture timestamp (ISO 8601), if available.
    pub timestamp: Option<String>,
    /// Subject organization of the signing certificate (the signer, e.g., "Default Certificate").
    /// Note: `c2pa::Manifest::issuer()` returns the subject O= field despite the misleading name.
    pub cert_subject_org: String,
    /// Subject common name of the signing certificate (e.g., "default-bbf168ee-...").
    pub cert_subject_cn: Option<String>,
    /// Organization of the CA that issued the signing certificate (e.g., "SONY CORPORATION").
    pub cert_issuer_org: Option<String>,
    /// Common name of the issuing CA (e.g., "SONY C2PA SUB CA1").
    pub cert_issuer_cn: Option<String>,
    /// Certificate validity start (RFC 2822).
    pub cert_valid_from: Option<String>,
    /// Certificate validity end (RFC 2822).
    pub cert_valid_until: Option<String>,
    /// SHA-256 fingerprint of the leaf signing certificate (lowercase hex).
    pub cert_fingerprint: Option<String>,
    /// Action assertions (e.g., ["c2pa.created"]).
    pub actions: Vec<String>,
}

/// Which Pico proving pipeline was used to generate a `.bvproof` bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofMode {
    /// RISCV phase only (`prove_fast`). Proof is verified at generation time.
    /// Larger proof size; not suitable for on-chain submission.
    Fast,
    /// Full pipeline: RISCV → CONVERT → COMBINE → COMPRESS → EMBED (`prove`).
    /// Produces a compact STARK proof. To verify on-chain, an
    /// additional gnark conversion step is required (write_onchain_data + pico_gnark_cli).
    Full,
}

/// Serialized to `.bvproof` file via bincode. Self-contained for verification.
///
/// The original JPEG is NOT included — C2PA signature verification happens inside
/// the ZK circuit (Part A). The verifier needs only the edited image + this bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VeraProofBundle {
    /// Which proving mode generated this bundle.
    pub proof_mode: ProofMode,
    /// Pico proof bytes (opaque; passed to verifier).
    /// For Fast: bincode-serialized MetaProof<KoalaBearPoseidon2> (RISCV proof) —
    ///   verifier cryptographically re-verifies and extracts guest_output from pv_stream.
    /// For Full: bincode-serialized MetaProof<KoalaBearBn254Poseidon2> (embed proof) —
    ///   verified at generation time; standalone re-verification not yet supported.
    pub proof_bytes: Vec<u8>,
    /// Public outputs from the guest (extracted from proof's public value stream).
    pub guest_output: GuestOutput,
    /// X.509 certificate chain (PEM-encoded: signing cert + intermediates).
    /// The verifier validates: (1) chain to trusted root, (2) leaf pubkey == c2pa_pubkey from proof.
    /// Not secret — extracted from the JPEG's JUMBF manifest.
    pub cert_chain_pem: Vec<u8>,
    /// Device/app that captured the original image (from C2PA claim generator, e.g. "SONY_CAMERA").
    /// Empty string if the image has no C2PA manifest.
    pub c2pa_device: String,
    /// Action assertions from the C2PA manifest (e.g. ["c2pa.created"]).
    /// Empty if no C2PA manifest.
    pub c2pa_actions: Vec<String>,
}

// ─── CBOR Sig_structure1 encoder (hand-rolled, no dependencies) ──────────────

/// Encode a COSE Sig_structure1 as CBOR bytes (RFC 9052 §4.4).
///
/// ```text
/// Sig_structure1 = [
///     "Signature1",           // context string
///     bstr(protected),        // COSE protected headers (raw CBOR)
///     bstr(b""),              // external_aad (empty for C2PA)
///     bstr(payload),          // claim CBOR (the COSE payload)
/// ]
/// ```
///
/// This is the To-Be-Signed (TBS) bytes that the ECDSA signature covers.
/// Both host (for testing) and guest (for in-ZK verification) use this function.
/// No dependencies — pure byte manipulation, no_std compatible.
pub fn cbor_encode_sig_structure1(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + protected.len() + payload.len());
    // CBOR array of 4 items
    buf.push(0x84);
    // Text string "Signature1" (length 10)
    buf.push(0x6A); // major type 3 (text), additional info 10
    buf.extend_from_slice(b"Signature1");
    // bstr(protected)
    cbor_encode_bstr(&mut buf, protected);
    // bstr(b"") — empty external_aad
    buf.push(0x40); // major type 2 (bytes), length 0
    // bstr(payload/claim_cbor)
    cbor_encode_bstr(&mut buf, payload);
    buf
}

/// Encode a byte string in CBOR (major type 2).
fn cbor_encode_bstr(buf: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len < 24 {
        buf.push(0x40 | len as u8);
    } else if len < 256 {
        buf.push(0x58);
        buf.push(len as u8);
    } else if len < 65536 {
        buf.push(0x59);
        buf.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        buf.push(0x5A);
        buf.extend_from_slice(&(len as u32).to_be_bytes());
    }
    buf.extend_from_slice(data);
}

// ─── Hash subsequence search (used by guest for asset binding) ───────────────

/// Check if `needle` (a 32-byte hash) appears as a contiguous subsequence in `haystack`.
///
/// Used by the ZK guest to verify that a computed hash appears in authenticated CBOR data
/// (e.g., assertion hash in claim CBOR, or file hash in assertion CBOR).
/// Cryptographically sound: SHA-256 collision resistance makes false positives negligible.
pub fn contains_hash_subsequence(haystack: &[u8], needle: &[u8; 32]) -> bool {
    haystack
        .windows(32)
        .any(|window| window == needle.as_slice())
}

// ─── ImageSource trait ───────────────────────────────────────────────────────

/// Pixel access abstraction that future-proofs against Merkle-based image commitments.
///
/// All `bv-core` transform functions accept `&impl ImageSource`.
///
/// Hackathon: `BufferImageSource` — wraps a flat RGBA buffer in memory.
/// Production: `MerkleImageSource` — verifies row-level Merkle proofs on each `get_row` call.
/// No transform code changes when upgrading between implementations.
pub trait ImageSource {
    fn width(&self) -> u32;
    fn height(&self) -> u32;
    /// Returns RGBA bytes for row `y`. Length guaranteed to equal `width * 4`.
    fn get_row(&self, y: u32) -> &[u8];
}

// ─── BufferImageSource ───────────────────────────────────────────────────────

/// Hackathon implementation: wraps a flat RGBA pixel buffer.
pub struct BufferImageSource<'a> {
    pixels: &'a [u8],
    width: u32,
    height: u32,
}

impl<'a> BufferImageSource<'a> {
    /// Create from a validated RGBA pixel buffer (must be exactly `width * height * 4` bytes).
    pub fn new(pixels: &'a [u8], width: u32, height: u32) -> Self {
        debug_assert_eq!(
            pixels.len(),
            (width * height * 4) as usize,
            "pixel buffer must be width * height * 4 bytes"
        );
        Self {
            pixels,
            width,
            height,
        }
    }
}

impl<'a> ImageSource for BufferImageSource<'a> {
    fn width(&self) -> u32 {
        self.width
    }
    fn height(&self) -> u32 {
        self.height
    }
    fn get_row(&self, y: u32) -> &[u8] {
        let row_start = (y * self.width * 4) as usize;
        let row_end = row_start + (self.width * 4) as usize;
        &self.pixels[row_start..row_end]
    }
}

// ─── Canonical commitment layout ─────────────────────────────────────────────

/// Returns the canonical byte sequence to SHA-256 hash as the image commitment.
///
/// Layout: `[width: u32 BE][height: u32 BE][RGBA bytes...]`
///
/// Width and height are included to prevent the same pixel buffer with different
/// dimensions from producing the same commitment.
///
/// **This function contains no sha2 dependency.** Each crate that needs to hash
/// (bv-capture, bv-zkvm/guest) computes SHA-256 independently using its own
/// sha2 version. This avoids workspace conflicts between the standard sha2 crate
/// and the Brevis-patched fork required by the guest.
///
/// **Host-side only.** Allocates a copy of the entire pixel buffer. In the guest,
/// use [`feed_canonical_commitment`] instead to avoid the ~190MB allocation.
pub fn canonical_commitment_input(width: u32, height: u32, rgba_pixels: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + rgba_pixels.len());
    buf.extend_from_slice(&width.to_be_bytes());
    buf.extend_from_slice(&height.to_be_bytes());
    buf.extend_from_slice(rgba_pixels);
    buf
}

/// Feed the canonical commitment data to a consumer incrementally (zero-copy).
///
/// Same layout as [`canonical_commitment_input`] (`[width BE][height BE][RGBA]`),
/// but feeds data through a callback instead of allocating a single buffer.
/// This eliminates the ~190MB allocation per hash in the guest.
///
/// Usage in the guest:
/// ```ignore
/// let mut hasher = Sha256::new();
/// feed_canonical_commitment(w, h, &pixels, |data| hasher.update(data));
/// let hash: [u8; 32] = hasher.finalize().into();
/// ```
pub fn feed_canonical_commitment(
    width: u32,
    height: u32,
    rgba_pixels: &[u8],
    mut feed: impl FnMut(&[u8]),
) {
    feed(&width.to_be_bytes());
    feed(&height.to_be_bytes());
    feed(rgba_pixels);
}

// ─── Transform functions ─────────────────────────────────────────────────────

/// Crop: extract a sub-rectangle starting at `(x, y)` with size `w × h`.
/// Returns the cropped RGBA pixel buffer (`w * h * 4` bytes).
pub fn apply_crop(source: &impl ImageSource, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for row_y in y..y + h {
        let row = source.get_row(row_y);
        out.extend_from_slice(&row[(x * 4) as usize..((x + w) * 4) as usize]);
    }
    out
}

/// Grayscale: convert each pixel to luminance using ITU-R BT.601.
/// `Y = (R×299 + G×587 + B×114) / 1000` — integer only, no floats.
/// Coefficients sum to 1000, so Y is always in 0–255. Alpha is unchanged.
/// Returns a new RGBA pixel buffer of the same dimensions.
pub fn apply_grayscale(source: &impl ImageSource) -> Vec<u8> {
    let w = source.width();
    let h = source.height();
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        let row = source.get_row(y);
        for chunk in row.chunks_exact(4) {
            let luma = ((chunk[0] as u32 * 299 + chunk[1] as u32 * 587 + chunk[2] as u32 * 114)
                / 1000) as u8;
            out.push(luma); // R
            out.push(luma); // G
            out.push(luma); // B
            out.push(chunk[3]); // A unchanged
        }
    }
    out
}

/// Grayscale in-place: convert each pixel to luminance. Alpha is unchanged.
/// Halves memory operations vs `apply_grayscale` (read+write in-place vs read-old+write-new).
pub fn apply_grayscale_inplace(pixels: &mut [u8]) {
    for chunk in pixels.chunks_exact_mut(4) {
        let luma = ((chunk[0] as u32 * 299 + chunk[1] as u32 * 587 + chunk[2] as u32 * 114)
            / 1000) as u8;
        chunk[0] = luma;
        chunk[1] = luma;
        chunk[2] = luma;
        // alpha unchanged
    }
}

/// Brighten: add `value` to each R, G, B channel (clamped to 0–255). Alpha is unchanged.
/// Returns a new RGBA pixel buffer of the same dimensions.
pub fn apply_brighten(source: &impl ImageSource, value: i32) -> Vec<u8> {
    let w = source.width();
    let h = source.height();
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        let row = source.get_row(y);
        for chunk in row.chunks_exact(4) {
            out.push((chunk[0] as i32 + value).clamp(0, 255) as u8); // R
            out.push((chunk[1] as i32 + value).clamp(0, 255) as u8); // G
            out.push((chunk[2] as i32 + value).clamp(0, 255) as u8); // B
            out.push(chunk[3]); // A unchanged
        }
    }
    out
}

/// Brighten in-place: add `value` to each R, G, B channel. Alpha is unchanged.
/// Halves memory operations vs `apply_brighten` (read+write in-place vs read-old+write-new).
pub fn apply_brighten_inplace(pixels: &mut [u8], value: i32) {
    for chunk in pixels.chunks_exact_mut(4) {
        chunk[0] = (chunk[0] as i32 + value).clamp(0, 255) as u8;
        chunk[1] = (chunk[1] as i32 + value).clamp(0, 255) as u8;
        chunk[2] = (chunk[2] as i32 + value).clamp(0, 255) as u8;
        // alpha unchanged
    }
}

/// Apply a sequence of transforms in order.
/// Returns `(output_pixels, output_width, output_height, transform_kinds)`.
///
/// The returned `Vec<TransformKind>` is what the guest commits as public output.
/// Transform parameters are consumed privately; only kinds are disclosed.
///
/// **Optimized for the guest:** avoids cloning the input pixel buffer. The first
/// transform operates directly on the input `&[u8]` slice. Subsequent per-pixel
/// transforms (Brighten, Grayscale) operate in-place on the owned buffer, halving
/// memory operations. This eliminates ~200MB+ of unnecessary copies for large images.
pub fn apply_transforms(
    pixels: &[u8],
    width: u32,
    height: u32,
    transforms: &[TransformParams],
) -> (Vec<u8>, u32, u32, Vec<TransformKind>) {
    // `owned` starts as None — first transform borrows `pixels` directly (no clone).
    // After the first transform produces an owned Vec, subsequent transforms reuse it.
    let mut owned: Option<Vec<u8>> = None;
    let mut current_width = width;
    let mut current_height = height;
    let mut kinds = Vec::with_capacity(transforms.len());

    for transform in transforms {
        match transform {
            TransformParams::Crop {
                x,
                y,
                width: w,
                height: h,
            } => {
                let current = owned.as_deref().unwrap_or(pixels);
                let source = BufferImageSource::new(current, current_width, current_height);
                owned = Some(apply_crop(&source, *x, *y, *w, *h));
                current_width = *w;
                current_height = *h;
            }
            TransformParams::Brighten { value } => {
                if let Some(ref mut buf) = owned {
                    // In-place on owned buffer — no new allocation
                    apply_brighten_inplace(buf, *value);
                } else {
                    // First transform: read from input slice, produce owned output
                    let source = BufferImageSource::new(pixels, current_width, current_height);
                    owned = Some(apply_brighten(&source, *value));
                }
            }
            TransformParams::Grayscale => {
                if let Some(ref mut buf) = owned {
                    // In-place on owned buffer — no new allocation
                    apply_grayscale_inplace(buf);
                } else {
                    // First transform: read from input slice, produce owned output
                    let source = BufferImageSource::new(pixels, current_width, current_height);
                    owned = Some(apply_grayscale(&source));
                }
            }
        }
        kinds.push(transform.kind());
    }

    // If no transforms were applied, clone the input (identity case)
    let final_pixels = owned.unwrap_or_else(|| pixels.to_vec());
    (final_pixels, current_width, current_height, kinds)
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_image(width: u32, height: u32) -> Vec<u8> {
        let mut pixels = Vec::with_capacity((width * height * 4) as usize);
        for y in 0..height {
            for x in 0..width {
                pixels.push((x * 10 % 255) as u8); // R
                pixels.push((y * 10 % 255) as u8); // G
                pixels.push(((x + y) * 5 % 255) as u8); // B
                pixels.push(255); // A
            }
        }
        pixels
    }

    #[test]
    fn test_buffer_image_source_rows() {
        let pixels = make_test_image(4, 3);
        let src = BufferImageSource::new(&pixels, 4, 3);
        assert_eq!(src.get_row(0), &pixels[0..16]);
        assert_eq!(src.get_row(1), &pixels[16..32]);
        assert_eq!(src.get_row(2), &pixels[32..48]);
    }

    #[test]
    fn test_apply_crop_identity() {
        let pixels = make_test_image(8, 8);
        let src = BufferImageSource::new(&pixels, 8, 8);
        let cropped = apply_crop(&src, 0, 0, 8, 8);
        assert_eq!(cropped, pixels, "full-size crop should be identity");
    }

    #[test]
    fn test_apply_crop_top_left() {
        let pixels = make_test_image(4, 4);
        let src = BufferImageSource::new(&pixels, 4, 4);
        let cropped = apply_crop(&src, 0, 0, 2, 2);
        assert_eq!(cropped.len(), 2 * 2 * 4);
        // first 2 pixels of row 0
        assert_eq!(&cropped[0..8], &pixels[0..8]);
        // first 2 pixels of row 1
        assert_eq!(&cropped[8..16], &pixels[16..24]);
    }

    #[test]
    fn test_apply_crop_offset() {
        let pixels = make_test_image(4, 4);
        let src = BufferImageSource::new(&pixels, 4, 4);
        // crop columns 1-2 of rows 1-2 (1×1 = 1 pixel)
        let cropped = apply_crop(&src, 2, 1, 1, 1);
        assert_eq!(cropped.len(), 4);
        // pixel (2, 1) in original: offset = (1*4 + 2) * 4 = 24
        assert_eq!(&cropped[..], &pixels[24..28]);
    }

    #[test]
    fn test_apply_brighten_zero_is_identity() {
        let pixels = make_test_image(4, 4);
        let src = BufferImageSource::new(&pixels, 4, 4);
        let brightened = apply_brighten(&src, 0);
        assert_eq!(brightened, pixels);
    }

    #[test]
    fn test_apply_brighten_preserves_alpha() {
        let pixels: Vec<u8> = vec![100, 150, 200, 128, 50, 60, 70, 0];
        let src = BufferImageSource::new(&pixels, 2, 1);
        let brightened = apply_brighten(&src, 10);
        assert_eq!(brightened[3], 128, "alpha must be unchanged");
        assert_eq!(brightened[7], 0, "alpha must be unchanged");
    }

    #[test]
    fn test_apply_brighten_clamps_high() {
        let pixels: Vec<u8> = vec![250, 250, 250, 255];
        let src = BufferImageSource::new(&pixels, 1, 1);
        let brightened = apply_brighten(&src, 100);
        assert_eq!(&brightened[0..3], &[255, 255, 255]);
    }

    #[test]
    fn test_apply_brighten_clamps_low() {
        let pixels: Vec<u8> = vec![5, 10, 15, 255];
        let src = BufferImageSource::new(&pixels, 1, 1);
        let brightened = apply_brighten(&src, -100);
        assert_eq!(&brightened[0..3], &[0, 0, 0]);
    }

    #[test]
    fn test_canonical_commitment_input_layout() {
        let pixels = vec![1u8, 2, 3, 4]; // 1×1 RGBA
        let input = canonical_commitment_input(1, 1, &pixels);
        assert_eq!(input.len(), 8 + 4);
        assert_eq!(&input[0..4], &[0, 0, 0, 1], "width=1 as u32 BE");
        assert_eq!(&input[4..8], &[0, 0, 0, 1], "height=1 as u32 BE");
        assert_eq!(&input[8..], &[1, 2, 3, 4], "pixel bytes");
    }

    #[test]
    fn test_canonical_commitment_differs_by_dimension() {
        let pixels = vec![0u8; 4]; // 1 pixel of zeros
        let a = canonical_commitment_input(1, 1, &pixels);
        let b = canonical_commitment_input(2, 1, &pixels);
        assert_ne!(
            a, b,
            "different dimensions must produce different commitment input"
        );
    }

    #[test]
    fn test_apply_transforms_crop_then_brighten() {
        let pixels = make_test_image(8, 8);
        let transforms = vec![
            TransformParams::Crop {
                x: 1,
                y: 1,
                width: 4,
                height: 4,
            },
            TransformParams::Brighten { value: 5 },
        ];
        let (out, w, h, kinds) = apply_transforms(&pixels, 8, 8, &transforms);
        assert_eq!(w, 4);
        assert_eq!(h, 4);
        assert_eq!(out.len(), (4 * 4 * 4) as usize);
        assert_eq!(kinds, vec![TransformKind::Crop, TransformKind::Brighten]);
    }

    #[test]
    fn test_apply_transforms_brighten_then_crop() {
        let pixels = make_test_image(8, 8);
        let transforms = vec![
            TransformParams::Brighten { value: 10 },
            TransformParams::Crop {
                x: 2,
                y: 2,
                width: 3,
                height: 3,
            },
        ];
        let (out, w, h, kinds) = apply_transforms(&pixels, 8, 8, &transforms);
        assert_eq!(w, 3);
        assert_eq!(h, 3);
        assert_eq!(out.len(), (3 * 3 * 4) as usize);
        assert_eq!(kinds, vec![TransformKind::Brighten, TransformKind::Crop]);

        // Verify the output matches doing it manually in two steps
        let src = BufferImageSource::new(&pixels, 8, 8);
        let brightened = apply_brighten(&src, 10);
        let bright_src = BufferImageSource::new(&brightened, 8, 8);
        let expected = apply_crop(&bright_src, 2, 2, 3, 3);
        assert_eq!(
            out, expected,
            "apply_transforms must match sequential application"
        );
    }

    #[test]
    fn test_validate_crop_ok() {
        assert!(validate_crop(100, 100, 10, 10, 50, 50).is_ok());
        assert!(validate_crop(4, 4, 0, 0, 4, 4).is_ok()); // full image
    }

    #[test]
    fn test_validate_crop_out_of_bounds() {
        assert!(validate_crop(100, 100, 90, 90, 20, 20).is_err()); // overflows right+bottom
        assert!(validate_crop(100, 100, 0, 0, 0, 10).is_err()); // zero width
        assert!(validate_crop(100, 100, 0, 0, 10, 0).is_err()); // zero height
    }

    #[test]
    fn test_validate_crop_u32_overflow() {
        // x + w would overflow u32 without saturating_add
        assert!(validate_crop(100, 100, u32::MAX, 0, 1, 1).is_err());
    }

    #[test]
    fn test_apply_transforms_empty() {
        let pixels = make_test_image(4, 4);
        let (out, w, h, kinds) = apply_transforms(&pixels, 4, 4, &[]);
        assert_eq!(out, pixels);
        assert_eq!(w, 4);
        assert_eq!(h, 4);
        assert!(kinds.is_empty());
    }

    #[test]
    fn test_apply_grayscale_known_values() {
        // Pure red (255, 0, 0, 255) → luma = (255*299 + 0*587 + 0*114) / 1000 = 76344/1000 = 76
        let pixels = vec![255u8, 0, 0, 255];
        let src = BufferImageSource::new(&pixels, 1, 1);
        let gray = apply_grayscale(&src);
        assert_eq!(gray[0], 76, "R channel luma");
        assert_eq!(gray[1], 76, "G channel luma");
        assert_eq!(gray[2], 76, "B channel luma");
        assert_eq!(gray[3], 255, "alpha unchanged");
    }

    #[test]
    fn test_apply_grayscale_pure_white_stays_255() {
        // (255*299 + 255*587 + 255*114) / 1000 = 255*1000/1000 = 255
        let pixels = vec![255u8, 255, 255, 200];
        let src = BufferImageSource::new(&pixels, 1, 1);
        let gray = apply_grayscale(&src);
        assert_eq!(&gray[0..3], &[255, 255, 255]);
        assert_eq!(gray[3], 200, "alpha unchanged");
    }

    #[test]
    fn test_apply_grayscale_pure_black_stays_0() {
        let pixels = vec![0u8, 0, 0, 128];
        let src = BufferImageSource::new(&pixels, 1, 1);
        let gray = apply_grayscale(&src);
        assert_eq!(&gray[0..3], &[0, 0, 0]);
        assert_eq!(gray[3], 128, "alpha unchanged");
    }

    #[test]
    fn test_apply_grayscale_preserves_dimensions() {
        let pixels = make_test_image(4, 6);
        let src = BufferImageSource::new(&pixels, 4, 6);
        let gray = apply_grayscale(&src);
        assert_eq!(gray.len(), 4 * 6 * 4);
    }

    #[test]
    fn test_apply_grayscale_r_g_b_equal() {
        // After grayscale, R == G == B for every pixel.
        let pixels = make_test_image(4, 4);
        let src = BufferImageSource::new(&pixels, 4, 4);
        let gray = apply_grayscale(&src);
        for chunk in gray.chunks_exact(4) {
            assert_eq!(chunk[0], chunk[1], "R must equal G after grayscale");
            assert_eq!(chunk[1], chunk[2], "G must equal B after grayscale");
        }
    }

    #[test]
    fn test_apply_transforms_with_grayscale() {
        let pixels = make_test_image(8, 8);
        let transforms = vec![
            TransformParams::Crop {
                x: 0,
                y: 0,
                width: 4,
                height: 4,
            },
            TransformParams::Grayscale,
        ];
        let (out, w, h, kinds) = apply_transforms(&pixels, 8, 8, &transforms);
        assert_eq!(w, 4);
        assert_eq!(h, 4);
        assert_eq!(out.len(), 4 * 4 * 4);
        assert_eq!(kinds, vec![TransformKind::Crop, TransformKind::Grayscale]);
        // All pixels must have R == G == B
        for chunk in out.chunks_exact(4) {
            assert_eq!(chunk[0], chunk[1]);
            assert_eq!(chunk[1], chunk[2]);
        }
    }

    #[test]
    fn test_transform_params_kind() {
        assert_eq!(
            TransformParams::Crop {
                x: 0,
                y: 0,
                width: 10,
                height: 10
            }
            .kind(),
            TransformKind::Crop
        );
        assert_eq!(
            TransformParams::Brighten { value: 20 }.kind(),
            TransformKind::Brighten
        );
        assert_eq!(TransformParams::Grayscale.kind(), TransformKind::Grayscale);
    }

    // ── feed_canonical_commitment tests ─────────────────────────────────────

    #[test]
    fn test_feed_canonical_commitment_matches_input() {
        let pixels = vec![1u8, 2, 3, 4, 5, 6, 7, 8]; // 2 pixels
        let expected = canonical_commitment_input(2, 1, &pixels);

        let mut collected = Vec::new();
        feed_canonical_commitment(2, 1, &pixels, |data| collected.extend_from_slice(data));

        assert_eq!(
            collected, expected,
            "feed_canonical_commitment must produce identical bytes to canonical_commitment_input"
        );
    }

    #[test]
    fn test_feed_canonical_commitment_large() {
        let pixels = make_test_image(64, 64);
        let expected = canonical_commitment_input(64, 64, &pixels);

        let mut collected = Vec::new();
        feed_canonical_commitment(64, 64, &pixels, |data| collected.extend_from_slice(data));

        assert_eq!(collected, expected);
    }

    // ── CBOR Sig_structure1 encoder tests ────────────────────────────────────

    #[test]
    fn test_cbor_encode_sig_structure1_structure() {
        let protected = vec![0xA1, 0x01, 0x26]; // minimal CBOR map {1: -7} (ES256)
        let payload = vec![0xBF, 0xFF]; // minimal CBOR indefinite map
        let encoded = cbor_encode_sig_structure1(&protected, &payload);

        // Should start with 0x84 (array of 4)
        assert_eq!(encoded[0], 0x84, "must be CBOR array of 4");
        // "Signature1" as text string: 0x6A + 10 bytes
        assert_eq!(encoded[1], 0x6A);
        assert_eq!(&encoded[2..12], b"Signature1");
        // protected: bstr of 3 bytes → 0x43 + bytes
        assert_eq!(encoded[12], 0x43);
        assert_eq!(&encoded[13..16], &[0xA1, 0x01, 0x26]);
        // external_aad: empty bstr → 0x40
        assert_eq!(encoded[16], 0x40);
        // payload: bstr of 2 bytes → 0x42 + bytes
        assert_eq!(encoded[17], 0x42);
        assert_eq!(&encoded[18..20], &[0xBF, 0xFF]);
    }

    #[test]
    fn test_cbor_encode_bstr_lengths() {
        // Test length encoding at boundaries
        let mut buf = Vec::new();

        // Short (< 24): inline length
        cbor_encode_bstr(&mut buf, &[0u8; 5]);
        assert_eq!(buf[0], 0x45); // 0x40 | 5
        assert_eq!(buf.len(), 1 + 5);

        buf.clear();
        // 1-byte length (24..255)
        cbor_encode_bstr(&mut buf, &[0u8; 100]);
        assert_eq!(buf[0], 0x58);
        assert_eq!(buf[1], 100);
        assert_eq!(buf.len(), 2 + 100);

        buf.clear();
        // 2-byte length (256..65535)
        cbor_encode_bstr(&mut buf, &[0u8; 300]);
        assert_eq!(buf[0], 0x59);
        assert_eq!(u16::from_be_bytes([buf[1], buf[2]]), 300);
        assert_eq!(buf.len(), 3 + 300);
    }

    // ── In-place transform tests ────────────────────────────────────────────

    #[test]
    fn test_apply_brighten_inplace_matches_allocating() {
        let pixels = make_test_image(8, 8);
        let src = BufferImageSource::new(&pixels, 8, 8);
        let expected = apply_brighten(&src, 25);

        let mut inplace = pixels.clone();
        apply_brighten_inplace(&mut inplace, 25);

        assert_eq!(
            inplace, expected,
            "in-place brighten must match allocating version"
        );
    }

    #[test]
    fn test_apply_brighten_inplace_clamping() {
        let mut pixels = vec![250u8, 5, 128, 200];
        apply_brighten_inplace(&mut pixels, 100);
        assert_eq!(pixels, vec![255, 105, 228, 200]);

        let mut pixels2 = vec![10u8, 200, 50, 255];
        apply_brighten_inplace(&mut pixels2, -100);
        assert_eq!(pixels2, vec![0, 100, 0, 255]);
    }

    #[test]
    fn test_apply_grayscale_inplace_matches_allocating() {
        let pixels = make_test_image(8, 8);
        let src = BufferImageSource::new(&pixels, 8, 8);
        let expected = apply_grayscale(&src);

        let mut inplace = pixels.clone();
        apply_grayscale_inplace(&mut inplace);

        assert_eq!(
            inplace, expected,
            "in-place grayscale must match allocating version"
        );
    }

    #[test]
    fn test_apply_grayscale_inplace_known_values() {
        // Pure red (255, 0, 0, 128) → luma = 76
        let mut pixels = vec![255u8, 0, 0, 128];
        apply_grayscale_inplace(&mut pixels);
        assert_eq!(pixels, vec![76, 76, 76, 128]);
    }
}
