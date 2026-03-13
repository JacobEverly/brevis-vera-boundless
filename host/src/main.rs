//! Brevis Vera on Boundless — submit ZK image authenticity proofs to the Boundless market.
//!
//! Reads a C2PA-signed JPEG, extracts the COSE/ECDSA components and JPEG split,
//! and either tests locally (--dev) or submits to Boundless.

use anyhow::{Context, Result};
use bv_capture::{
    decode_jpeg_to_rgba, extract_cose_components, extract_data_hash_assertion_raw,
    extract_pre_hash_exclusions, split_jpeg_at_manifest,
};
use bv_core::{GuestInput, GuestOutput, TransformParams};
use clap::Parser;
use risc0_zkvm::ExecutorEnv;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

use brevis_vera_methods::BREVIS_VERA_GUEST_ELF;

/// Brevis Vera on Boundless — prove image authenticity on the Boundless market.
#[derive(Parser, Debug)]
#[command(about, long_about = None)]
struct Args {
    /// Path to C2PA-signed JPEG image
    image: PathBuf,

    /// Transforms JSON array (default: top-left quarter crop + brighten)
    /// Example: '[{"Crop":{"x":0,"y":0,"width":32,"height":21}},{"Brighten":{"value":10}}]'
    #[arg(long)]
    transforms: Option<String>,

    /// Run locally in dev mode (execute guest, no Boundless submission)
    #[arg(long)]
    dev: bool,

    /// RPC URL (Base mainnet)
    #[arg(long, env = "RPC_URL", required_unless_present = "dev")]
    rpc_url: Option<url::Url>,

    /// Private key for Boundless market interactions
    #[arg(long, env = "PRIVATE_KEY", required_unless_present = "dev")]
    private_key: Option<alloy::signers::local::PrivateKeySigner>,

    /// Lock timeout in seconds (time a prover has to fulfill after locking)
    #[arg(long, default_value = "1200", env = "LOCK_TIMEOUT")]
    lock_timeout: u32,

    /// Pre-uploaded program URL (skip ELF upload)
    #[arg(long, env = "PROGRAM_URL")]
    program_url: Option<url::Url>,

    /// Storage provider config for uploading the ELF to Boundless
    #[clap(flatten, next_help_heading = "Storage Uploader")]
    storage_config: boundless_market::StorageUploaderConfig,

    /// Boundless Market deployment config
    #[clap(flatten, next_help_heading = "Boundless Market Deployment")]
    deployment: Option<boundless_market::Deployment>,
}

fn build_guest_input(args: &Args) -> Result<(GuestInput, u32, u32)> {
    let jpeg_bytes = std::fs::read(&args.image)
        .with_context(|| format!("failed to read image: {}", args.image.display()))?;

    println!("Image size: {} bytes", jpeg_bytes.len());

    let (_pixels, width, height) =
        decode_jpeg_to_rgba(&jpeg_bytes).context("failed to decode JPEG")?;
    println!("Dimensions: {}x{}", width, height);

    // Extract C2PA COSE components
    let cose =
        extract_cose_components(&jpeg_bytes).context("failed to extract COSE components")?;

    let (c2pa_protected_headers, c2pa_claim_cbor, c2pa_signature_r, c2pa_signature_s, c2pa_pubkey) =
        match cose {
            Some(c) => {
                println!("C2PA signature found (pubkey {} bytes)", c.pubkey.len());
                (
                    c.protected_headers,
                    c.claim_cbor,
                    c.signature_r,
                    c.signature_s,
                    c.pubkey,
                )
            }
            None => {
                println!("No C2PA signature (fallback mode)");
                (vec![], vec![], [0u8; 32], [0u8; 32], vec![])
            }
        };

    // Split JPEG at manifest boundary
    let (jpeg_pre_manifest, jpeg_post_manifest) = if !c2pa_protected_headers.is_empty() {
        split_jpeg_at_manifest(&jpeg_bytes).context("failed to split JPEG at manifest")?
    } else {
        (jpeg_bytes.clone(), vec![])
    };

    // Extract data hash assertion and exclusions
    let c2pa_data_hash_assertion_raw = if !c2pa_protected_headers.is_empty() {
        extract_data_hash_assertion_raw(&jpeg_bytes)
            .context("failed to extract data hash assertion")?
            .unwrap_or_default()
    } else {
        vec![]
    };

    let c2pa_pre_hash_exclusions = if !c2pa_protected_headers.is_empty() {
        extract_pre_hash_exclusions(&jpeg_bytes).context("failed to extract pre-hash exclusions")?
    } else {
        vec![]
    };

    // Build transforms
    let transforms: Vec<TransformParams> = if let Some(json) = &args.transforms {
        serde_json::from_str(json).context("failed to parse transforms JSON")?
    } else {
        let crop_w = width / 2;
        let crop_h = height / 2;
        vec![
            TransformParams::Crop {
                x: 0,
                y: 0,
                width: crop_w,
                height: crop_h,
            },
            TransformParams::Brighten { value: 10 },
        ]
    };

    println!(
        "Transforms: {:?}",
        transforms.iter().map(|t| t.kind()).collect::<Vec<_>>()
    );

    Ok((
        GuestInput {
            jpeg_pre_manifest,
            jpeg_post_manifest,
            transforms,
            c2pa_protected_headers,
            c2pa_claim_cbor,
            c2pa_signature_r,
            c2pa_signature_s,
            c2pa_pubkey,
            c2pa_data_hash_assertion_raw,
            c2pa_pre_hash_exclusions,
        },
        width,
        height,
    ))
}

fn run_dev_mode(guest_input: &GuestInput) -> Result<GuestOutput> {
    println!("\n[DEV] Executing guest locally...");

    let env = ExecutorEnv::builder()
        .write(guest_input)
        .context("failed to serialize guest input")?
        .build()
        .context("failed to build executor env")?;

    let executor = risc0_zkvm::default_executor();
    let session = executor
        .execute(env, BREVIS_VERA_GUEST_ELF)
        .context("guest execution failed")?;

    let total_cycles: u32 = session.segments.iter().map(|s| s.cycles).sum();
    println!("[DEV] Execution complete — {} total cycles", total_cycles);

    let guest_output: GuestOutput = session
        .journal
        .decode()
        .context("failed to decode guest output from journal")?;

    Ok(guest_output)
}

async fn run_boundless(args: &Args, guest_input: GuestInput) -> Result<()> {
    use boundless_market::{Client, GuestEnv};
    use std::time::Duration;

    let rpc_url = args.rpc_url.as_ref().context("--rpc-url is required")?;
    let private_key = args
        .private_key
        .as_ref()
        .context("--private-key is required")?;

    let client = Client::builder()
        .with_rpc_url(rpc_url.clone())
        .with_deployment(args.deployment.clone())
        .with_uploader_config(&args.storage_config)
        .await?
        .with_private_key(private_key.clone())
        .config_offer_layer(|cfg| {
            cfg.lock_timeout(args.lock_timeout)
                .ramp_up_period(args.lock_timeout.min(60))
        })
        .build()
        .await
        .context("failed to build Boundless client")?;

    println!("\nSubmitting proof request to Boundless Market...");

    let request = if let Some(ref program_url) = args.program_url {
        client
            .new_request()
            .with_program_url(program_url.clone())?
            .with_env(GuestEnv::builder().write(&guest_input)?)
    } else {
        client
            .new_request()
            .with_program(BREVIS_VERA_GUEST_ELF)
            .with_env(GuestEnv::builder().write(&guest_input)?)
    };

    let (request_id, expires_at) = client.submit(request).await?;
    println!("  Request ID: {:x}", request_id);

    println!("Waiting for proof fulfillment...");
    let fulfillment = client
        .wait_for_request_fulfillment(request_id, Duration::from_secs(5), expires_at)
        .await
        .context("proof request was not fulfilled")?;

    let fulfillment_data = fulfillment.data()?;
    let journal_bytes: Vec<u8> = fulfillment_data
        .journal()
        .context("fulfillment missing journal")?
        .to_vec();

    let guest_output: GuestOutput = risc0_zkvm::serde::from_slice(&journal_bytes)
        .context("failed to decode guest output from journal")?;

    println!("\nProof fulfilled!");
    print_output(&guest_output);
    println!(
        "  Explorer:      https://explorer.boundless.network/orders/{:x}",
        request_id
    );

    Ok(())
}

fn print_output(output: &GuestOutput) {
    println!("  Original hash: {}", hex::encode(output.original_hash));
    println!("  Output hash:   {}", hex::encode(output.output_hash));
    println!("  Transforms:    {:?}", output.transforms_applied);
    println!("  C2PA pubkey:   {} bytes", output.c2pa_pubkey.len());
}

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = Args::parse();

    println!("Brevis Vera on Boundless");
    println!("  Image: {}", args.image.display());
    if args.dev {
        println!("  Mode:  DEV (local execution, no Boundless submission)");
    }
    println!();

    let (guest_input, _width, _height) = build_guest_input(&args)?;

    if args.dev {
        let output = run_dev_mode(&guest_input)?;
        println!("\n[DEV] Guest output:");
        print_output(&output);
        println!("\n[DEV] Success! Guest executes correctly. Ready for Boundless submission.");
    } else {
        run_boundless(&args, guest_input).await?;
    }

    Ok(())
}
