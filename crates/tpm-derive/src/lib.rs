// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic, PCR-bound key derivation for the loader.
//!
//! A thin wrapper over vaportpm's `DeriveOps`. No RNG, no sealed blob, no on-disk header: the key
//! is a deterministic function of the TPM's stable hierarchy seed and the current PCR state. Any
//! bound-PCR drift (firmware/boot/policy/code/config) yields a different key, so `/data`'s ext4
//! superblock decrypts to garbage and it is re-initialized (fail closed).

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use vaportpm_attest::{DeriveOps, PcrOps, Tpm};

// The TPM device path (/dev/tpmrm0) lives in vaportpm's `Tpm::open()`.

/// The PCR stage1 leaves for the payload (the stage1 contract). Included in [`DATA_KEY_PCRS`], so
/// extending it with the config digest binds the config into the data key.
const CONFIG_PCR: u8 = 15;

/// SHA-256 over the **verbatim** stdin config doc. The loader is transparent — it forwards the
/// exact bytes on to `/init` — so binding the raw bytes into PCR15 (via [`extend_config_pcr`])
/// locks the disk key to *this config*. Byte-stability across boots is required (stage1 delivers
/// the same user-data memfd every boot).
pub fn config_digest(doc: &[u8]) -> [u8; 32] {
    Sha256::digest(doc).into()
}

/// Extend PCR15 with the config digest. **Must run before [`derive_data_key`]** so the derived key
/// is bound to this config — a different config yields a different PCR15, hence a different key,
/// hence a fresh (empty) `/data`. Also surfaces the config in any attestation quote. Extended into
/// every allocated bank (each hashes the digest with its own algorithm), the same way stage1
/// extends PCR14: Nitro attests the SHA-384 bank, so a SHA-256-only extend would be invisible there.
pub fn extend_config_pcr(digest: &[u8; 32]) -> Result<()> {
    let mut tpm = Tpm::open().context("open TPM resource manager")?;
    tpm.pcr_extend(CONFIG_PCR, digest)
        .context("extend PCR15 with config digest")
}

/// The code PCR: stage1 extends it with the loader's hash. In detached mode the runtime image is
/// not part of the loader, so the loader extends it again with the image's measurement.
const CODE_PCR: u8 = 14;

/// Extend PCR14 with a detached runtime image's measurement (its pinned verity table). **Must run
/// before the image is used and before [`derive_data_key`]**, so attestation and the data key both
/// cover the image. Extended into every allocated bank, the same way stage1 extends PCR14.
pub fn extend_code_pcr(digest: &[u8; 32]) -> Result<()> {
    let mut tpm = Tpm::open().context("open TPM resource manager")?;
    tpm.pcr_extend(CODE_PCR, digest)
        .context("extend PCR14 with the runtime image measurement")
}

/// PCRs the data key is bound to: **every PCR except PCR10** — bind broadly by default
/// (per-instance keys make it free; values differ per instance/vendor), so any real change to
/// firmware/boot/policy/payload wipes. See PCR-BINDING.md for the full analysis.
///
/// - **PCR5 (GPT) is bound:** the loader rewrites the GPT only on a first boot or a grown volume,
///   and reboots before deriving this key, so the key always binds the final layout's
///   measurement. On GCE TDX the firmware logs the GPT into PCR2 (with stage0's Authenticode)
///   instead; the same rule covers it. Growing the volume therefore changes the key: `/data` is
///   reinitialized.
/// - **PCR10 (IMA) is excluded:** redundant, not a loss. It carries the IMA *boot aggregate* =
///   hash(PCR0-9), inputs we already bind individually, plus module measurements, which are
///   already covered by the UKI measurement in **PCR14** (all modules ship in the measured
///   initramfs). We never use IMA appraisal (`security.ima` xattrs). And `CONFIG_IMA=y` in the
///   prebuilt Fedora kernel extends PCR10 with the boot aggregate unconditionally, so it couldn't
///   be suppressed short of recompiling the kernel anyway.
const DATA_KEY_PCRS: &[u8] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, /* 10 excluded (IMA) */ 11, 12, 13, 14, 15, 16, 17, 18, 19,
    20, 21, 22, 23,
];

/// Namespace for the `/data` encryption key on this TPM.
const DATA_KEY_LABEL: &[u8] = b"lockboot.stage2.datakey.xts.v1";

/// Derive the 64-byte `aes-xts-plain64` key (AES-256-XTS = two 256-bit subkeys) for the encrypted
/// `/data` partition (dm-crypt), bound to the PCR set + this TPM's stable hierarchy seed.
pub fn derive_data_key() -> Result<[u8; 64]> {
    let mut tpm = Tpm::open().context("open TPM resource manager")?;
    let bytes = tpm
        .derive_pcr_bound(DATA_KEY_PCRS, DATA_KEY_LABEL, 64)
        .context("derive data key from TPM")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("expected 64 derived bytes"))
}
