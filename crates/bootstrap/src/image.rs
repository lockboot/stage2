// SPDX-License-Identifier: MIT OR Apache-2.0

//! Detached runtime image: the loader carries no payload; the config names the image and pins it.
//!
//! `_image.<arch>` in the stdin config:
//!
//! ```json
//! { "url": "https://…/rootfs-x86_64.img" | ["mirror1", "mirror2"],
//!   "root_hash": "<hex>", "salt": "<hex>", "data_blocks": N,
//!   "base_block": E, "base_len": L }
//! ```
//!
//! The image is `data_blocks` 4096-byte blocks (the erofs, then the gzipped ext4 base starting at
//! block `base_block`, `base_len` bytes) followed by their dm-verity hash tree, exactly as
//! `mkruntime.sh --detached` writes it. The URL is transport only: the bytes land on p2 untrusted
//! and every read is checked by dm-verity against `root_hash`. The table itself (everything but
//! the URL) is measured into PCR14 before the image is touched, so attestation and the data key
//! cover the image the loader runs.

use anyhow::{anyhow, bail, Context, Result};
use lockboot_http::{Client, Connector, Error as HttpError, Sink, Stream, TimeProvider, UnixTime};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Domain tag for the PCR14 measurement of a detached image's table.
const MEASUREMENT_DOMAIN: &str = "lockboot.v1.stage2.image";
const BLOCK: u64 = 4096;
const NET_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
#[serde(untagged)]
enum UrlList {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
pub struct Image {
    url: UrlList,
    pub root_hash: String,
    pub salt: String,
    pub data_blocks: u64,
    pub base_block: u64,
    pub base_len: u64,
}

/// `_image.<this arch>` from the config document, validated.
pub fn from_config(cfg: &[u8]) -> Result<Image> {
    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    let doc: serde_json::Value = serde_json::from_slice(cfg).context("config is not JSON")?;
    let entry = doc
        .get("_image")
        .and_then(|i| i.get(arch))
        .ok_or_else(|| anyhow!("no appended payload and no _image.{arch} in the config"))?;
    let img: Image =
        serde_json::from_value(entry.clone()).with_context(|| format!("_image.{arch}"))?;
    img.validate()?;
    Ok(img)
}

fn is_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Image {
    /// The root hash and salt go into a device-mapper table string: lowercase hex only. The base
    /// must lie within the data blocks.
    fn validate(&self) -> Result<()> {
        if self.root_hash.len() != 64 || !is_hex(&self.root_hash) {
            bail!("_image root_hash must be 64 lowercase hex digits");
        }
        if !self.salt.len().is_multiple_of(2) || !is_hex(&self.salt) {
            bail!("_image salt must be lowercase hex");
        }
        if self.data_blocks == 0 || self.base_len == 0 {
            bail!("_image data_blocks and base_len must be non-zero");
        }
        let base_end = self
            .base_block
            .checked_mul(BLOCK)
            .and_then(|o| o.checked_add(self.base_len))
            .ok_or_else(|| anyhow!("_image base overflows"))?;
        if base_end > self.data_blocks * BLOCK {
            bail!("_image base lies outside the data blocks");
        }
        if self.urls().is_empty() {
            bail!("_image url is empty");
        }
        Ok(())
    }

    fn urls(&self) -> Vec<&str> {
        match &self.url {
            UrlList::One(u) => vec![u.as_str()],
            UrlList::Many(v) => v.iter().map(String::as_str).collect(),
        }
    }

    /// The PCR14 measurement: sha256 over the domain tag and the canonical table (the dm-verity
    /// parameters as the loader maps them, and where the ext4 base lies). Everything but the URL.
    pub fn measurement(&self) -> [u8; 32] {
        let canonical = format!(
            "{MEASUREMENT_DOMAIN}\nverity 1 sha256 {BLOCK} {BLOCK} {n} {n} {root} {salt}\nbase {b} {l}\n",
            n = self.data_blocks,
            root = self.root_hash,
            salt = self.salt,
            b = self.base_block,
            l = self.base_len,
        );
        Sha256::digest(canonical.as_bytes()).into()
    }

    /// Bytes the image occupies on p2: the data blocks plus the hash tree.
    pub fn size_bytes(&self) -> u64 {
        (self.data_blocks + blockdev::hash_tree_blocks(self.data_blocks)) * BLOCK
    }

    /// Byte offset of the gzipped ext4 base within the (verified) data blocks.
    pub fn base_offset(&self) -> u64 {
        self.base_block * BLOCK
    }

    /// Stream the image from the first URL that serves it onto `part` (from its start), then
    /// fsync. Nothing is checked here: dm-verity checks every read afterwards.
    pub fn download_to(&self, part: &Path) -> Result<()> {
        let client = Client::new("stage2", Arc::new(SystemClock)).map_err(http_err)?;
        let mut last = None;
        for url in self.urls() {
            let mut dev = OpenOptions::new()
                .write(true)
                .open(part)
                .with_context(|| format!("open {} for the image", part.display()))?;
            let mut sink = DevSink {
                dev: &mut dev,
                written: 0,
            };
            match client.get_into(&mut TcpConnector, url, &mut sink) {
                Ok(()) => {
                    let n = sink.written;
                    dev.sync_all()
                        .with_context(|| format!("flush image to {}", part.display()))?;
                    eprintln!("loader: image {url}: {n} bytes -> {}", part.display());
                    return Ok(());
                }
                Err(e) => {
                    eprintln!("loader: image url unavailable: {url} ({e})");
                    last = Some(e);
                }
            }
        }
        Err(anyhow!(
            "no image url served the image: {}",
            last.map(|e| e.to_string()).unwrap_or_default()
        ))
    }
}

/// Writes the body sequentially onto the block device.
struct DevSink<'a> {
    dev: &'a mut File,
    written: u64,
}

impl Sink for DevSink<'_> {
    fn write(&mut self, data: &[u8]) -> Result<(), HttpError> {
        self.dev
            .write_all(data)
            .map_err(|e| HttpError::Sink(format!("image device: {e}")))?;
        self.written += data.len() as u64;
        Ok(())
    }
}

fn http_err(e: HttpError) -> anyhow::Error {
    anyhow!("{e}")
}

/// Connects over `std::net`: the resolver stage1 configured by DHCP, then each address in turn.
struct TcpConnector;

struct TcpConn(TcpStream);

impl Stream for TcpConn {
    fn send(&mut self, data: &[u8]) -> Result<(), HttpError> {
        self.0.write_all(data).map_err(io_err)
    }
    fn recv(&mut self) -> Result<Option<Vec<u8>>, HttpError> {
        let mut buf = vec![0u8; 64 * 1024];
        let n = self.0.read(&mut buf).map_err(io_err)?;
        if n == 0 {
            return Ok(None);
        }
        buf.truncate(n);
        Ok(Some(buf))
    }
}

impl Connector for TcpConnector {
    type Stream = TcpConn;
    fn connect(&mut self, host: &str, port: u16) -> Result<TcpConn, HttpError> {
        let mut last = HttpError::Transport(format!("{host}: no address"));
        for addr in (host, port).to_socket_addrs().map_err(io_err)? {
            match TcpStream::connect_timeout(&addr, NET_TIMEOUT) {
                Ok(s) => {
                    s.set_read_timeout(Some(NET_TIMEOUT)).map_err(io_err)?;
                    s.set_write_timeout(Some(NET_TIMEOUT)).map_err(io_err)?;
                    return Ok(TcpConn(s));
                }
                Err(e) => last = io_err(e),
            }
        }
        Err(last)
    }
}

fn io_err(e: std::io::Error) -> HttpError {
    HttpError::Transport(e.to_string())
}

/// The system clock, for certificate validity.
#[derive(Debug)]
struct SystemClock;

impl TimeProvider for SystemClock {
    fn current_time(&self) -> Option<UnixTime> {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        Some(UnixTime::since_unix_epoch(since))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(entry: &str) -> Vec<u8> {
        let arch = if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "x86_64"
        };
        format!(r#"{{"_image":{{"{arch}":{entry}}}}}"#).into_bytes()
    }

    const ROOT: &str = "4d2ea4e1b2d8a07f2fbc6e5d2f2f6a1c3c5b8f8b7c6d5e4f3a2b1c0d9e8f7a6b";

    #[test]
    fn parses_and_measures() {
        let img = from_config(&cfg(&format!(
            r#"{{"url":"https://h/i.img","root_hash":"{ROOT}","salt":"6c6f636b","data_blocks":300,"base_block":290,"base_len":5000}}"#
        )))
        .unwrap();
        assert_eq!(img.urls(), vec!["https://h/i.img"]);
        assert_eq!(img.base_offset(), 290 * 4096);
        // 300 data blocks -> 3 level-0 hash blocks -> 1 top block.
        assert_eq!(img.size_bytes(), (300 + 3 + 1) * 4096);
        let m = img.measurement();
        // The URL is not measured; any table field is.
        let other_url = from_config(&cfg(&format!(
            r#"{{"url":["https://m1/i","https://m2/i"],"root_hash":"{ROOT}","salt":"6c6f636b","data_blocks":300,"base_block":290,"base_len":5000}}"#
        )))
        .unwrap();
        assert_eq!(other_url.measurement(), m);
        let other_salt = from_config(&cfg(&format!(
            r#"{{"url":"https://h/i.img","root_hash":"{ROOT}","salt":"6c6f636c","data_blocks":300,"base_block":290,"base_len":5000}}"#
        )))
        .unwrap();
        assert_ne!(other_salt.measurement(), m);
    }

    #[test]
    fn rejects_table_injection_and_bad_bounds() {
        for bad in [
            // a space would add a dm table parameter
            format!(
                r#"{{"url":"u","root_hash":"{ROOT} 1","salt":"00","data_blocks":3,"base_block":1,"base_len":1}}"#
            ),
            format!(
                r#"{{"url":"u","root_hash":"{}","salt":"00","data_blocks":3,"base_block":1,"base_len":1}}"#,
                ROOT.to_uppercase()
            ),
            format!(
                r#"{{"url":"u","root_hash":"{ROOT}","salt":"0 0","data_blocks":3,"base_block":1,"base_len":1}}"#
            ),
            format!(
                r#"{{"url":"u","root_hash":"{ROOT}","salt":"00","data_blocks":3,"base_block":3,"base_len":1}}"#
            ),
            format!(
                r#"{{"url":[],"root_hash":"{ROOT}","salt":"00","data_blocks":3,"base_block":1,"base_len":1}}"#
            ),
        ] {
            assert!(from_config(&cfg(&bad)).is_err(), "{bad}");
        }
        assert!(from_config(br#"{"other":1}"#).is_err());
    }
}
