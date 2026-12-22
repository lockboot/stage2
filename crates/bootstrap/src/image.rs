// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fetching a detached runtime image onto p2. What the image is and how it is pinned and measured
//! is lockboot-image's.

use anyhow::{anyhow, Context, Result};
use lockboot_http::net::{SystemClock, TcpConnector};
use lockboot_http::{Client, Error as HttpError, Sink};
use lockboot_image::Image;
use lockboot_metadata::Arch;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const NET_TIMEOUT: Duration = Duration::from_secs(30);

/// `_image.<this arch>` from the config document, validated.
pub fn from_config(cfg: &[u8]) -> Result<Image> {
    let arch = Arch::current().context("unsupported architecture")?;
    Image::from_config(cfg, arch).context("no appended payload, and no usable _image")
}

/// Stream the image from the first URL that serves it onto `part` (from its start), then fsync.
/// Nothing is checked here: dm-verity checks every read afterwards.
pub fn download_to(image: &Image, part: &Path) -> Result<()> {
    let client = Client::new("stage2", Arc::new(SystemClock)).map_err(|e| anyhow!("{e}"))?;
    let mut net = TcpConnector {
        timeout: NET_TIMEOUT,
    };
    let mut last = None;
    for url in &image.url.0 {
        let mut dev = OpenOptions::new()
            .write(true)
            .open(part)
            .with_context(|| format!("open {} for the image", part.display()))?;
        let mut sink = DevSink {
            dev: &mut dev,
            written: 0,
        };
        match client.get_into(&mut net, url, &mut sink) {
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
