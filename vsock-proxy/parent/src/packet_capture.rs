/* Copyright (c) Fortanix, Inc.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

use std::collections::HashSet;

use futures::{SinkExt, StreamExt};
use log::{info, warn};
use pcap::{Active, Capture, Device, Direction, Packet, PacketCodec};
use shared::socket::{AsyncReadLvStream, AsyncWriteLvStream};
use tokio::io;
use tokio::io::{AsyncWriteExt, BufWriter, ReadHalf, WriteHalf};
use tokio::time::{Duration, interval, MissedTickBehavior};
use tokio::task::JoinHandle;
use tokio_vsock::VsockStream as AsyncVsockStream;

use crate::network::{recompute_packet_checksum, ChecksumComputationError};

const RECOMPUTE_PCAP_CHECKSUMS_ENV: &str = "ENCLAVEOS_RECOMPUTE_PCAP_CHECKSUMS";

pub(crate) struct PcapLoopsResult {
    pub(crate) pcap_to_vsock: JoinHandle<Result<(), String>>,

    pub(crate) vsock_to_pcap: JoinHandle<Result<(), String>>,
}

/// Starts two network forwarding tasks which allow networking to function inside a parent.
/// One task forwards packets from pcap device and into the vsock and other does the same in the opposite direction.
/// Network forwarding tasks never exit during normal parent execution and it is considered an error if they do.
/// # Returns
/// Handles to two network forwarding tasks
pub(crate) fn start_pcap_loops(network_device: Device, vsock: AsyncVsockStream) -> Result<PcapLoopsResult, String> {
    let read_capture = open_packet_capture(network_device.clone(), Mode::Read)?;
    let write_capture = open_packet_capture(network_device, Mode::Write)?;

    let (vsock_read, vsock_write) = io::split(vsock);

    let pcap_to_vsock = tokio::spawn(read_from_device_async(read_capture, vsock_write));

    let vsock_to_pcap = tokio::spawn(write_to_device_async(write_capture, vsock_read));

    Ok(PcapLoopsResult {
        pcap_to_vsock,
        vsock_to_pcap,
    })
}

async fn read_from_device_async(
    capture: Capture<Active>,
    enclave_stream: WriteHalf<AsyncVsockStream>,
) -> Result<(), String> {
    struct Raw;

    impl PacketCodec for Raw {
        type Item = Result<Vec<u8>, String>;

        fn decode(&mut self, packet: Packet) -> Self::Item {
            if packet.header.caplen == packet.header.len {
                Ok(packet.data.to_owned())
            } else {
                Err(format!(
                    "Dropped PCAP captured packet! \
                        Reason: captured packet length ({} bytes) \
                        is different than the inbound packet length ({} bytes).",
                    packet.header.caplen, packet.header.len
                ))
            }
        }
    }

    let mut unsupported_protocols = HashSet::<u8>::new();
    let recompute_checksums = should_recompute_packet_checksums();

    let mut capture = capture
        .stream(Raw)
        .map_err(|err| format!("Failed to convert capture to stream: {:?}", err))?;

    if !recompute_checksums {
        info!(
            "{} disabled; forwarding captured packets without checksum recomputation",
            RECOMPUTE_PCAP_CHECKSUMS_ENV
        );
    }

    let buf_size = pcap_batch_buf_size();
    let mut enclave_stream = BufWriter::with_capacity(buf_size, enclave_stream);
    info!("pcap-to-vsock write buffer: {} bytes", buf_size);

    let flush_ms = pcap_flush_interval_ms();
    let mut flush_tick = interval(Duration::from_millis(flush_ms));
    flush_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;

            pkt = capture.next() => {
                let pkt = match pkt {
                    Some(p) => p,
                    None => break,
                };
        if let Err(err) = async {
            let mut data = pkt.map_err(|err| format!("error reading from pcap device: {:?}", err))??;
            if recompute_checksums {
                // We do packet checksum recomputation to fix the checksum of the packets that come from host’s network device when network-local request (request to a service running on a host) is being made inside the enclave.
                // If we don’t do that the kernel inside the enclave will just drop packets it deems incorrect (because of the wrong checksum) and no connection would get established.
                // In a regular case when enclave connects to an external service the incoming packets first hits host’s physical network device that computes the checksum.
                // In case of a network-local request Salmiac captures the packets before they hit host’s device and the kernel inside the enclave rejects them having bad checksum.
                match recompute_packet_checksum(&mut data) {
                    Err(ChecksumComputationError::UnsupportedProtocol(protocol)) => {
                        if unsupported_protocols.insert(protocol) {
                            warn!(
                                "Unsupported protocol {} encountered when recomputing checksum for a packet.",
                                protocol
                            );
                        }
                    }
                    Err(ChecksumComputationError::Err(err)) => {
                        return Err(format!("error recomputing packet checksum: {:?}", err));
                    }
                    Ok(_) => {}
                }
            }

            enclave_stream
                .write_lv_bytes(&data)
                .await
                .map_err(|err| format!("error writing to vsock {:?}", err))
        }
        .await
        {
            warn!("Failed to process packet towards enclave: {}", err);
        }
            }
            _ = flush_tick.tick() => {
                let _ = enclave_stream.flush().await;
            }
        }
    }
    let _ = enclave_stream.flush().await;
    Ok(())
}

async fn write_to_device_async(capture: Capture<Active>, mut from_enclave: ReadHalf<AsyncVsockStream>) -> Result<(), String> {
    let mut capture = capture
        .sink()
        .map_err(|err| format!("Failed to convert capture to sink: {:?}", err))?;
    loop {
        if let Err(err) = async {
            let packet = from_enclave
                .read_lv_bytes()
                .await
                .map_err(|err| format!("error reading from vsock: {:?}", err))?;

            capture
                .send(packet)
                .await
                .map_err(|err| format!("error writing to pcap device: {:?}", err))
        }
        .await
        {
            warn!("Failed to process packet from enclave: {}", err);
        }
    }
}

enum Mode {
    Read,
    Write,
}

fn should_recompute_packet_checksums() -> bool {
    match std::env::var(RECOMPUTE_PCAP_CHECKSUMS_ENV) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => {
                warn!(
                    "Invalid {} value {:?}; defaulting to checksum recomputation enabled",
                    RECOMPUTE_PCAP_CHECKSUMS_ENV,
                    value
                );
                true
            }
        },
        Err(_) => true,
    }
}

const DEFAULT_PCAP_BATCH_BUF_SIZE: usize = 65536;
const PCAP_BATCH_BUF_SIZE_ENV: &str = "ENCLAVEOS_PCAP_BATCH_BUF_SIZE";
const DEFAULT_PCAP_FLUSH_INTERVAL_MS: u64 = 1;
const PCAP_FLUSH_INTERVAL_MS_ENV: &str = "ENCLAVEOS_PCAP_FLUSH_INTERVAL_MS";

fn pcap_batch_buf_size() -> usize {
    std::env::var(PCAP_BATCH_BUF_SIZE_ENV)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(DEFAULT_PCAP_BATCH_BUF_SIZE)
}

fn pcap_flush_interval_ms() -> u64 {
    std::env::var(PCAP_FLUSH_INTERVAL_MS_ENV)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(DEFAULT_PCAP_FLUSH_INTERVAL_MS)
}

fn configured_pcap_filter() -> Option<String> {
    std::env::var("ENCLAVEOS_PCAP_FILTER")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn open_packet_capture(device: pcap::Device, mode: Mode) -> Result<Capture<Active>, String> {
    let device_name = device.name.clone();
    let capture = Capture::from_device(device)
        .map_err(|err| format!("Cannot create capture {:?}", err))?
        .immediate_mode(true);

    if let Mode::Read = mode {
        info!("Capturing with device: {}", device_name);
    }

    let mut capture = capture.open().map_err(|err| format!("Cannot open capture {:?}", err))?;
    capture = capture
        .setnonblock()
        .map_err(|err| format!("Failed to configure pcap non-blocking mode {:?}", err))?;

    if let Mode::Read = mode {
        // We capture only incoming packets inside the parent, however by default pcap
        // captures all the packets that come through the network device (like
        // tcpdump). Without this filter what would happen is that pcap will capture
        // packets forwarded from enclave's TAP device, which in turn
        // will get forwarded back into the enclave by the parent.
        // This doesn't break the networking as incorrect packets will get dropped by
        // the enclave, but that way it generates unnecessary traffic that we don't
        // need.
        capture
            .direction(Direction::In)
            .map_err(|err| format!("Failed to set pcap capture directoin {:?}", err))?;

        if let Some(filter) = configured_pcap_filter() {
            info!("Applying pcap filter on device {}: {}", device_name, filter);
            capture
                .filter(&filter, true)
                .map_err(|err| format!("Failed to set pcap filter {:?} on {}: {:?}", filter, device_name, err))?;
        }
    }

    Ok(capture)
}
