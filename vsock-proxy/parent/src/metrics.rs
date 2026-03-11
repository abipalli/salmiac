/* Copyright (c) Fortanix, Inc.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#[cfg(feature = "metrics")]
use std::fmt::Write;
#[cfg(feature = "metrics")]
use std::io::Write as IoWrite;
#[cfg(feature = "metrics")]
use std::net::TcpListener;
#[cfg(feature = "metrics")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "metrics")]
use std::sync::Arc;

#[cfg(feature = "metrics")]
use log::{info, warn};

#[derive(Debug, Default)]
pub(crate) struct VsockProxyMetrics {
    #[cfg(feature = "metrics")]
    pub pcap_to_vsock_packets: AtomicU64,
    #[cfg(feature = "metrics")]
    pub pcap_to_vsock_bytes: AtomicU64,
    #[cfg(feature = "metrics")]
    pub pcap_to_vsock_errors: AtomicU64,
    #[cfg(feature = "metrics")]
    pub vsock_to_pcap_packets: AtomicU64,
    #[cfg(feature = "metrics")]
    pub vsock_to_pcap_bytes: AtomicU64,
    #[cfg(feature = "metrics")]
    pub vsock_to_pcap_errors: AtomicU64,
}

#[cfg(feature = "metrics")]
impl VsockProxyMetrics {
    fn render(&self) -> String {
        let mut buf = String::with_capacity(1024);

        let _ = writeln!(buf, "# HELP arc_vsock_proxy_packets_total Packets forwarded across the enclave border.");
        let _ = writeln!(buf, "# TYPE arc_vsock_proxy_packets_total counter");
        let _ = writeln!(
            buf,
            "arc_vsock_proxy_packets_total{{direction=\"pcap_to_vsock\"}} {}",
            self.pcap_to_vsock_packets.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            buf,
            "arc_vsock_proxy_packets_total{{direction=\"vsock_to_pcap\"}} {}",
            self.vsock_to_pcap_packets.load(Ordering::Relaxed)
        );

        let _ = writeln!(buf, "# HELP arc_vsock_proxy_bytes_total Bytes forwarded across the enclave border.");
        let _ = writeln!(buf, "# TYPE arc_vsock_proxy_bytes_total counter");
        let _ = writeln!(
            buf,
            "arc_vsock_proxy_bytes_total{{direction=\"pcap_to_vsock\"}} {}",
            self.pcap_to_vsock_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            buf,
            "arc_vsock_proxy_bytes_total{{direction=\"vsock_to_pcap\"}} {}",
            self.vsock_to_pcap_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            buf,
            "# HELP arc_vsock_proxy_forwarding_errors_total Packet forwarding errors."
        );
        let _ = writeln!(buf, "# TYPE arc_vsock_proxy_forwarding_errors_total counter");
        let _ = writeln!(
            buf,
            "arc_vsock_proxy_forwarding_errors_total{{direction=\"pcap_to_vsock\"}} {}",
            self.pcap_to_vsock_errors.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            buf,
            "arc_vsock_proxy_forwarding_errors_total{{direction=\"vsock_to_pcap\"}} {}",
            self.vsock_to_pcap_errors.load(Ordering::Relaxed)
        );

        buf
    }
}

#[cfg(feature = "metrics")]
const METRICS_PORT: u16 = 29001;

#[cfg(feature = "metrics")]
pub(crate) fn start_metrics_server(metrics: Arc<VsockProxyMetrics>) -> tokio::task::JoinHandle<Result<(), String>> {
    std::thread::spawn(move || {
        let listener = TcpListener::bind(("0.0.0.0", METRICS_PORT))
            .map_err(|e| format!("Failed to bind metrics server on port {}: {:?}", METRICS_PORT, e))?;

        info!("Vsock proxy metrics server listening on port {}", METRICS_PORT);

        for stream in listener.incoming() {
            match stream {
                Ok(mut stream) => {
                    let body = metrics.render();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if let Err(e) = stream.write_all(response.as_bytes()).and_then(|_| stream.flush()) {
                        warn!("Failed to write metrics response: {:?}", e);
                    }
                }
                Err(e) => {
                    warn!("Failed to accept metrics connection: {:?}", e);
                }
            }
        }
        Ok::<(), String>(())
    });

    tokio::spawn(async { std::future::pending::<Result<(), String>>().await })
}
