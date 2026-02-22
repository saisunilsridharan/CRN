use crate::models::PortState;
use async_trait::async_trait;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
use pnet::transport::{
    transport_channel, TransportChannelType, TransportProtocol, TransportReceiver, TransportSender,
};
use rand::Rng;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::PortScanner;

pub struct SynScanner {
    tx: Arc<Mutex<TransportSender>>,
    rx: Arc<Mutex<TransportReceiver>>,
}

impl SynScanner {
    pub fn new() -> Result<Self, String> {
        let protocol =
            TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Tcp));

        let (tx, rx) = transport_channel(4096, protocol)
            .map_err(|e| format!("Failed to create raw socket (need admin privileges): {e}"))?;

        Ok(Self {
            tx: Arc::new(Mutex::new(tx)),
            rx: Arc::new(Mutex::new(rx)),
        })
    }

    fn build_syn_packet(src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 20]; // minimum TCP header
        let mut packet = MutableTcpPacket::new(&mut buf).unwrap();
        packet.set_source(src_port);
        packet.set_destination(dst_port);
        packet.set_sequence(rand::thread_rng().gen());
        packet.set_data_offset(5);
        packet.set_flags(TcpFlags::SYN);
        packet.set_window(64240);
        buf
    }
}

#[async_trait]
impl PortScanner for SynScanner {
    async fn scan_port(&self, target: IpAddr, port: u16, scan_timeout: Duration) -> PortState {
        let src_port: u16 = rand::thread_rng().gen_range(49152..65535);
        let syn_packet = Self::build_syn_packet(src_port, port);

        // Send SYN
        {
            let mut tx = self.tx.lock().await;
            let mut packet_buf = syn_packet.clone();
            let packet = MutableTcpPacket::new(&mut packet_buf).unwrap();
            if tx.send_to(packet, target).is_err() {
                return PortState::Filtered;
            }
        }

        // Wait for response
        let result = timeout(scan_timeout, async {
            let mut rx = self.rx.lock().await;
            let mut iter = pnet::transport::tcp_packet_iter(&mut *rx);
            loop {
                match iter.next() {
                    Ok((packet, addr)) => {
                        if addr == target
                            && packet.get_source() == port
                            && packet.get_destination() == src_port
                        {
                            let flags = packet.get_flags();
                            if flags & TcpFlags::SYN != 0 && flags & TcpFlags::ACK != 0 {
                                return PortState::Open;
                            } else if flags & TcpFlags::RST != 0 {
                                return PortState::Closed;
                            }
                        }
                    }
                    Err(_) => return PortState::Filtered,
                }
            }
        })
        .await;

        result.unwrap_or(PortState::Filtered)
    }
}
