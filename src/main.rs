mod memory;
mod network;
mod parser;

use std::env;
use std::process;
use std::time::Instant;

use memory::PacketRingBuffer;
use network::{detect_primary_ipv4, RawPacketSocket};
use parser::{IpProtocol, Ipv4Packet, TransportLayer};

const RING_BUFFER_CAPACITY: usize = 64 * 1024; // 64 KB single heap allocation
const MAX_PACKET_SIZE: usize = 65535;          // Max IPv4 packet size

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolFilter {
    All,
    Tcp,
    Udp,
    Icmp,
}

struct CliConfig {
    max_packets: u64,
    filter: ProtocolFilter,
}

impl CliConfig {
    fn parse_args() -> Self {
        let args: Vec<String> = env::args().skip(1).collect();
        let mut max_packets = 25; // Default packet limit so RAII Drop is clearly demonstrated
        let mut filter = ProtocolFilter::All;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "-c" | "--count" => {
                    if let Some(val) = args.get(i + 1) {
                        max_packets = val.parse().unwrap_or_else(|_| {
                            eprintln!("Invalid packet count: '{}'", val);
                            process::exit(1);
                        });
                        i += 1;
                    }
                }
                "-f" | "--filter" => {
                    if let Some(val) = args.get(i + 1) {
                        filter = match val.to_lowercase().as_str() {
                            "tcp" => ProtocolFilter::Tcp,
                            "udp" => ProtocolFilter::Udp,
                            "icmp" => ProtocolFilter::Icmp,
                            "all" => ProtocolFilter::All,
                            _ => {
                                eprintln!("Unknown protocol filter: '{}'. Use tcp, udp, icmp, or all.", val);
                                process::exit(1);
                            }
                        };
                        i += 1;
                    }
                }
                "-h" | "--help" => {
                    println!("Zero-Copy Network Packet Sniffer (Pure Rust)");
                    println!("Usage: rust-packet-sniffer.exe [OPTIONS]");
                    println!("Options:");
                    println!("  -c, --count <N>       Number of packets to capture before exit (default: 25, 0 = unlimited)");
                    println!("  -f, --filter <PROTO>  Filter by protocol: tcp, udp, icmp, all (default: all)");
                    println!("  -h, --help            Print this help message");
                    process::exit(0);
                }
                unknown => {
                    eprintln!("Unknown argument: '{}'. Run with --help for usage.", unknown);
                    process::exit(1);
                }
            }
            i += 1;
        }

        Self {
            max_packets,
            filter,
        }
    }
}

/// Formats a zero-copy payload slice into a readable ASCII preview without allocating extra copies.
fn format_ascii_preview(payload: &[u8], max_len: usize) -> String {
    if payload.is_empty() {
        return String::from("-");
    }

    payload
        .iter()
        .take(max_len)
        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
        .collect()
}

fn run_capture_session(config: &CliConfig) -> Result<(), String> {
    let local_ip = detect_primary_ipv4()
        .map_err(|e| format!("Failed to detect active IPv4 interface: {}", e))?;

    // 1. Allocate fixed-size ring buffer once on the heap (Zero-Allocation during capture)
    let mut ring_buffer = PacketRingBuffer::new(RING_BUFFER_CAPACITY);

    // 2. Bind Windows Raw Socket with RAII cleanup guard
    let socket = RawPacketSocket::bind_promiscuous(local_ip).map_err(|e| {
        format!(
            "Failed to open raw socket on {}: {} (Hint: Run terminal as Administrator)",
            local_ip, e
        )
    })?;

    println!("=========================================================================");
    println!(" Zero-Copy Packet Sniffer Active | Interface: {}", socket.bound_ip());
    println!(
        " Ring Buffer: {} KB (Single Heap Block) | Filter: {:?} | Limit: {}",
        ring_buffer.capacity() / 1024,
        config.filter,
        if config.max_packets == 0 { "Unlimited".to_string() } else { config.max_packets.to_string() }
    );
    println!("=========================================================================");

    let start_time = Instant::now();
    let mut matched_packets: u64 = 0;

    loop {
        if config.max_packets > 0 && matched_packets >= config.max_packets {
            break;
        }

        // Reserve slot inside existing ring buffer (no heap allocation)
        let write_slot = ring_buffer.acquire_write_slot(MAX_PACKET_SIZE);

        let bytes_read = match socket.read_into_slot(write_slot) {
            Ok(n) if n > 0 => n,
            Ok(_) => continue,
            Err(e) => {
                eprintln!("[WARN] Socket read error: {}", e);
                continue;
            }
        };

        // Commit written bytes and borrow an immutable zero-copy slice (&[u8])
        let raw_packet = ring_buffer.commit_slot(bytes_read);

        // Zero-copy IPv4 header parsing
        let ipv4 = match Ipv4Packet::parse(raw_packet) {
            Ok(pkt) => pkt,
            Err(_) => continue,
        };

        // Apply protocol filter
        let passes_filter = match config.filter {
            ProtocolFilter::All => true,
            ProtocolFilter::Tcp => ipv4.protocol == IpProtocol::Tcp,
            ProtocolFilter::Udp => ipv4.protocol == IpProtocol::Udp,
            ProtocolFilter::Icmp => ipv4.protocol == IpProtocol::Icmp,
        };

        if !passes_filter {
            continue;
        }

        matched_packets += 1;

        // Zero-copy Transport layer parsing (borrows payload directly from `ipv4`)
        match TransportLayer::parse(ipv4.protocol, ipv4.payload) {
            Ok(TransportLayer::Tcp(tcp)) => {
                let preview = format_ascii_preview(tcp.payload, 32);
                println!(
                    "#{:<4} [TCP]  {}:{} -> {}:{} | Flags: {:<11} | Seq: {:<10} | Len: {:<4} | Data: {}",
                    matched_packets,
                    ipv4.source_ip,
                    tcp.source_port,
                    ipv4.dest_ip,
                    tcp.dest_port,
                    tcp.flags.format_short(),
                    tcp.sequence_num,
                    tcp.payload.len(),
                    preview
                );
            }
            Ok(TransportLayer::Udp(udp)) => {
                let preview = format_ascii_preview(udp.payload, 32);
                println!(
                    "#{:<4} [UDP]  {}:{} -> {}:{} | Len: {:<4} | Data: {}",
                    matched_packets,
                    ipv4.source_ip,
                    udp.source_port,
                    ipv4.dest_ip,
                    udp.dest_port,
                    udp.payload.len(),
                    preview
                );
            }
            Ok(TransportLayer::Icmp(icmp)) => {
                println!(
                    "#{:<4} [ICMP] {} -> {} | Type: {} | Code: {} | TTL: {} | Len: {}",
                    matched_packets,
                    ipv4.source_ip,
                    ipv4.dest_ip,
                    icmp.icmp_type,
                    icmp.code,
                    ipv4.ttl,
                    icmp.payload.len()
                );
            }
            Ok(TransportLayer::Other(proto_id, payload)) => {
                println!(
                    "#{:<4} [IP:{}] {} -> {} | TTL: {} | Len: {}",
                    matched_packets,
                    proto_id,
                    ipv4.source_ip,
                    ipv4.dest_ip,
                    ipv4.ttl,
                    payload.len()
                );
            }
            Err(_) => continue,
        }
    }

    let elapsed = start_time.elapsed();
    let (total_stored, total_bytes) = ring_buffer.stats();

    println!("=========================================================================");
    println!(
        " Session Complete in {:.2?} | Matched: {} | Total Processed: {} ({:.2} KB)",
        elapsed,
        matched_packets,
        total_stored,
        total_bytes as f64 / 1024.0
    );
    println!(" Exiting capture scope -> Triggering deterministic RAII Drop cleanup...");
    println!("=========================================================================");

    Ok(())
    // <-- `socket` and `ring_buffer` go out of scope here; Rust automatically executes `Drop`!
}


fn wait_for_exit_if_standalone() {
    // If launched by double-clicking / right-click "Run as Administrator" without CLI flags,
    // pause before closing the console window so the user can inspect the output and Drop logs.
    if env::args().len() <= 1 {
        use std::io::{self, Write};
        print!("\nPress Enter to exit...");
        let _ = io::stdout().flush();
        let mut input = String::new();
        let _ = io::stdin().read_line(&mut input);
    }
}

fn main() {
    let config = CliConfig::parse_args();

    if let Err(err) = run_capture_session(&config) {
        eprintln!("[ERROR] {}", err);
        wait_for_exit_if_standalone();
        process::exit(1);
    }

    // `run_capture_session` has already returned, meaning `socket` and `ring_buffer`
    // are already dropped and their cleanup messages are printed above this line!
    wait_for_exit_if_standalone();
}