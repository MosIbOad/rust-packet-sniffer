# Zero-Copy Network Packet Sniffer & Protocol Analyzer (Pure Rust)

A lightweight, zero-dependency CLI network packet sniffer and protocol analyzer built in **Pure Rust** using Windows WinSock2 Raw Sockets (`SIO_RCVALL`).

This project demonstrates deterministic memory management, zero-allocation packet buffering, lifetime-bound zero-copy protocol parsing, and RAII resource cleanup without relying on external drivers (such as Npcap) or third-party crates.

## Key Engineering Highlights

* **Zero-Allocation Ring Buffer (`PacketRingBuffer`):** Allocates a single contiguous 64 KB heap block (`Box<[u8]>`) at startup. Incoming packets reuse slots circularly with zero per-packet heap allocations during capture.
* **Lifetime-Bound Zero-Copy Parsing (`&'a [u8]`):** IPv4, TCP, UDP, and ICMP headers and payloads are parsed as direct memory slice views (`Ipv4Packet<'a>`, `TransportLayer<'a>`) referencing the ring buffer—eliminating redundant buffer copies.
* **RAII & Deterministic Cleanup (`Drop`):**
  * `RawPacketSocket` encapsulates WinSock2 FFI handles and guarantees `closesocket` and `WSACleanup` execution on scope exit.
  * `PacketRingBuffer` scrubs memory (`fill(0)`) and releases the heap block deterministically when dropped.
* **Zero External Dependencies:** Built exclusively with Rust's standard library (`std`) and direct `ws2_32` FFI bindings.

## Project Architecture

```text
src/
├── main.rs              # CLI argument parser, capture loop, and deterministic RAII scope
├── memory/
│   ├── mod.rs           # Memory module exports
│   └── ring_buffer.rs   # Fixed-size circular buffer with zero-allocation slot reuse
├── network/
│   ├── mod.rs           # Network module exports
│   └── raw_socket.rs    # WinSock2 FFI raw socket wrapper with Drop guard
└── parser/
    ├── mod.rs           # Protocol parser exports
    ├── ipv4.rs          # Zero-copy IPv4 header slice parser
    └── transport.rs     # Zero-copy TCP, UDP, and ICMP parser
```

## Build & Run

### 1. Build Release Binary
```powershell
cargo build --release
```
The compiled standalone executable will be generated at:
`target/release/rust-packet-sniffer.exe`

### 2. Run (Administrator Privileges Required)
Windows requires elevated privileges to bind `SOCK_RAW` sockets in promiscuous mode (`SIO_RCVALL`). Open PowerShell or Terminal **as Administrator**:

```powershell
# Capture 25 packets (default) and trigger RAII Drop cleanup summary
.\target\release\rust-packet-sniffer.exe

# Capture 100 TCP packets only
.\target\release\rust-packet-sniffer.exe --filter tcp --count 100

# Capture unlimited UDP packets (Ctrl+C to stop)
.\target\release\rust-packet-sniffer.exe -f udp -c 0
```

## License
MIT