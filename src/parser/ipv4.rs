use std::net::Ipv4Addr;

/// Supported IPv4 next-layer protocol identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProtocol {
    Icmp,
    Tcp,
    Udp,
    Unknown(u8),
}

impl From<u8> for IpProtocol {
    fn from(proto: u8) -> Self {
        match proto {
            1 => IpProtocol::Icmp,
            6 => IpProtocol::Tcp,
            17 => IpProtocol::Udp,
            other => IpProtocol::Unknown(other),
        }
    }
}

/// Zero-copy view into an IPv4 packet stored inside the ring buffer.
/// No heap allocations occur; `payload` is a direct memory slice (`&'a [u8]`).
pub struct Ipv4Packet<'a> {
    pub version: u8,
    pub header_len: usize,
    pub ttl: u8,
    pub protocol: IpProtocol,
    pub source_ip: Ipv4Addr,
    pub dest_ip: Ipv4Addr,
    pub payload: &'a [u8],
}

impl<'a> Ipv4Packet<'a> {
    /// Parses raw bytes into a zero-copy `Ipv4Packet` without copying payload data.
    pub fn parse(buffer: &'a [u8]) -> Result<Self, &'static str> {
        // Minimum IPv4 header size is 20 bytes
        if buffer.len() < 20 {
            return Err("Packet too short for IPv4 header");
        }

        let version = buffer[0] >> 4;
        if version != 4 {
            return Err("Not an IPv4 packet");
        }

        // IHL (Internet Header Length) is stored in 32-bit words (multiply by 4 for bytes)
        let ihl = (buffer[0] & 0x0F) as usize;
        let header_len = ihl * 4;

        if header_len < 20 || buffer.len() < header_len {
            return Err("Invalid IPv4 header length");
        }

        let total_len = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
        let effective_end = total_len.min(buffer.len());

        if effective_end < header_len {
            return Err("Truncated IPv4 payload");
        }

        let ttl = buffer[8];
        let protocol = IpProtocol::from(buffer[9]);
        let source_ip = Ipv4Addr::new(buffer[12], buffer[13], buffer[14], buffer[15]);
        let dest_ip = Ipv4Addr::new(buffer[16], buffer[17], buffer[18], buffer[19]);

        // Zero-copy slice directly referencing the ring buffer memory
        let payload = &buffer[header_len..effective_end];

        Ok(Self {
            version,
            header_len,
            ttl,
            protocol,
            source_ip,
            dest_ip,
            payload,
        })
    }
}