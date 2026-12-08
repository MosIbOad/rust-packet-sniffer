use super::ipv4::IpProtocol;

/// Zero-copy TCP segment header and payload slice.
pub struct TcpSegment<'a> {
    pub source_port: u16,
    pub dest_port: u16,
    pub sequence_num: u32,
    pub flags: TcpFlags,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
}

impl TcpFlags {
    pub fn from_byte(byte: u8) -> Self {
        Self {
            fin: (byte & 0x01) != 0,
            syn: (byte & 0x02) != 0,
            rst: (byte & 0x04) != 0,
            psh: (byte & 0x08) != 0,
            ack: (byte & 0x10) != 0,
            urg: (byte & 0x20) != 0,
        }
    }

    pub fn format_short(&self) -> String {
        let mut active = Vec::with_capacity(6);
        if self.syn { active.push("SYN"); }
        if self.ack { active.push("ACK"); }
        if self.fin { active.push("FIN"); }
        if self.rst { active.push("RST"); }
        if self.psh { active.push("PSH"); }
        if self.urg { active.push("URG"); }
        if active.is_empty() {
            String::from("NONE")
        } else {
            active.join("|")
        }
    }
}

/// Zero-copy UDP datagram header and payload slice.
pub struct UdpDatagram<'a> {
    pub source_port: u16,
    pub dest_port: u16,
    pub length: u16,
    pub payload: &'a [u8],
}

/// Zero-copy ICMP header slice.
pub struct IcmpPacket<'a> {
    pub icmp_type: u8,
    pub code: u8,
    pub payload: &'a [u8],
}

/// Unified transport layer representation borrowing directly from the ring buffer.
pub enum TransportLayer<'a> {
    Tcp(TcpSegment<'a>),
    Udp(UdpDatagram<'a>),
    Icmp(IcmpPacket<'a>),
    Other(u8, &'a [u8]),
}

impl<'a> TransportLayer<'a> {
    pub fn parse(protocol: IpProtocol, data: &'a [u8]) -> Result<Self, &'static str> {
        match protocol {
            IpProtocol::Tcp => {
                if data.len() < 20 {
                    return Err("Segment too short for TCP header");
                }
                let source_port = u16::from_be_bytes([data[0], data[1]]);
                let dest_port = u16::from_be_bytes([data[2], data[3]]);
                let sequence_num = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                let data_offset = ((data[12] >> 4) as usize) * 4;

                if data_offset < 20 || data.len() < data_offset {
                    return Err("Invalid TCP data offset");
                }

                let flags = TcpFlags::from_byte(data[13]);
                let payload = &data[data_offset..];

                Ok(TransportLayer::Tcp(TcpSegment {
                    source_port,
                    dest_port,
                    sequence_num,
                    flags,
                    payload,
                }))
            }
            IpProtocol::Udp => {
                if data.len() < 8 {
                    return Err("Datagram too short for UDP header");
                }
                let source_port = u16::from_be_bytes([data[0], data[1]]);
                let dest_port = u16::from_be_bytes([data[2], data[3]]);
                let length = u16::from_be_bytes([data[4], data[5]]);
                let payload = &data[8..];

                Ok(TransportLayer::Udp(UdpDatagram {
                    source_port,
                    dest_port,
                    length,
                    payload,
                }))
            }
            IpProtocol::Icmp => {
                if data.len() < 4 {
                    return Err("Packet too short for ICMP header");
                }
                Ok(TransportLayer::Icmp(IcmpPacket {
                    icmp_type: data[0],
                    code: data[1],
                    payload: &data[4..],
                }))
            }
            IpProtocol::Unknown(proto_id) => Ok(TransportLayer::Other(proto_id, data)),
        }
    }
}