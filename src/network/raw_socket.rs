use std::ffi::c_void;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, UdpSocket};

// WinSock2 Constants
const AF_INET: i32 = 2;
const SOCK_RAW: i32 = 3;
const IPPROTO_IP: i32 = 0;
const INVALID_SOCKET: usize = usize::MAX;
const SOCKET_ERROR: i32 = -1;
const SIO_RCVALL: u32 = 0x98000001;
const RCVALL_ON: u32 = 1;

#[repr(C)]
struct WsaData {
    version: u16,
    high_version: u16,
    description: [u8; 257],
    system_status: [u8; 129],
    max_sockets: u16,
    max_udp_dg: u16,
    vendor_info: *mut u8,
}

#[repr(C)]
struct InAddr {
    s_addr: u32,
}

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: InAddr,
    sin_zero: [u8; 8],
}

// Direct FFI bindings to Windows WinSock2 library (zero external dependencies)
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(version_requested: u16, wsa_data: *mut WsaData) -> i32;
    fn WSACleanup() -> i32;
    fn socket(af: i32, socket_type: i32, protocol: i32) -> usize;
    fn bind(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
    fn WSAIoctl(
        s: usize,
        io_control_code: u32,
        in_buffer: *mut c_void,
        cb_in_buffer: u32,
        out_buffer: *mut c_void,
        cb_out_buffer: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
        completion_routine: *mut c_void,
    ) -> i32;
    fn recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn closesocket(s: usize) -> i32;
}

/// Safe RAII wrapper around a Windows WinSock2 raw socket.
/// Automatically closes the socket handle and cleans up WSA state on Drop.
pub struct RawPacketSocket {
    handle: usize,
    bound_ip: Ipv4Addr,
}

impl RawPacketSocket {
    /// Initializes WinSock2, binds a raw socket to the active local interface,
    /// and enables promiscuous packet capture (`SIO_RCVALL`).
    pub fn bind_promiscuous(interface_ip: Ipv4Addr) -> io::Result<Self> {
        unsafe {
            let mut wsa_data: WsaData = mem::zeroed();
            // Request WinSock 2.2 (0x0202)
            if WSAStartup(0x0202, &mut wsa_data) != 0 {
                return Err(io::Error::last_os_error());
            }

            let handle = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
            if handle == INVALID_SOCKET {
                let err = io::Error::last_os_error();
                WSACleanup();
                return Err(err);
            }

            // Construct socket struct immediately so Drop cleans up if bind/ioctl fails
            let raw_sock = Self {
                handle,
                bound_ip: interface_ip,
            };

            let addr = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: 0,
                sin_addr: InAddr {
                    s_addr: u32::from_ne_bytes(interface_ip.octets()),
                },
                sin_zero: [0; 8],
            };

            if bind(
                raw_sock.handle,
                &addr as *const SockAddrIn,
                mem::size_of::<SockAddrIn>() as i32,
            ) == SOCKET_ERROR
            {
                return Err(io::Error::last_os_error());
            }

            // Enable SIO_RCVALL to capture all incoming/outgoing IPv4 packets on this NIC
            let mut flag: u32 = RCVALL_ON;
            let mut bytes_returned: u32 = 0;
            if WSAIoctl(
                raw_sock.handle,
                SIO_RCVALL,
                &mut flag as *mut u32 as *mut c_void,
                mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) == SOCKET_ERROR
            {
                return Err(io::Error::last_os_error());
            }

            Ok(raw_sock)
        }
    }

    /// Reads incoming raw IPv4 bytes directly into the provided zero-copy ring buffer slot.
    pub fn read_into_slot(&self, buffer_slot: &mut [u8]) -> io::Result<usize> {
        let received = unsafe {
            recv(
                self.handle,
                buffer_slot.as_mut_ptr(),
                buffer_slot.len() as i32,
                0,
            )
        };

        if received == SOCKET_ERROR {
            Err(io::Error::last_os_error())
        } else {
            Ok(received as usize)
        }
    }

    pub fn bound_ip(&self) -> Ipv4Addr {
        self.bound_ip
    }
}

/// RAII resource cleanup: guarantees OS socket handle closure even on early return or panic.
impl Drop for RawPacketSocket {
    fn drop(&mut self) {
        unsafe {
            closesocket(self.handle);
            WSACleanup();
        }
        println!(
            "[NETWORK] RawPacketSocket closed and WinSock resources released for {}.",
            self.bound_ip
        );
    }
}

/// Automatically detects the primary local IPv4 address used for internet routing.
pub fn detect_primary_ipv4() -> io::Result<Ipv4Addr> {
    let probe = UdpSocket::bind("0.0.0.0:0")?;
    // Does not send actual packets; OS routing table selects the active NIC IP
    probe.connect("8.8.8.8:80")?;
    match probe.local_addr()?.ip() {
        std::net::IpAddr::V4(ipv4) => Ok(ipv4),
        _ => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "No active IPv4 interface found",
        )),
    }
}