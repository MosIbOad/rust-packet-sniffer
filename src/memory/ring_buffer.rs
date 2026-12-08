/// A fixed-size, zero-allocation circular ring buffer backed by a single heap allocation.
/// Once initialized, no further heap allocations occur during packet capture cycles.
pub struct PacketRingBuffer {
    storage: Box<[u8]>,
    capacity: usize,
    write_cursor: usize,
    total_packets_stored: u64,
    total_bytes_written: u64,
}

impl PacketRingBuffer {
    /// Allocates a single contiguous heap block of `capacity` bytes.
    pub fn new(capacity: usize) -> Self {
        let storage = vec![0u8; capacity].into_boxed_slice();
        Self {
            storage,
            capacity,
            write_cursor: 0,
            total_packets_stored: 0,
            total_bytes_written: 0,
        }
    }

    /// Reserves a contiguous mutable slice of `max_packet_size` bytes in the ring buffer
    /// for the OS kernel to write incoming raw packet data directly without intermediate copies.
    pub fn acquire_write_slot(&mut self, max_packet_size: usize) -> &mut [u8] {
        assert!(
            max_packet_size <= self.capacity,
            "Requested slot size exceeds total ring buffer capacity"
        );

        // Wrap around to the start of the buffer if remaining tail space is insufficient
        if self.write_cursor + max_packet_size > self.capacity {
            self.write_cursor = 0;
        }

        let start = self.write_cursor;
        let end = start + max_packet_size;
        &mut self.storage[start..end]
    }

    /// Commits the actual number of bytes written by the OS socket and returns
    /// an immutable zero-copy slice (`&[u8]`) pointing directly to the packet in memory.
    pub fn commit_slot(&mut self, bytes_written: usize) -> &[u8] {
        let start = self.write_cursor;
        let end = start + bytes_written;

        self.write_cursor = end;
        self.total_packets_stored += 1;
        self.total_bytes_written += bytes_written as u64;

        &self.storage[start..end]
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn stats(&self) -> (u64, u64) {
        (self.total_packets_stored, self.total_bytes_written)
    }
}

/// Deterministic cleanup hook (RAII) demonstrating when the heap buffer is released.
impl Drop for PacketRingBuffer {
    fn drop(&mut self) {
        // Zero out memory before releasing back to the OS allocator
        self.storage.fill(0);
        println!(
            "[MEMORY] PacketRingBuffer dropped: scrubbed and released {} KB back to OS.",
            self.capacity / 1024
        );
    }
}