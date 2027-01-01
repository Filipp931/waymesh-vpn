use std::net::SocketAddrV4;

use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, UdpPacket, UdpRepr},
};

pub const MTU: usize = 1280;
pub type Packet = Vec<u8>;

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
pub struct Flow {
    pub source: SocketAddrV4,
    pub target: SocketAddrV4,
    pub tcp: bool,
}

/// Only a validated SYN or UDP datagram may allocate a new flow. smoltcp
/// handles the full TCP packet. For UDP we proxy just its payload.
pub fn decode(frame: &[u8]) -> Option<(Flow, bool, &[u8])> {
    if frame.len() > MTU {
        return None;
    }
    let ip = Ipv4Packet::new_checked(frame).ok()?;
    let caps = ChecksumCapabilities::default();
    let header = Ipv4Repr::parse(&ip, &caps).ok()?;
    let src = header.src_addr;
    let dst = header.dst_addr;
    if usize::from(ip.total_len()) != frame.len()
        || header.hop_limit == 0
        || [src, dst]
            .iter()
            .any(|a| a.is_unspecified() || a.is_multicast() || a.is_broadcast())
    {
        return None;
    }
    let (source, target, initial, body) = match header.next_header {
        IpProtocol::Tcp => {
            let packet = TcpPacket::new_checked(ip.payload()).ok()?;
            let tcp = TcpRepr::parse(&packet, &src.into(), &dst.into(), &caps).ok()?;
            (
                tcp.src_port,
                tcp.dst_port,
                tcp.control == TcpControl::Syn && tcp.ack_number.is_none(),
                frame,
            )
        }
        IpProtocol::Udp => {
            let packet = UdpPacket::new_checked(ip.payload()).ok()?;
            let udp = UdpRepr::parse(&packet, &src.into(), &dst.into(), &caps).ok()?;
            if udp.src_port == 0 || usize::from(packet.len()) != header.payload_len {
                return None;
            }
            (udp.src_port, udp.dst_port, true, packet.payload())
        }
        _ => return None,
    };
    let flow = Flow {
        source: SocketAddrV4::new(src, source),
        target: SocketAddrV4::new(dst, target),
        tcp: header.next_header == IpProtocol::Tcp,
    };
    Some((flow, initial, body))
}

pub fn datagram(source: SocketAddrV4, target: SocketAddrV4, payload: &[u8]) -> Option<Packet> {
    if payload.len() > MTU - 28 {
        return None;
    }
    let caps = ChecksumCapabilities::default();
    let udp = UdpRepr {
        src_port: source.port(),
        dst_port: target.port(),
    };
    let ip = Ipv4Repr {
        src_addr: *source.ip(),
        dst_addr: *target.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let mut buffer = vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
    ip.emit(&mut packet, &caps);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &ip.src_addr.into(),
        &ip.dst_addr.into(),
        payload.len(),
        |dst| dst.copy_from_slice(payload),
        &caps,
    );
    Some(buffer)
}
