//! Linux raw sockets for ESP, alongside charon's independently bound IKE sockets.

use std::{
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    rc::Rc,
};

use compio::runtime::fd::PollFd;
use muonswan_proto::Spi;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrIn6, recv, recvmsg, setsockopt, sockopt,
};
use socket2::{Domain, Protocol, Socket, Type};

pub const ESP: u8 = 50;
const UDP: u8 = 17;
const V6_HEADER: usize = 40;

pub struct Receiver {
    socket: PollFd<Socket>,
    v6: bool,
    protocol: u8,
}

pub struct Sender {
    v4: Rc<Output>,
    v6: Rc<Output>,
}

pub struct Output(PollFd<Socket>);

impl Sender {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            v4: Rc::new(Output::new(false, 0)?),
            v6: Rc::new(Output::new(true, 0)?),
        })
    }

    pub fn output(&self, destination: IpAddr, mark: u32) -> io::Result<Rc<Output>> {
        if mark != 0 {
            // a marked output is owned by its SA and is released at SA teardown.
            return Ok(Rc::new(Output::new(destination.is_ipv6(), mark)?));
        }
        Ok(if destination.is_ipv4() { self.v4.clone() } else { self.v6.clone() })
    }
}

impl Output {
    fn new(v6: bool, mark: u32) -> io::Result<Self> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = raw(domain, libc::IPPROTO_RAW)?;
        if v6 {
            socket.set_header_included_v6(true)?;
        } else {
            socket.set_header_included_v4(true)?;
        }
        if mark != 0 {
            socket.set_mark(mark)?;
        }
        Ok(Self(PollFd::new(socket)?))
    }

    pub async fn send(&self, destination: IpAddr, packet: Vec<u8>) -> io::Result<()> {
        let to = SocketAddr::new(destination, 0).into();
        let written = poll_fn(|cx| {
            self.0.poll_write_with(cx, |socket| socket.send_to(&packet, &to))
        })
        .await?;
        // each IP datagram is emitted in one operation.
        if written != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

impl Receiver {
    pub fn native_esp(&self) -> bool {
        self.protocol == ESP
    }

    pub fn all() -> io::Result<Vec<Self>> {
        [false, true]
            .into_iter()
            .flat_map(|v6| [ESP, UDP].map(move |protocol| (v6, protocol)))
            .map(|(v6, protocol)| {
                let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
                let socket = raw(domain, protocol.into())?;
                if v6 {
                    setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
                    setsockopt(&socket, sockopt::Ipv6RecvTClass, &true)?;
                }
                Ok(Self { socket: PollFd::new(socket)?, v6, protocol })
            })
            .collect()
    }

    pub async fn recv(
        &self,
        mut packet: Vec<u8>,
    ) -> io::Result<(Vec<u8>, Option<(IpAddr, Spi)>)> {
        packet.resize(65_575, 0);
        let (len, header, destination) = poll_fn(|cx| {
            self.socket.poll_read_with(cx, |socket| {
                if self.v6 {
                    receive_v6(socket, &mut packet, self.protocol)
                } else {
                    receive_v4(socket, &mut packet)
                }
            })
        })
        .await?;
        packet.truncate(len);
        let offset = header + if self.protocol == UDP { 8 } else { 0 };
        // a zero SPI is the IKE marker, and NAT keepalives are too short for an ESP header.
        let identity = destination.zip(
            packet
                .get(offset..)
                .and_then(|payload| payload.first_chunk::<4>())
                .and_then(|spi| Spi::new(u32::from_be_bytes(*spi))),
        );
        Ok((packet, identity))
    }
}

fn raw(domain: Domain, protocol: libc::c_int) -> io::Result<Socket> {
    let socket = Socket::new(domain, Type::RAW, Some(Protocol::from(protocol)))?;
    // readiness callbacks try the syscall before waiting on compio.
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn receive_v4(
    socket: &Socket,
    packet: &mut [u8],
) -> io::Result<(usize, usize, Option<IpAddr>)> {
    let len = recv(socket.as_raw_fd(), packet, MsgFlags::empty())?;
    // the kernel's raw IPv4 socket includes the IP header and its options.
    let Some(base) = packet[..len].first_chunk::<20>() else {
        return Ok((len, 0, None));
    };
    let header = usize::from(base[0] & 15) * 4;
    Ok((len, header, Some(IpAddr::from([base[16], base[17], base[18], base[19]]))))
}

fn receive_v6(
    socket: &Socket,
    packet: &mut [u8],
    protocol: u8,
) -> io::Result<(usize, usize, Option<IpAddr>)> {
    let mut control = nix::cmsg_space!(libc::in6_pktinfo, libc::c_int);
    let mut data = [IoSliceMut::new(&mut packet[V6_HEADER..])];
    let message = recvmsg::<SockaddrIn6>(
        socket.as_raw_fd(),
        &mut data,
        Some(&mut control),
        MsgFlags::empty(),
    )?;
    let len = message.bytes;
    let mut destination = None;
    let mut traffic_class = 0;
    // raw IPv6 receive starts at the upper-layer payload. use packet info to restore
    // the base header that the protocol engine needs for endpoint and checksum checks.
    if !message.flags.intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC) {
        for item in message.cmsgs()? {
            match item {
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    destination = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr));
                }
                ControlMessageOwned::Ipv6TClass(class) => traffic_class = class as u8,
                _ => {}
            }
        }
    }
    let (Some(source), Some(destination)) = (message.address, destination) else {
        // discarded datagrams must have both addresses to reach ESP's checksum and SA lookup.
        return Ok((0, 0, None));
    };
    packet[..V6_HEADER].fill(0);
    packet[0] = 0x60 | (traffic_class >> 4);
    packet[1] = traffic_class << 4;
    packet[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    packet[6] = protocol;
    packet[8..24].copy_from_slice(&source.ip().octets());
    packet[24..40].copy_from_slice(&destination.octets());
    Ok((V6_HEADER + len, V6_HEADER, Some(destination.into())))
}
