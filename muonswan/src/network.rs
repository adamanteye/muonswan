//! read underlay addresses and routes without managing host routing.

use std::{
    collections::BTreeSet,
    future::poll_fn,
    io,
    net::IpAddr,
    time::{Duration, Instant},
};

use compio::runtime::fd::PollFd;
use kernel_rust_protocol as rpc;
use netlink_packet_core::{NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteType},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use nix::{
    ifaddrs::getifaddrs,
    net::if_::{InterfaceFlags, if_indextoname},
    sys::socket::SockaddrStorage,
};
use rustix::time::{ClockId, clock_gettime};

pub struct Address {
    pub name: String,
    pub endpoint: rpc::Endpoint,
    pub prefix: u8,
    pub up: bool,
}

pub fn endpoint(address: IpAddr) -> rpc::Endpoint {
    rpc::Endpoint { address, port: 0, flow_info: 0, scope_id: 0 }
}

fn ip(address: SockaddrStorage) -> Option<IpAddr> {
    address
        .as_sockaddr_in()
        .map(|addr| IpAddr::V4(addr.ip()))
        .or_else(|| address.as_sockaddr_in6().map(|addr| IpAddr::V6(addr.ip())))
}

pub fn addresses() -> io::Result<Vec<Address>> {
    let mut addresses = Vec::new();
    for interface in getifaddrs()? {
        let (Some(address), Some(mask)) =
            (interface.address.and_then(ip), interface.netmask.and_then(ip))
        else {
            continue;
        };
        let prefix = match mask {
            IpAddr::V4(ip) => ip.to_bits().leading_ones() as u8,
            IpAddr::V6(ip) => ip.to_bits().leading_ones() as u8,
        };
        let mut endpoint = endpoint(address);
        if let Some(scope) = interface.address.and_then(|address| {
            address.as_sockaddr_in6().map(|address| address.scope_id())
        }) {
            endpoint.scope_id = scope;
        }
        addresses.push(Address {
            name: interface.interface_name,
            endpoint,
            prefix,
            up: interface.flags.contains(InterfaceFlags::IFF_UP),
        });
    }
    Ok(addresses)
}

pub fn local_addresses() -> io::Result<BTreeSet<IpAddr>> {
    Ok(addresses()?
        .into_iter()
        .map(|address| address.endpoint.address)
        .collect())
}

pub fn network_address(mut host: rpc::Endpoint, prefix: u8) -> rpc::Endpoint {
    host.address = match host.address {
        IpAddr::V4(ip) => std::net::Ipv4Addr::from_bits(
            ip.to_bits() & u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0),
        )
        .into(),
        IpAddr::V6(ip) => std::net::Ipv6Addr::from_bits(
            ip.to_bits() & u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0),
        )
        .into(),
    };
    host
}

pub fn monotonic_seconds(last: Option<Instant>) -> u64 {
    let Some(last) = last else { return 0 };
    let clock = clock_gettime(ClockId::Monotonic);
    Duration::new(clock.tv_sec as u64, clock.tv_nsec as u32)
        .saturating_sub(last.elapsed())
        .as_secs()
}

fn netlink_socket() -> io::Result<Socket> {
    let socket = Socket::new(NETLINK_ROUTE)?;
    // compio polls readiness only after a nonblocking syscall reports WouldBlock.
    socket.set_non_blocking(true)?;
    Ok(socket)
}

pub fn monitor() -> io::Result<PollFd<Socket>> {
    let mut socket = netlink_socket()?;
    socket.bind(&SocketAddr::new(
        0,
        (libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR) as u32,
    ))?;
    PollFd::new(socket)
}

pub async fn changed(socket: &PollFd<Socket>) -> io::Result<()> {
    let mut buf = [0; 8192];
    match poll_fn(|cx| {
        socket.poll_read_with(cx, |socket| socket.recv(&mut &mut buf[..], 0))
    })
    .await
    {
        Ok(_) => Ok(()),
        // an overrun means the snapshot is stale even if notification bytes were lost.
        Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => Ok(()),
        Err(error) => Err(error),
    }
}

pub struct Route {
    pub source: Option<rpc::Endpoint>,
    pub gateway: Option<IpAddr>,
    pub interface: String,
}

pub async fn route(
    destination: rpc::Endpoint,
    source: Option<rpc::Endpoint>,
) -> io::Result<Route> {
    let source = source.filter(|source| !source.address.is_unspecified());
    let mut request = RouteMessage::default();
    let (family, width) = if destination.address.is_ipv4() {
        (AddressFamily::Inet, 32)
    } else {
        (AddressFamily::Inet6, 128)
    };
    request.header.address_family = family;
    request.header.destination_prefix_length = width;
    request
        .attributes
        .push(RouteAttribute::Destination(destination.address.into()));
    if let Some(source) = source {
        // the kernel expects source and destination in the same address family.
        if source.address.is_ipv4() != destination.address.is_ipv4() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        request.header.source_prefix_length = width;
        request.attributes.push(RouteAttribute::Source(source.address.into()));
    }
    if destination.scope_id != 0 {
        request.attributes.push(RouteAttribute::Oif(destination.scope_id));
    }
    let mut message = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(request));
    message.header.flags = NLM_F_REQUEST;
    message.finalize();
    let mut bytes = vec![0; message.header.length as usize];
    message.serialize(&mut bytes);
    let socket = PollFd::new(netlink_socket()?)?;
    poll_fn(|cx| {
        socket.poll_write_with(cx, |socket| {
            socket.send_to(&bytes, &SocketAddr::new(0, 0), 0)
        })
    })
    .await?;
    let mut buffer = vec![0; 65_536];
    let (len, origin) = poll_fn(|cx| {
        socket.poll_read_with(cx, |socket| socket.recv_from(&mut &mut buffer[..], 0))
    })
    .await?;
    // only the kernel can answer the FIB query.
    if origin.port_number() != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let response = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buffer[..len])
        .map_err(io::Error::other)?;
    let info = match response.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => route,
        NetlinkPayload::Error(error) => return Err(error.to_io()),
        // a route lookup needs an actual kernel route result.
        _ => return Err(io::Error::from_raw_os_error(libc::ENETUNREACH)),
    };
    // prohibited and unreachable FIB entries cannot provide a usable source.
    if !matches!(info.header.kind, RouteType::Unicast | RouteType::Local) {
        return Err(io::Error::from_raw_os_error(libc::ENETUNREACH));
    }
    let mut result = Route { source, gateway: None, interface: String::new() };
    for attribute in info.attributes {
        match attribute {
            RouteAttribute::PrefSource(addr) => {
                result.source = result.source.or_else(|| route_ip(addr).map(endpoint));
            }
            RouteAttribute::Gateway(addr) => result.gateway = route_ip(addr),
            RouteAttribute::Oif(index) => {
                result.interface = if_indextoname(index)?.to_string_lossy().into_owned()
            }
            _ => {}
        }
    }
    // the route must supply a usable egress interface for strongSwan's filters.
    if result.interface.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::ENETUNREACH));
    }
    if result.source.is_none() {
        result.source = addresses()?
            .into_iter()
            .find(|address| {
                address.up
                    && address.name == result.interface
                    && address.endpoint.address.is_ipv4() == destination.address.is_ipv4()
                    && address.endpoint.scope_id == 0
                    && !address.endpoint.address.is_loopback()
            })
            .map(|address| address.endpoint);
    }
    Ok(result)
}

fn route_ip(address: RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(ip) => Some(ip.into()),
        RouteAddress::Inet6(ip) => Some(ip.into()),
        _ => None,
    }
}
