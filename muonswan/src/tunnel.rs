//! one packet-oriented Linux TUN device per strongSwan interface ID.

use std::{
    io, mem,
    os::fd::{AsRawFd, OwnedFd},
};

use compio::{
    io::{AsyncRead, AsyncWrite},
    runtime::fd::AsyncFd,
};
use rustix::fs::{Mode, OFlags, open};
use socket2::{Domain, Socket, Type};

pub type Device = AsyncFd<OwnedFd>;

pub fn open_device(name: &str, mtu: u16) -> io::Result<Device> {
    let file = open("/dev/net/tun", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    // Linux accepts a zero-initialized ifreq with the name and the relevant union field set.
    let mut request: libc::ifreq = unsafe { mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags =
        (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
    ioctl(&file, libc::TUNSETIFF as _, &mut request)?;
    request.ifr_ifru.ifru_mtu = i32::from(mtu);
    ioctl(&socket, libc::SIOCSIFMTU as _, &mut request)?;
    ioctl(&socket, libc::SIOCGIFFLAGS as _, &mut request)?;
    // SIOCGIFFLAGS initialized the flags member of the union.
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    request.ifr_ifru.ifru_flags =
        flags | (libc::IFF_UP | libc::IFF_MULTICAST) as libc::c_short;
    ioctl(&socket, libc::SIOCSIFFLAGS as _, &mut request)?;
    AsyncFd::new(file)
}

fn ioctl(
    fd: &impl AsRawFd,
    operation: libc::Ioctl,
    request: &mut libc::ifreq,
) -> io::Result<()> {
    // all supported operation codes expect a pointer to a live Linux ifreq.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), operation, request) };
    // ioctl uses a negative return value to report failure and sets errno.
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub async fn read(device: &Device) -> io::Result<Vec<u8>> {
    let compio::BufResult(result, packet) =
        (&mut &*device).read(Vec::with_capacity(65_575)).await;
    // a zero-sized read means the device disappeared.
    if result? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(packet)
}

pub async fn write(device: &Device, packet: Vec<u8>) -> io::Result<()> {
    let len = packet.len();
    let compio::BufResult(result, _) = (&mut &*device).write(packet).await;
    // a TUN write is one datagram. retrying a partial write would inject a second packet.
    if result? != len {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}
