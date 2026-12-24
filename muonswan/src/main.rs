//! compio-based userspace IPsec daemon for the strongSwan kernel-rust plugin.
//!
//! build the daemon with `cargo build --release --locked -p muonswan`.
//! use the kernel-rust plugin and shared protocol from the revision pinned in
//! this crate's Cargo manifest. start `muonswan` in the same Linux network namespace
//! as charon, with access to `/dev/net/tun`, `CAP_NET_ADMIN` and `CAP_NET_RAW`.
//! use `--group` to grant charon access to the control socket inside a protected
//! runtime directory.
//!
//! configure charon with `kernel-rust` enabled, `kernel-netlink` disabled,
//! `install_routes = no`, and `plugins.kernel-rust.socket` matching `--socket`.
//! keep the normal IKE socket plugin, set `port = 0`, and select a
//! `port_nat_t` of at least 1024.
//! set `mobike = no` on the connection. configure the CHILD_SA with
//! `mode = tunnel` and a proposal such as `esp_proposals = aes128gcm128-esn`.
//! set nonzero `if_id_in` and `if_id_out`, using fixed IDs for trap policies.
//! an ID of 42 creates `ranet0000002a` with the default prefix. assign overlay
//! addresses and routes on the TUN through the host network configuration.
//!
//! enable `--metrics-listen [::]:9464` only on a trusted network. the plain HTTP
//! endpoint at `/metrics` reports inner traffic by outer address family. allow
//! access to charon's VICI socket for peer labels from the remote IKE identity.
//! traffic scraped before identification stays under `unknown`.
//!
//! the daemon handles tunnel ESP with AES-GCM (128- or 256-bit keys) or
//! ChaCha20-Poly1305. inbound replay windows range from 1 to 4096 packets.
//! current control-plane coverage excludes IP-TFS, IPComp, IKE virtual
//! addresses, in-place MOBIKE migration and ICMP error forwarding.

use std::{
    io,
    net::SocketAddr,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixListener as StdListener,
    },
    path::PathBuf,
};

use clap::Parser;
use compio::net::UnixListener;
use futures::{
    FutureExt, StreamExt,
    channel::{mpsc, oneshot},
    stream::FuturesUnordered,
};

mod convert;
mod dataplane;
mod metrics;
mod network;
mod policies;
mod sas;
mod service;
mod state;
mod transport;
mod tunnel;
mod underlay;

#[derive(Parser)]
#[command(about = "compio userspace IPsec backend for strongSwan kernel-rust")]
struct Cli {
    /// control socket in an existing protected directory.
    #[arg(long, default_value = "/run/charon-kernel/charon-kernel.sock")]
    socket: PathBuf,
    /// shared charon socket group name or numeric GID.
    #[arg(long)]
    group: Option<String>,
    /// IP MTU for the per-interface-ID TUN devices.
    #[arg(long, default_value_t = 1400, value_parser = clap::value_parser!(u16).range(1280..))]
    mtu: u16,
    /// name prefix for the eight hexadecimal digits of the interface ID.
    #[arg(long, default_value = "ranet", value_parser = parse_prefix)]
    ifname_prefix: String,
    /// expose Prometheus metrics on this address, e.g. [::]:9464 for dual stack.
    #[arg(long, env = "MUONSWAN_METRICS_LISTEN")]
    metrics_listen: Option<SocketAddr>,
    /// charon VICI socket for authenticated peer labels when metrics are enabled.
    #[arg(
        long,
        default_value = "/run/strongswan/charon.vici",
        env = "MUONSWAN_VICI_SOCKET"
    )]
    vici_socket: PathBuf,
}

fn parse_prefix(prefix: &str) -> Result<String, String> {
    // the prefix and eight hexadecimal digits must fit Linux's null-terminated name.
    if prefix.is_empty()
        || prefix.len() > 7
        || !prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err("expected 1–7 ASCII letters, digits, underscores or hyphens".into());
    }
    Ok(prefix.into())
}

struct BoundSocket {
    path: PathBuf,
    identity: (u64, u64),
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        // if an operator replaced the socket, leave their endpoint alone.
        if let Ok(metadata) = self.path.symlink_metadata()
            && (metadata.dev(), metadata.ino()) == self.identity
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn listen(cli: &Cli) -> io::Result<(UnixListener, BoundSocket)> {
    let group = cli
        .group
        .as_deref()
        .map(|group| {
            if let Ok(gid) = group.parse::<u32>() {
                return Ok(gid);
            }
            nix::unistd::Group::from_name(group)?
                .map(|group| group.gid.as_raw())
                .ok_or(io::Error::from_raw_os_error(libc::ENOENT))
        })
        .transpose()?;
    let socket =
        socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.bind(&socket2::SockAddr::unix(&cli.socket)?)?;
    let metadata = cli.socket.symlink_metadata()?;
    let guard = BoundSocket {
        path: cli.socket.clone(),
        identity: (metadata.dev(), metadata.ino()),
    };
    std::os::unix::fs::chown(&cli.socket, None, group)?;
    std::fs::set_permissions(&cli.socket, std::fs::Permissions::from_mode(0o660))?;
    // authorize the socket path before accepting connections that carry key material.
    socket.listen(32)?;
    Ok((UnixListener::from_std(StdListener::from(socket))?, guard))
}

#[compio::main]
async fn main() -> io::Result<()> {
    let cli = Cli::parse();
    let (listener, _socket) = listen(&cli)?;
    let receivers = underlay::Receiver::all()?;
    let addresses = network::monitor()?;
    let (timer, wake) = mpsc::channel(1);
    let (failure, mut failed) = oneshot::channel();
    let sender = underlay::Sender::new()?;
    let settings = state::Settings { mtu: cli.mtu, prefix: cli.ifname_prefix };
    let shared = state::State::new(settings, sender, timer, failure)?;
    if let Some(address) = cli.metrics_listen {
        metrics::start(shared.clone(), address, cli.vici_socket)?;
    }
    let tasks = FuturesUnordered::new();
    for receiver in receivers {
        tasks.push(dataplane::ingress(shared.clone(), receiver));
    }
    futures::pin_mut!(tasks);
    sd_notify::notify(&[sd_notify::NotifyState::Ready])?;
    eprintln!("muonswan: listening on {}", cli.socket.display());
    let result = futures::select! {
        error = failed => Err(error.unwrap_or_else(io::Error::other)),
        result = transport::listen(listener, shared.clone()).fuse() => result,
        result = tasks.select_next_some() => result,
        result = dataplane::timers(shared.clone(), wake).fuse() => result,
        result = dataplane::watch_addresses(shared.clone(), addresses).fuse() => result,
        result = compio::signal::unix::signal(libc::SIGTERM).fuse() => result,
        result = compio::signal::ctrl_c().fuse() => result,
    };
    shared.borrow_mut().reset();
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
    result
}
