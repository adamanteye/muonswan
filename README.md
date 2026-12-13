# MuonSwan

MuonSwan is a Linux userspace IPsec backend for strongSwan. `charon` handles
IKE, authenticates peers and negotiates keys. `muonswan` applies IPsec
policies and encrypts and decrypts ESP packets in userspace.

strongSwan's [kernel-rust plugin](https://github.com/NickCao/strongswan-kernel-rust)
passes policies and security associations (SAs) to the daemon over a Unix
socket. `muonswan` creates a TUN device for each nonzero interface ID in
use. packets routed to that device pass through the
[Rust IPsec engine](muonswan-proto/src/lib.rs) on their way to the peer.
the peer can run MuonSwan or strongSwan with the standard Linux XFRM backend.

## Build

the flake provides the daemon, the plugin and a matching strongSwan build
for `x86_64-linux` and `aarch64-linux`. run these commands from the checkout.

```sh
nix build .#muonswan .#kernel-rust-plugin .#strongswan
nix run .# -- --help
```

to build just the daemon with Rust 1.99.1 or later, run
`cargo build --release --locked -p muonswan`. the binary is at
`target/release/muonswan`.

## Connect two NixOS hosts

the [peer example](contrib/peer.nix) sets up an IKEv2 tunnel with a pre-shared
key and AES-128-GCM. it opens UDP port 4500 and uses systemd-networkd to
assign the tunnel addresses and install host routes. only traffic between
the two pairs of tunnel addresses matches the policies.

### 1. Configure the peers

add the checkout to your system flake's inputs and include `muonswan` in
the arguments to `outputs`.

```nix
inputs.muonswan.url = "git+file:///absolute/path/to/muonswan";
```

use the following definitions inside `outputs`. replace the example outer
addresses with addresses the hosts can already reach over the network.
both outer addresses must belong to the same IP family.

```nix
let
  west = { id = "west"; outer = "192.0.2.1"; v4 = "10.42.0.1"; v6 = "fd42::1"; };
  east = { id = "east"; outer = "192.0.2.2"; v4 = "10.42.0.2"; v6 = "fd42::2"; };
  tunnel = local: remote: [
    muonswan.nixosModules.default
    (import "${muonswan}/contrib/peer.nix" { inherit local remote; })
  ];
in
{
  nixosConfigurations.west = nixpkgs.lib.nixosSystem {
    modules = [ ./west.nix ] ++ tunnel west east;
  };
  nixosConfigurations.east = nixpkgs.lib.nixosSystem {
    modules = [ ./east.nix ] ++ tunnel east west;
  };
}
```

`west.nix` and `east.nix` stand for the existing host configurations,
including the host platform and the network used to reach the other peer.

### 2. Provision the shared key

generate a key once with `openssl rand -hex 32`. replace `<64 hex digits>`
below with the result, keeping the `0x` prefix. provision the same file on
both hosts at `/run/secrets/muonswan.conf`, readable only by root.

```conf
secrets {
  ike-tunnel {
    id-1 = west
    id-2 = east
    secret = 0x<64 hex digits>
  }
}
```

`/run` is temporary. have your secret manager recreate the file at boot
before `strongswan-swanctl.service` starts. the example uses systemd
credentials to make it available to the service. keep the key out of the
flake and the Nix store.

### 3. Bring up the tunnel

from the system flake directory, run `sudo nixos-rebuild switch --flake .#west`
on `west` and `sudo nixos-rebuild switch --flake .#east` on `east`. make sure
both builds can access the MuonSwan checkout at the configured path.

on `west`, check the policy and tunnel addresses, then initiate the connection.

```sh
sudo swanctl --list-pols
ip addr show ranet0000002a
sudo swanctl --initiate --child net
ping -c 3 10.42.0.2
ping -c 3 fd42::2
sudo swanctl --list-sas
```

look for an `ESTABLISHED` IKE SA and an `INSTALLED` child named `net`.
the packet counters should increase in both directions after the pings.

the example uses `start_action = trap`. the trap creates the TUN before
negotiation and keeps it across rekeys. if you skip `--initiate`, the
first matching packet triggers negotiation and is dropped.

## Use your own connections

import the [NixOS module](contrib/nixos.nix) without the peer example and
configure connections under `services.strongswan-swanctl.swanctl.connections`.

```nix
services.muonswan = {
  enable = true;
  strongswan = {
    enable = true;
    port = 4500;
    openFirewall = true;
  };
};
```

`services.muonswan.enable` alone starts only the backend. the optional
strongSwan service runs without capabilities. its UDP port defaults to
4500 and the firewall stays unchanged unless you enable `openFirewall`.

- set `mobike = no` and use tunnel mode. both UDP encapsulation ports must
  be at least 1024. set the connection's local and remote ports accordingly.
- use nonzero `if_id_in` and `if_id_out`. use fixed IDs for traps.
  setting both to 42 creates `ranet0000002a` with the default MTU of 1400.
  configure addresses and routes through your network manager.
- choose AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 for ESP. the daemon
  supports extended sequence numbers and replay windows of 1–128 packets.

the daemon does not support transport mode, IP-TFS, IPComp, IKE virtual
addresses, in-place MOBIKE migration or ICMP error forwarding.

## Troubleshooting

- **no TUN device** — check `sudo swanctl --list-pols` and
  `sudo swanctl --list-sas`. the device exists only while a policy or SA
  holds its interface ID.
- **tunnel up but no traffic** — run `ip route get 10.42.0.2` and
  `ip -6 route get fd42::2` on `west`. check that both routes use
  `ranet0000002a` and that the source addresses match the local selectors.
- **service startup or restart failures** — inspect both processes with
  `sudo journalctl -b -u muonswan -u strongswan-swanctl`. the plugin owns
  one session. after an unexpected disconnect or TUN failure, systemd
  restarts both services and the peers must negotiate fresh SAs.

## Running outside NixOS

use the plugin revision pinned in [Cargo.toml](muonswan/Cargo.toml) and
build it against the strongSwan installation that will load it. start
`muonswan` before `charon` in the same network namespace. the daemon needs
`/dev/net/tun`, `CAP_NET_ADMIN` and `CAP_NET_RAW`.

enable `kernel-rust` and `socket-default` in `charon`, disable
`kernel-netlink`, and set `install_routes = no`, `port = 0` and
`port_nat_t = 4500`. match `charon.plugins.kernel-rust.socket` to the
daemon's `--socket` path. the command-line default is
`/run/charon-kernel/charon-kernel.sock`. the packaged
[systemd unit](contrib/muonswan.service) uses `/run/muonswan/kernel.sock`.

create the socket directory before startup. use `--group` to grant
`charon` access to the socket and allow that group to traverse the
directory. restrict access to trusted processes because the socket
carries key material.

## License

the [`muonswan` daemon](muonswan/Cargo.toml) is licensed under
GPL-2.0-or-later.
