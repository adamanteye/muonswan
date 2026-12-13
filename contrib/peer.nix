# import this alongside muonswan.nixosModules.default on both hosts.
# swap local and remote on the second host. the outer addresses must already
# be reachable. for example, use the following entry in imports:
#
# (import "${muonswan}/contrib/peer.nix" {
#   local = { id = "west"; outer = "192.0.2.1"; v4 = "10.42.0.1"; v6 = "fd42::1"; };
#   remote = { id = "east"; outer = "192.0.2.2"; v4 = "10.42.0.2"; v6 = "fd42::2"; };
# })
#
# check the trap with `swanctl --list-pols`. the first packet triggers
# negotiation and is dropped. run `swanctl --initiate --child net` on one
# host to bring the tunnel up before sending traffic.
#
# provision /run/secrets/muonswan.conf on both hosts before starting charon.
# use the same randomly generated 32-byte key, hex encoded after 0x:
#
# secrets {
#   ike-tunnel {
#     id-1 = west
#     id-2 = east
#     secret = 0x<64 hex digits>
#   }
# }
{ local, remote }:
{ config, ... }:
let
  inherit (config.services.muonswan.strongswan) port;
  selectors = peer: [
    "${peer.v4}/32"
    "${peer.v6}/128"
  ];
in
{
  services.muonswan = {
    enable = true;
    strongswan = {
      enable = true;
      openFirewall = true;
    };
  };

  # let systemd supply the secret to the dynamic user outside the Nix store.
  systemd.services.strongswan-swanctl.serviceConfig.LoadCredential =
    "ipsec.conf:/run/secrets/muonswan.conf";
  services.strongswan-swanctl = {
    includes = [ "/run/credentials/strongswan-swanctl.service/ipsec.conf" ];
    swanctl.connections.tunnel = {
      version = 2;
      local_addrs = [ local.outer ];
      remote_addrs = [ remote.outer ];
      local_port = port;
      remote_port = port;
      mobike = false;
      # retire stale SAs when the other host disappears without sending DELETE.
      dpd_delay = "30s";
      proposals = [ "aes128-sha256-x25519" ];
      local.psk = {
        auth = "psk";
        id = local.id;
      };
      remote.psk = {
        auth = "psk";
        id = remote.id;
      };
      if_id_in = "42";
      if_id_out = "42";
      children.net = {
        mode = "tunnel";
        start_action = "trap";
        local_ts = selectors local;
        remote_ts = selectors remote;
        esp_proposals = [ "aes128gcm128-esn" ];
      };
    };
  };

  # the trap owns the TUN before the first packet triggers negotiation.
  systemd.network = {
    enable = true;
    networks."30-muonswan" = {
      matchConfig.Name = "ranet0000002a";
      linkConfig.RequiredForOnline = "no";
      networkConfig.LinkLocalAddressing = "no";
      address = selectors local;
      routes = map (dst: { Destination = dst; }) (selectors remote);
    };
  };
}
