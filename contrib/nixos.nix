self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.muonswan;
  ike = cfg.strongswan;
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};
  group = "muonswan-ipsec";
  # require the backend and avoid plugins that manage the host network
  # or open a second control socket alongside VICI.
  plugins = [
    "kernel-rust!"
    "random"
    "nonce"
    "x509"
    "revocation"
    "constraints"
    "pubkey"
    "pkcs1"
    "pkcs7"
    "pem"
    "openssl"
    "pkcs8"
    "chapoly"
    "kdf"
    "drbg"
    "socket-default"
    "vici"
    "counters"
  ];
in
{
  options.services.muonswan = {
    enable = lib.mkEnableOption "the MuonSwan userspace IPsec backend";
    package = lib.mkPackageOption packages "muonswan" { };
    metricsListen = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "[::]:9464";
      description = "Prometheus listen address. Leave unset to disable metrics.";
    };
    viciSocket = lib.mkOption {
      type = lib.types.path;
      default = "/run/strongswan/charon.vici";
      description = "Local charon VICI socket for resolving metric labels.";
    };
    strongswan = {
      enable = lib.mkEnableOption "strongSwan with the matching kernel-rust plugin";
      port = lib.mkOption {
        type = lib.types.ints.between 1024 65535;
        default = 4500;
        description = "Unprivileged UDP port for IKE and encapsulated ESP.";
      };
      openFirewall = lib.mkEnableOption "opening the IKE and ESP UDP port in the firewall";
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        boot.kernelModules = [ "tun" ];
        systemd.packages = [ cfg.package ];
        systemd.services.muonswan.wantedBy = [ "multi-user.target" ];
      }

      (lib.mkIf (cfg.metricsListen != null) {
        systemd.services.muonswan.environment = {
          MUONSWAN_METRICS_LISTEN = cfg.metricsListen;
          MUONSWAN_VICI_SOCKET = toString cfg.viciSocket;
        };
      })

      (lib.mkIf ike.enable {
        # the matching charon searches for plugins in the system profile.
        environment.systemPackages = [
          packages.strongswan
          packages.kernel-rust-plugin
        ];
        environment.pathsToLink = [ "/lib/ipsec/plugins" ];
        networking.firewall.allowedUDPPorts = lib.optional ike.openFirewall ike.port;
        users.groups.${group} = { };

        services.strongswan-swanctl = {
          enable = true;
          package = packages.strongswan;
          strongswan.extraConfig = ''
            charon {
              port = 0
              port_nat_t = ${toString ike.port}
              install_routes = no
              load = ${lib.concatStringsSep " " plugins}
              plugins {
                kernel-rust {
                  socket = /run/muonswan/kernel.sock
                }
              }
            }
          '';
        };

        # the plugin owns one RPC session and cannot replay it after a restart.
        systemd.services.muonswan = {
          wants = [ "strongswan-swanctl.service" ];
          partOf = [ "strongswan-swanctl.service" ];
          serviceConfig = {
            Group = group;
            Restart = "always";
            LimitCORE = 0;
          };
        };
        systemd.services.strongswan-swanctl = {
          requires = [ "muonswan.service" ];
          after = [ "muonswan.service" ];
          serviceConfig = {
            DynamicUser = true;
            Group = group;
            RuntimeDirectory = "strongswan";
            RuntimeDirectoryMode = "0750";
            CapabilityBoundingSet = "";
            AmbientCapabilities = "";
            NoNewPrivileges = true;
            LimitCORE = 0;
            Restart = lib.mkForce "always";
            RestartSec = "2s";
          };
        };
      })
    ]
  );
}
