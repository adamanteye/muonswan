self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.muonswan;
in
{
  options.services.muonswan = {
    enable = lib.mkEnableOption "the MuonSwan userspace IPsec backend";
    package = lib.mkPackageOption self.packages.${pkgs.stdenv.hostPlatform.system} "muonswan" { };
  };

  config = lib.mkIf cfg.enable {
    systemd.packages = [ cfg.package ];
    systemd.services.muonswan.wantedBy = [ "multi-user.target" ];
  };
}
