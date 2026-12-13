{
  description = "MuonSwan userspace IPsec backend";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # use the same revision for charon's plugin and the daemon's RPC types.
  inputs.kernel-rust = {
    url = "github:NickCao/strongswan-kernel-rust/58fb93f22aa56a94b11fd5a5414cdcac84a50e89";
    inputs.nixpkgs.follows = "nixpkgs";
  };
  inputs.rust-overlay = {
    url = "github:oxalica/rust-overlay";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    {
      self,
      kernel-rust,
      nixpkgs,
      rust-overlay,
      ...
    }:
    let
      forSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      nixosModules.default = import ./contrib/nixos.nix self;

      packages = forSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          muonswan = pkgs.rustPlatform.buildRustPackage {
            pname = "muonswan";
            version = "0.1.0";
            src = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./contrib/muonswan.service
                ./muonswan
                ./muonswan-proto
              ];
            };
            cargoLock = {
              lockFile = ./Cargo.lock;
              outputHashes."kernel-rust-protocol-0.1.0" = kernel-rust.narHash;
            };
            cargoBuildFlags = [
              "-p"
              "muonswan"
            ];
            postInstall = ''
              install -Dm644 contrib/muonswan.service "$out/lib/systemd/system/muonswan.service"
              substituteInPlace "$out/lib/systemd/system/muonswan.service" \
                --replace-fail 'ExecStart=muonswan ' "ExecStart=$out/bin/muonswan "
            '';
            meta = {
              description = "Userspace IPsec backend for strongSwan kernel-rust";
              license = pkgs.lib.licenses.gpl2Plus;
              mainProgram = "muonswan";
            };
          };
        in
        {
          inherit muonswan;
          inherit (kernel-rust.packages.${system}) strongswan kernel-rust-plugin;
          default = muonswan;
        }
      );

      devShells = forSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
        in
        {
          default = pkgs.mkShell {
            packages = [ (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml) ];
          };
        }
      );
    };
}
