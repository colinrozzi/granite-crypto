{
  description = "granite-crypto: the audited RustCrypto and dalek crates as a Pack component (README.md)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
    rust-overlay = { url = "github:oxalica/rust-overlay"; inputs.nixpkgs.follows = "nixpkgs"; };
  };

  outputs = { self, nixpkgs, crane, rust-overlay, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; overlays = [ rust-overlay.overlays.default ]; };
      craneLib = (crane.mkLib pkgs).overrideToolchain
        (p: p.rust-bin.stable.latest.default.override { targets = [ "wasm32-unknown-unknown" ]; });
      # the cargo sources only (no .github), so the wasm's store path changes only with its code
      src = pkgs.lib.cleanSourceWith {
        src = craneLib.cleanCargoSource ./.;
        filter = path: type: baseNameOf path != ".github";
      };
      # the component: what a release publishes, and what wisp pins by sha256. Anyone can
      # rebuild the same bytes: nix build github:colinrozzi/granite-crypto/vX.Y.Z
      component = craneLib.buildPackage {
        inherit src;
        strictDeps = true;
        doCheck = false;
        CARGO_BUILD_TARGET = "wasm32-unknown-unknown";
        installPhaseCommand = ''
          mkdir -p $out
          cp target/wasm32-unknown-unknown/release/granite_crypto.wasm $out/
          (cd $out && sha256sum granite_crypto.wasm > granite_crypto.wasm.sha256)
        '';
      };
    in
    {
      packages.${system} = {
        inherit component;
        default = component;
      };

      # the official vectors (tests/vectors.rs), on the host
      checks.${system}.default = craneLib.cargoTest {
        inherit src;
        strictDeps = true;
        cargoArtifacts = craneLib.buildDepsOnly { inherit src; strictDeps = true; };
      };
    };
}
