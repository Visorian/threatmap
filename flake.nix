{
  description = "threatmap: code and operations context engine";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { nixpkgs, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
    in {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [ cargo rustc clippy rustfmt rust-analyzer llama-cpp-vulkan ];
        };
        # For CI: the same cargo, rustc, clippy and rustfmt, and a JSON Schema validator for tests.
        ci = pkgs.mkShell {
          packages = with pkgs; [ cargo rustc clippy rustfmt ];
          JSON_SCHEMA_PYTHON = "${pkgs.python3.withPackages (p: [ p.jsonschema ])}/bin/python3";
        };
      });
    };
}
