# rdp-pubkey's client side, for Linux: `librdppk_sspi.so`, the SSPI module FreeRDP loads for NLA
# with an SSH key (`/sspi-module:<out>/lib/librdppk_sspi.so`), and the scripts in client/. Built
# as an out-of-tree repkgs package:
#   nix-build <repkgs> -A rdp-pubkey-client --arg packages '{ rdp-pubkey-client = <this directory>; }'
{ package }:
package {
  name = "rdp-pubkey-client";
  version = "0.1.0";
  source = ../../.;
  platforms.os = [ "linux" ];
  uses = [ "cargo" ];
  # the module alone: the workspace's other members are Windows' (they build to nothing here)
  cargo.flags = [
    "-p"
    "rdppk-sspi"
  ];
  # cargo's install takes executables only: the module is a cdylib
  phases.after."cargo.install" = [
    {
      name = "module-and-scripts";
      run = ''
        mkdir $"($c.out)/lib" $"($c.out)/bin"
        cp $"($env.CARGO_TARGET_DIR)/($env.CARGO_BUILD_TARGET)/release/librdppk_sspi.so" $"($c.out)/lib/"
        cp $"($c.src)/client/rdp-pubkey-token" $"($c.src)/client/rdp-pubkey-connect" $"($c.out)/bin/"
      '';
    }
  ];
  tests.version = false;
}
