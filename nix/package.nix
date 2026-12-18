# rdp-pubkey's Windows side: the security package LSASS loads (rdppk-ap.dll), the credential
# provider LogonUI loads (rdppk-cp.dll) and a test program, from the cargo workspace. Built as
# an out-of-tree repkgs package, natively on Windows:
#   nix-build <repkgs> -A rdp-pubkey --arg packages '{ rdp-pubkey = <this directory>; }'
{ package }:
package {
  name = "rdp-pubkey";
  version = "0.1.0";
  source = ../.;
  platforms.os = [ "windows" ];
  uses = [ "cargo" ];
  # what the package takes from cargo-dyndrv's per-crate derivations (repkgs `cargo.dyndrv`):
  # the DLLs by their library names, and the test program
  cargo.units = [
    "rdppk_ap"
    "rdppk_cp"
    "rdppk_sspi"
    "rdppk-lsatest"
  ];
  # LSASS and LogonUI load the DLLs by these names; cargo names a cdylib after its crate
  phases.after."cargo.install" = [
    {
      name = "dll-names";
      run = ''
        for n in [ap cp] {
          mv $"($c.out)/bin/rdppk_($n).dll" $"($c.out)/bin/rdppk-($n).dll"
        }
      '';
    }
  ];
  tests.version = false;
}
