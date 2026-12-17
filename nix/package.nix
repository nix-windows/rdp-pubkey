# rdp-pubkey's Windows side: the MSV1_0 subauthentication DLL LSASS loads, the credential
# provider LogonUI loads, and a test program. Built as an out-of-tree repkgs package:
#   nix-build <repkgs> -A rdp-pubkey --arg packages '{ rdp-pubkey = <this directory>; }'
{
  package,
  pkgs,
  buildPkgs,
}:
package {
  name = "rdp-pubkey";
  version = "0.1";
  source = ../.;
  platforms.libc = [ "msvc" ];
  uses = [ "cmake" ];
  cmake.tool = buildPkgs.cmake-bootstrap;
  dependencies = [ pkgs.libressl ];
  tests.run = false;
  tests.version = false;
}
