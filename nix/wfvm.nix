# rdp-pubkey for a WFVM machine (github:obsidiansystems/wfvm, branch `repkgs`, with list-valued
# registry values): a fragment of a `wfvm.system` description, to merge into one's own.
#
#   wfvmFragment = import <rdp-pubkey>/nix/wfvm.nix {
#     rdp-pubkey = <the rdp-pubkey package, built for Windows>;
#     users.alice = "ssh-ed25519 AAAA... alice@laptop\n";
#   };
#
# It takes effect after a reboot (LSASS loads security packages at boot), which activation does
# not do. What it declares:
#
# - LSA protection off (`RunAsPPL`): LSASS loads only Microsoft-signed packages with it on;
# - `rdppk-ap.dll` as a security package, by its store path. `Security Packages` is declared
#   whole: on Windows Server 2025 it is empty by default; a machine with packages of its own lists
#   them in `extraSecurityPackages`;
# - Restricted Admin allowed (`DisableRestrictedAdmin` = 0; `restrictedAdmin = false` leaves it
#   alone): an administrator's session is then logged on from the NLA logon itself;
# - the credential provider and its filter (`rdppk-cp.dll`), for the token in the delegated
#   password;
# - RDP with Network Level Authentication required, our SSPI path (`nla = false` turns it off,
#   for clients without `librdppk_sspi.so`; then anyone who reaches the port gets a logon screen);
# - each user's authorized keys, in `C:\ProgramData\rdp-pubkey\authorized_keys\<user>`
#   (`rdppk-ap` takes these only as SYSTEM's or the administrators', which activation's are).
{
  rdp-pubkey,
  users ? { },
  nla ? true,
  restrictedAdmin ? true,
  extraSecurityPackages ? [ ],
}:
let
  bin = "${rdp-pubkey}\\bin";
  provider = "{26a0083d-045e-4b56-88b5-cf7300ce35af}";
  filter = "{0726893a-6567-4ded-8201-0ad454309f0c}";
  auth = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication";
  clsid = id: name: {
    "HKLM:\\SOFTWARE\\Classes\\CLSID\\${id}"."(default)" = name;
    "HKLM:\\SOFTWARE\\Classes\\CLSID\\${id}\\InprocServer32" = {
      "(default)" = "${bin}\\rdppk-cp.dll";
      ThreadingModel = "Apartment";
    };
  };
in
{
  registry = {
    "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa" = {
      RunAsPPL = 0;
    }
    // (if restrictedAdmin then { DisableRestrictedAdmin = 0; } else { })
    // {
      "Security Packages" = extraSecurityPackages ++ [ "${bin}\\rdppk-ap.dll" ];
    };
    "${auth}\\Credential Providers\\${provider}"."(default)" = "rdp-pubkey";
    "${auth}\\Credential Provider Filters\\${filter}"."(default)" = "rdp-pubkey filter";
    "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" = {
      UserAuthentication = if nla then 1 else 0;
      fPromptForPassword = 0;
    };
    "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server".fDenyTSConnections = 0;
  }
  // clsid provider "rdp-pubkey"
  // clsid filter "rdp-pubkey filter";

  files = builtins.listToAttrs (
    map (user: {
      name = "C:\\ProgramData\\rdp-pubkey\\authorized_keys\\${user}";
      value.text = users.${user};
    }) (builtins.attrNames users)
  );
}
