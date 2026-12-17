/* rdppk-lsatest <user> <token> [<logon type> [rel]]: submits an rdp-pubkey logon to MSV1_0 as
 * MSV1_0_SUBAUTH_LOGON, the way the credential provider has Winlogon do, and prints the result
 * and the token's user and groups. Run as SYSTEM (LsaRegisterLogonProcess needs SeTcbPrivilege).
 * Logon type: 2 interactive, 3 network, 10 remote interactive (the default). "rel" packs the
 * strings as offsets from the buffer's start, as a credential provider's serialization does. */
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#define SECURITY_WIN32
#include <ntsecapi.h>
#include <sddl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pack.h"

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: %s <user> <token> [<logon type> [rel]]\n", argv[0]);
    return 2;
  }
  wchar_t user[256], domain[MAX_COMPUTERNAME_LENGTH + 1];
  MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, user, 256);
  DWORD dl = MAX_COMPUTERNAME_LENGTH + 1;
  GetComputerNameW(domain, &dl);
  SECURITY_LOGON_TYPE type = argc > 3 ? (SECURITY_LOGON_TYPE)atoi(argv[3]) : RemoteInteractive;
  int rel = argc > 4 && strcmp(argv[4], "rel") == 0;

  HANDLE lsa;
  LSA_STRING proc = {15, 16, "rdp-pubkey-test"};
  LSA_OPERATIONAL_MODE mode;
  NTSTATUS st = LsaRegisterLogonProcess(&proc, &lsa, &mode);
  if (st) return printf("LsaRegisterLogonProcess: 0x%08lx\n", st), 1;
  ULONG pkg;
  LSA_STRING pname = {(USHORT)strlen(MSV1_0_PACKAGE_NAME), (USHORT)(strlen(MSV1_0_PACKAGE_NAME) + 1),
                      MSV1_0_PACKAGE_NAME};
  st = LsaLookupAuthenticationPackage(lsa, &pname, &pkg);
  if (st) return printf("LsaLookupAuthenticationPackage: 0x%08lx\n", st), 1;

  ULONG len;
  void *buf = rdppk_pack_subauth(domain, user, argv[2], strlen(argv[2]), rel, &len, malloc);

  TOKEN_SOURCE src = {"rdppk", {0, 0}};
  AllocateLocallyUniqueId(&src.SourceIdentifier);
  LSA_STRING origin = {5, 6, "rdppk"};
  void *profile = NULL;
  ULONG plen = 0;
  LUID logon;
  HANDLE token = NULL;
  QUOTA_LIMITS quotas;
  NTSTATUS sub = 0;
  st = LsaLogonUser(lsa, &origin, type, pkg, buf, len, NULL, &src, &profile, &plen, &logon,
                    &token, &quotas, &sub);
  printf("LsaLogonUser(type %d, %s): 0x%08lx, substatus 0x%08lx\n", (int)type,
         rel ? "offsets" : "pointers", st, sub);
  if (st) return 1;

  char tb[4096];
  DWORD n;
  if (GetTokenInformation(token, TokenUser, tb, sizeof tb, &n)) {
    LPSTR s;
    ConvertSidToStringSidA(((TOKEN_USER *)tb)->User.Sid, &s);
    printf("user %s\n", s);
  }
  if (GetTokenInformation(token, TokenGroups, tb, sizeof tb, &n)) {
    TOKEN_GROUPS *g = (TOKEN_GROUPS *)tb;
    for (DWORD i = 0; i < g->GroupCount; i++) {
      char nm[256], dm[256];
      DWORD a = 256, b = 256;
      SID_NAME_USE use;
      LPSTR s;
      ConvertSidToStringSidA(g->Groups[i].Sid, &s);
      if (!LookupAccountSidA(NULL, g->Groups[i].Sid, nm, &a, dm, &b, &use)) strcpy(nm, "?");
      printf("group %s %s\n", s, nm);
    }
  }
  return 0;
}
