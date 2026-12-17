/* rdppk-ap.dll: an LSA security package (SSP/AP) named "rdppk", loaded into LSASS. As an
 * authentication package it logs on a local account given an rdp-pubkey token (an SSH signature,
 * checked by check.c) instead of a password: it makes the logon session and describes the token,
 * which LSA then creates with the account's privileges and logon rights from policy.
 *
 * Only LogonUserEx2 is real for now. The security-context entry points (what CredSSP would
 * negotiate through Negotiate/NEGOEX, for NLA) are stubs; they are the planned second way in to
 * the same check. */
#define UNICODE
#define _UNICODE
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <ntsecapi.h>
#include <ntsecpkg.h>
#include <lm.h>
#include <sddl.h>

#include <string.h>

#include "check.h"
#include "pack.h"

static PLSA_SECPKG_FUNCTION_TABLE lsa;
static ULONG package_id;

/* ---- helpers ---- */

/* a string in the submitted buffer: Buffer is an offset from its start (a credential provider's
 * serialization) or a pointer in the client's copy (based at client_base) */
static void *submitted(const void *buf, const void *client_base, ULONG size, const void *ptr,
                       USHORT len) {
  ULONG_PTR off = (ULONG_PTR)ptr;
  if (off > size) off = (ULONG_PTR)ptr - (ULONG_PTR)client_base;
  if (off > size || len > size - off) return NULL;
  return (char *)buf + off;
}

static PUNICODE_STRING lsa_ustring(const wchar_t *s) {
  USHORT n = (USHORT)(wcslen(s) * 2);
  PUNICODE_STRING u = lsa->AllocateLsaHeap(sizeof *u + n + 2);
  if (!u) return NULL;
  u->Buffer = (PWSTR)(u + 1);
  memcpy(u->Buffer, s, n + 2);
  u->Length = n;
  u->MaximumLength = n + 2;
  return u;
}

#define MAX_GROUPS 64

/* the SIDs of the user and their local groups, and the well-known ones a local interactive logon
 * has */
typedef struct {
  BYTE user[SECURITY_MAX_SID_SIZE];
  BYTE primary[SECURITY_MAX_SID_SIZE];
  BYTE groups[MAX_GROUPS][SECURITY_MAX_SID_SIZE];
  DWORD ngroups;
} sids;

static int lookup(const wchar_t *name, PSID sid) {
  DWORD sl = SECURITY_MAX_SID_SIZE, dl = 256;
  wchar_t dom[256];
  SID_NAME_USE use;
  return LookupAccountNameW(NULL, name, sid, &sl, dom, &dl, &use) ? 0 : -1;
}

static void add_well_known(sids *s, WELL_KNOWN_SID_TYPE t) {
  DWORD n = SECURITY_MAX_SID_SIZE;
  if (s->ngroups < MAX_GROUPS && CreateWellKnownSid(t, NULL, s->groups[s->ngroups], &n))
    s->ngroups++;
}

static int user_sids(const wchar_t *computer, const wchar_t *user, SECURITY_LOGON_TYPE type,
                     sids *s) {
  wchar_t qualified[512];
  wcscpy_s(qualified, 512, computer);
  wcscat_s(qualified, 512, L"\\");
  wcscat_s(qualified, 512, user);
  if (lookup(qualified, s->user)) return -1;
  /* primary group: the machine's None (RID 513), next to the user's own RID */
  CopySid(SECURITY_MAX_SID_SIZE, s->primary, s->user);
  *GetSidSubAuthority(s->primary, *GetSidSubAuthorityCount(s->primary) - 1) =
      DOMAIN_GROUP_RID_USERS;
  s->ngroups = 0;
  CopySid(SECURITY_MAX_SID_SIZE, s->groups[s->ngroups++], s->primary);

  LOCALGROUP_USERS_INFO_0 *lg = NULL;
  DWORD n = 0, total = 0;
  if (NetUserGetLocalGroups(NULL, user, 0, LG_INCLUDE_INDIRECT, (LPBYTE *)&lg,
                            MAX_PREFERRED_LENGTH, &n, &total) == NERR_Success) {
    int admin = 0;
    for (DWORD i = 0; i < n && s->ngroups < MAX_GROUPS; i++)
      if (!lookup(lg[i].lgrui0_name, s->groups[s->ngroups])) {
        if (IsWellKnownSid(s->groups[s->ngroups], WinBuiltinAdministratorsSid)) admin = 1;
        s->ngroups++;
      }
    NetApiBufferFree(lg);
    add_well_known(s, WinLocalAccountSid);
    if (admin) add_well_known(s, WinLocalAccountAndAdministratorSid);
  }
  add_well_known(s, WinWorldSid);
  add_well_known(s, WinAuthenticatedUserSid);
  add_well_known(s, WinThisOrganizationSid);
  if (type == Interactive || type == RemoteInteractive || type == CachedInteractive ||
      type == Unlock)
    add_well_known(s, WinInteractiveSid);
  if (type == RemoteInteractive) add_well_known(s, WinRemoteLogonIdSid);
  if (type == Network) add_well_known(s, WinNetworkSid);
  return 0;
}

/* LSA_TOKEN_INFORMATION_V2: one allocation, which LSA frees */
static PLSA_TOKEN_INFORMATION_V2 token_info(const sids *s) {
  size_t size = sizeof(LSA_TOKEN_INFORMATION_V2) + sizeof(TOKEN_GROUPS) +
                s->ngroups * sizeof(SID_AND_ATTRIBUTES) + (2 + s->ngroups) * SECURITY_MAX_SID_SIZE;
  BYTE *b = lsa->AllocateLsaHeap((ULONG)size);
  if (!b) return NULL;
  memset(b, 0, size);
  PLSA_TOKEN_INFORMATION_V2 t = (PLSA_TOKEN_INFORMATION_V2)b;
  TOKEN_GROUPS *g = (TOKEN_GROUPS *)(t + 1);
  BYTE *sp = (BYTE *)&g->Groups[s->ngroups ? s->ngroups : 1];
#define PUTSID(dst, src)                         \
  do {                                           \
    DWORD l_ = GetLengthSid((PSID)(src));        \
    CopySid(l_, sp, (PSID)(src));                \
    (dst) = sp;                                  \
    sp += (l_ + 7) & ~7u;                        \
  } while (0)
  t->ExpirationTime.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
  PUTSID(t->User.User.Sid, s->user);
  PUTSID(t->PrimaryGroup.PrimaryGroup, s->primary);
  g->GroupCount = s->ngroups;
  for (DWORD i = 0; i < s->ngroups; i++) {
    PUTSID(g->Groups[i].Sid, s->groups[i]);
    g->Groups[i].Attributes = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
  }
#undef PUTSID
  t->Groups = g;
  /* privileges: LSA adds the account's from policy. Owner and DACL: the defaults */
  return t;
}

/* what Winlogon expects back from an interactive logon: MSV1_0's profile, no password expiry */
static NTSTATUS profile(PLSA_CLIENT_REQUEST req, PVOID *out, PULONG out_len) {
  MSV1_0_INTERACTIVE_PROFILE p;
  memset(&p, 0, sizeof p);
  p.MessageType = MsV1_0InteractiveProfile;
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  p.LogonTime.LowPart = now.dwLowDateTime;
  p.LogonTime.HighPart = (LONG)now.dwHighDateTime;
  p.PasswordLastSet = p.LogonTime;
  p.LogoffTime.QuadPart = p.KickOffTime.QuadPart = p.PasswordMustChange.QuadPart =
      0x7FFFFFFFFFFFFFFFLL;
  PVOID client;
  NTSTATUS st = lsa->AllocateClientBuffer(req, sizeof p, &client);
  if (st) return st;
  st = lsa->CopyToClientBuffer(req, sizeof p, client, &p);
  if (st) {
    lsa->FreeClientBuffer(req, client);
    return st;
  }
  *out = client;
  *out_len = sizeof p;
  return STATUS_SUCCESS;
}

/* ---- the authentication package ---- */

static NTSTATUS NTAPI logon_user_ex2(PLSA_CLIENT_REQUEST req, SECURITY_LOGON_TYPE type,
                                     PVOID buf, PVOID client_base, ULONG size, PVOID *profile_buf,
                                     PULONG profile_len, PLUID logon_id, PNTSTATUS sub,
                                     PLSA_TOKEN_INFORMATION_TYPE info_type, PVOID *info,
                                     PUNICODE_STRING *account, PUNICODE_STRING *authority,
                                     PUNICODE_STRING *machine, PSECPKG_PRIMARY_CRED primary,
                                     PSECPKG_SUPPLEMENTAL_CRED_ARRAY *supplemental) {
  static sids s;
  *sub = STATUS_SUCCESS;
  *profile_buf = NULL;
  *profile_len = 0;
  *info = NULL;
  *account = *authority = NULL;
  if (machine) *machine = NULL;
  if (supplemental) *supplemental = NULL;

  RDPPK_LOGON *l = buf;
  if (size < sizeof *l || l->MessageType != RDPPK_LOGON_TOKEN) return STATUS_INVALID_PARAMETER;
  const wchar_t *un = submitted(buf, client_base, size, l->UserName.Buffer, l->UserName.Length);
  const char *tok = submitted(buf, client_base, size, l->Token.Buffer, l->Token.Length);
  if (!un || !tok || l->UserName.Length == 0 || l->UserName.Length > 2 * 255)
    return STATUS_INVALID_PARAMETER;
  wchar_t user[256];
  memcpy(user, un, l->UserName.Length);
  user[l->UserName.Length / 2] = 0;

  wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1];
  DWORD cl = MAX_COMPUTERNAME_LENGTH + 1;
  GetComputerNameW(computer, &cl);

  /* the account: local, enabled, not locked out; its name as SAM spells it */
  USER_INFO_1 *ui = NULL;
  if (NetUserGetInfo(NULL, user, 1, (LPBYTE *)&ui) != NERR_Success) {
    rdppk_log("%ls: no such local account", user);
    return STATUS_LOGON_FAILURE;
  }
  wcscpy_s(user, 256, ui->usri1_name);
  DWORD flags = ui->usri1_flags;
  NetApiBufferFree(ui);
  if (flags & UF_ACCOUNTDISABLE) {
    *sub = STATUS_ACCOUNT_DISABLED;
    return STATUS_ACCOUNT_RESTRICTION;
  }
  if (flags & UF_LOCKOUT) return STATUS_ACCOUNT_LOCKED_OUT;

  if (rdppk_check(user, tok, l->Token.Length)) {
    *sub = STATUS_WRONG_PASSWORD;
    return STATUS_LOGON_FAILURE;
  }

  if (user_sids(computer, user, type, &s)) {
    rdppk_log("%ls: cannot find the account's SIDs (%lu)", user, GetLastError());
    return STATUS_NO_SUCH_USER;
  }
  PLSA_TOKEN_INFORMATION_V2 t = token_info(&s);
  if (!t) return STATUS_NO_MEMORY;

  if (!AllocateLocallyUniqueId(logon_id)) {
    lsa->FreeLsaHeap(t);
    return STATUS_NO_MEMORY;
  }
  NTSTATUS st = lsa->CreateLogonSession(logon_id);
  if (st) {
    lsa->FreeLsaHeap(t);
    return st;
  }
  if ((st = profile(req, profile_buf, profile_len))) {
    lsa->DeleteLogonSession(logon_id);
    lsa->FreeLsaHeap(t);
    return st;
  }
  *info_type = LsaTokenInformationV2;
  *info = t;
  *account = lsa_ustring(user);
  *authority = lsa_ustring(computer);
  if (machine) *machine = lsa_ustring(computer);
  if (primary) {
    memset(primary, 0, sizeof *primary);
    primary->LogonId = *logon_id;
  }
  rdppk_log("%ls: logged on (type %d)", user, (int)type);
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI initialize_package(ULONG id, PLSA_DISPATCH_TABLE dispatch, PLSA_STRING db,
                                         PLSA_STRING conf, PLSA_STRING *name) {
  (void)db;
  (void)conf;
  package_id = id;
  PLSA_STRING n = dispatch->AllocateLsaHeap(sizeof *n + sizeof RDPPK_PACKAGE_NAME);
  if (!n) return STATUS_NO_MEMORY;
  n->Buffer = (PCHAR)(n + 1);
  memcpy(n->Buffer, RDPPK_PACKAGE_NAME, sizeof RDPPK_PACKAGE_NAME);
  n->Length = sizeof RDPPK_PACKAGE_NAME - 1;
  n->MaximumLength = sizeof RDPPK_PACKAGE_NAME;
  *name = n;
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI call_package(PLSA_CLIENT_REQUEST req, PVOID in, PVOID client_base,
                                   ULONG in_len, PVOID *out, PULONG out_len, PNTSTATUS status) {
  (void)req;
  (void)in;
  (void)client_base;
  (void)in_len;
  *out = NULL;
  *out_len = 0;
  *status = STATUS_NOT_IMPLEMENTED;
  return STATUS_NOT_IMPLEMENTED;
}

static void NTAPI logoff_user(PLUID logon_id) { (void)logon_id; }

/* ---- the security package ---- */

static NTSTATUS NTAPI sp_initialize(ULONG_PTR id, PSECPKG_PARAMETERS params,
                                    PLSA_SECPKG_FUNCTION_TABLE table) {
  (void)params;
  package_id = (ULONG)id;
  lsa = table;
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI sp_shutdown(void) { return STATUS_SUCCESS; }

static NTSTATUS NTAPI sp_get_info(PSecPkgInfoW info) {
  info->fCapabilities = SECPKG_FLAG_LOGON;
  info->wVersion = 1;
  info->wRPCID = SECPKG_ID_NONE;
  info->cbMaxToken = 4096;
  info->Name = (SEC_WCHAR *)RDPPK_PACKAGE_NAME_W;
  info->Comment = (SEC_WCHAR *)L"SSH public key logon";
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI sp_accept_credentials(SECURITY_LOGON_TYPE type, PUNICODE_STRING account,
                                            PSECPKG_PRIMARY_CRED primary,
                                            PSECPKG_SUPPLEMENTAL_CRED supplemental) {
  (void)type;
  (void)account;
  (void)primary;
  (void)supplemental;
  return STATUS_SUCCESS;
}

/* every security-context entry point, until the CredSSP path exists. On x64 there is one calling
 * convention, so one stub serves the different signatures */
static NTSTATUS NTAPI unsupported(void) { return SEC_E_UNSUPPORTED_FUNCTION; }
#define STUB(field) table.field = (void *)unsupported

static SECPKG_FUNCTION_TABLE table;

__declspec(dllexport) NTSTATUS NTAPI SpLsaModeInitialize(ULONG lsa_version, PULONG version,
                                                          PSECPKG_FUNCTION_TABLE *tables,
                                                          PULONG count) {
  (void)lsa_version;
  table.InitializePackage = initialize_package;
  table.LogonUserEx2 = logon_user_ex2;
  table.CallPackage = call_package;
  table.CallPackageUntrusted = call_package;
  table.CallPackagePassthrough = call_package;
  table.LogonTerminated = logoff_user;
  table.Initialize = sp_initialize;
  table.Shutdown = sp_shutdown;
  table.GetInfo = sp_get_info;
  table.AcceptCredentials = sp_accept_credentials;
  STUB(AcquireCredentialsHandle);
  STUB(QueryCredentialsAttributes);
  STUB(FreeCredentialsHandle);
  STUB(SaveCredentials);
  STUB(GetCredentials);
  STUB(DeleteCredentials);
  STUB(InitLsaModeContext);
  STUB(AcceptLsaModeContext);
  STUB(DeleteContext);
  STUB(ApplyControlToken);
  STUB(GetUserInfo);
  STUB(GetExtendedInformation);
  STUB(QueryContextAttributes);
  STUB(SetExtendedInformation);
  STUB(SetContextAttributes);
  STUB(SetCredentialsAttributes);
  *version = SECPKG_INTERFACE_VERSION;
  *tables = &table;
  *count = 1;
  return STATUS_SUCCESS;
}
