/* rdppk-negoex.dll: a go/no-go probe, not the real thing. A stub security package that declares
 * itself a NEGOEX mechanism (SECPKG_FLAG_NEGOTIABLE2, an auth-scheme GUID through
 * SecpkgNego2Info, QueryMetaData/ExchangeMetaData), logging every call LSA makes into it, with a
 * one-message "protocol" (the client sends "rdppk-hello", the server accepts it). The question
 * it answers: does Windows' Negotiate offer and select a third-party NEGOEX mechanism? */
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

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define NAME L"rdppk-negoex"
#define HELLO "rdppk-hello"

/* {5d6e3f0a-8b1c-4e7a-9f2d-0c1b2a3d4e5f}, ours */
static const UCHAR auth_scheme[16] = {0x0a, 0x3f, 0x6e, 0x5d, 0x1c, 0x8b, 0x7a, 0x4e,
                                      0x9f, 0x2d, 0x0c, 0x1b, 0x2a, 0x3d, 0x4e, 0x5f};

static PLSA_SECPKG_FUNCTION_TABLE lsa;

static void logline(const char *fmt, ...) {
  char line[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(line, sizeof line - 2, fmt, ap);
  va_end(ap);
  if (n < 0 || n > (int)sizeof line - 3) n = (int)sizeof line - 3;
  line[n++] = '\r';
  line[n++] = '\n';
  HANDLE h = CreateFileW(L"C:\\ProgramData\\rdp-pubkey\\negoex.log", FILE_APPEND_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
  if (h == INVALID_HANDLE_VALUE) return;
  DWORD w;
  WriteFile(h, line, (DWORD)n, &w, NULL);
  CloseHandle(h);
}

static NTSTATUS NTAPI initialize(ULONG_PTR id, PSECPKG_PARAMETERS p, PLSA_SECPKG_FUNCTION_TABLE t) {
  (void)p;
  lsa = t;
  logline("Initialize: package id %lu", (ULONG)id);
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI shutdown_(void) { return STATUS_SUCCESS; }

static NTSTATUS NTAPI get_info(PSecPkgInfoW info) {
  info->fCapabilities = SECPKG_FLAG_NEGOTIABLE2 | SECPKG_FLAG_NEGOTIABLE | SECPKG_FLAG_CONNECTION |
                        SECPKG_FLAG_ACCEPT_WIN32_NAME;
  info->wVersion = 1;
  info->wRPCID = SECPKG_ID_NONE;
  info->cbMaxToken = 1024;
  info->Name = (SEC_WCHAR *)NAME;
  info->Comment = (SEC_WCHAR *)L"rdp-pubkey NEGOEX probe";
  logline("GetInfo");
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI get_extended_information(SECPKG_EXTENDED_INFORMATION_CLASS c,
                                               PSECPKG_EXTENDED_INFORMATION *out) {
  logline("GetExtendedInformation: class %d", (int)c);
  if (c != SecpkgNego2Info) return SEC_E_UNSUPPORTED_FUNCTION;
  PSECPKG_EXTENDED_INFORMATION i = lsa->AllocateLsaHeap(sizeof *i);
  if (!i) return STATUS_NO_MEMORY;
  memset(i, 0, sizeof *i);
  i->Class = SecpkgNego2Info;
  memcpy(i->Info.Nego2Info.AuthScheme, auth_scheme, 16);
  i->Info.Nego2Info.PackageFlags = 0;
  *out = i;
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI acquire_credentials_handle(PUNICODE_STRING principal, ULONG use, PLUID luid,
                                                 PVOID auth, PVOID gk, PVOID gka,
                                                 PLSA_SEC_HANDLE cred, PTimeStamp exp) {
  (void)principal;
  (void)luid;
  (void)auth;
  (void)gk;
  (void)gka;
  logline("AcquireCredentialsHandle: use %lu", use);
  *cred = (LSA_SEC_HANDLE)(use & SECPKG_CRED_OUTBOUND ? 0x1001 : 0x1002);
  exp->QuadPart = 0x7FFFFFFFFFFFFFFFLL;
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI free_credentials_handle(LSA_SEC_HANDLE h) {
  logline("FreeCredentialsHandle %p", (void *)h);
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI query_meta_data(LSA_SEC_HANDLE cred, PUNICODE_STRING target, ULONG req,
                                      PULONG len, PUCHAR *data, PLSA_SEC_HANDLE ctx) {
  (void)target;
  logline("QueryMetaData: cred %p req 0x%lx ctx %p", (void *)cred, req, (void *)*ctx);
  static const char md[] = "rdppk-metadata";
  PUCHAR b = lsa->AllocateLsaHeap(sizeof md - 1);
  if (!b) return STATUS_NO_MEMORY;
  memcpy(b, md, sizeof md - 1);
  *data = b;
  *len = sizeof md - 1;
  /* no context yet: InitLsaModeContext makes it */
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI exchange_meta_data(LSA_SEC_HANDLE cred, PUNICODE_STRING target, ULONG req,
                                         ULONG len, PUCHAR data, PLSA_SEC_HANDLE ctx) {
  (void)target;
  (void)data;
  logline("ExchangeMetaData: cred %p req 0x%lx len %lu ctx %p", (void *)cred, req, len,
          (void *)*ctx);
  /* no context yet: AcceptLsaModeContext makes it */
  return STATUS_SUCCESS;
}

static PSecBuffer token_buffer(PSecBufferDesc d) {
  if (!d) return NULL;
  for (ULONG i = 0; i < d->cBuffers; i++)
    if ((d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_TOKEN) return &d->pBuffers[i];
  return NULL;
}

static NTSTATUS NTAPI init_context(LSA_SEC_HANDLE cred, LSA_SEC_HANDLE ctx, PUNICODE_STRING target,
                                   ULONG req, ULONG rep, PSecBufferDesc in, PLSA_SEC_HANDLE newctx,
                                   PSecBufferDesc out, PULONG attrs, PTimeStamp exp,
                                   PBOOLEAN mapped, PSecBuffer ctxdata) {
  (void)target;
  (void)rep;
  (void)in;
  (void)ctxdata;
  PSecBuffer o = token_buffer(out);
  logline("InitLsaModeContext: cred %p ctx %p req 0x%lx out %lu bytes", (void *)cred, (void *)ctx,
          req, o ? o->cbBuffer : 0);
  *mapped = FALSE;
  exp->QuadPart = 0x7FFFFFFFFFFFFFFFLL;
  *newctx = ctx ? ctx : 0x3001;
  *attrs = 0;
  if (!o) return SEC_E_INVALID_TOKEN;
  if (req & ISC_REQ_ALLOCATE_MEMORY || o->cbBuffer < sizeof HELLO - 1) {
    o->pvBuffer = lsa->AllocateLsaHeap(sizeof HELLO - 1);
    if (!o->pvBuffer) return STATUS_NO_MEMORY;
    *attrs |= ISC_RET_ALLOCATED_MEMORY;
  }
  memcpy(o->pvBuffer, HELLO, sizeof HELLO - 1);
  o->cbBuffer = sizeof HELLO - 1;
  return SEC_E_OK;
}

static NTSTATUS NTAPI accept_context(LSA_SEC_HANDLE cred, LSA_SEC_HANDLE ctx, PSecBufferDesc in,
                                     ULONG req, ULONG rep, PLSA_SEC_HANDLE newctx,
                                     PSecBufferDesc out, PULONG attrs, PTimeStamp exp,
                                     PBOOLEAN mapped, PSecBuffer ctxdata) {
  (void)rep;
  (void)ctxdata;
  PSecBuffer i = token_buffer(in), o = token_buffer(out);
  char seen[32] = {0};
  if (i && i->pvBuffer) memcpy(seen, i->pvBuffer, i->cbBuffer < 31 ? i->cbBuffer : 31);
  logline("AcceptLsaModeContext: cred %p ctx %p req 0x%lx in %lu bytes \"%s\"", (void *)cred,
          (void *)ctx, req, i ? i->cbBuffer : 0, seen);
  *mapped = FALSE;
  exp->QuadPart = 0x7FFFFFFFFFFFFFFFLL;
  *newctx = ctx ? ctx : 0x4001;
  *attrs = 0;
  if (o) o->cbBuffer = 0;
  return strcmp(seen, HELLO) == 0 ? SEC_E_OK : SEC_E_LOGON_DENIED;
}

static NTSTATUS NTAPI delete_context(LSA_SEC_HANDLE ctx) {
  logline("DeleteContext %p", (void *)ctx);
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI set_context_attributes(LSA_SEC_HANDLE ctx, ULONG attr, PVOID buf, ULONG len) {
  (void)buf;
  logline("SetContextAttributes %p attr %lu (%lu bytes)", (void *)ctx, attr, len);
  return STATUS_SUCCESS;
}

static NTSTATUS NTAPI query_context_attributes(LSA_SEC_HANDLE ctx, ULONG attr, PVOID buf) {
  logline("QueryContextAttributes %p attr %lu", (void *)ctx, attr);
  /* 24: SECPKG_ATTR_PROMPTING_NEEDED (a ULONG, no) */
  if (attr == 24) {
    *(ULONG *)buf = 0;
    return STATUS_SUCCESS;
  }
  if (attr != SECPKG_ATTR_NEGO_KEYS) return SEC_E_UNSUPPORTED_FUNCTION;
  /* a fixed key, for the probe: NEGOEX checksums its messages with it (RFC 3961,
   * aes128-cts-hmac-sha1-96) */
  static const UCHAR key[16] = "rdppk-probe-key!";
  SecPkgContext_NegoKeys *k = buf;
  k->KeyType = k->VerifyKeyType = 17;
  k->KeyLength = k->VerifyKeyLength = 16;
  k->KeyValue = lsa->AllocateLsaHeap(16);
  k->VerifyKeyValue = lsa->AllocateLsaHeap(16);
  if (!k->KeyValue || !k->VerifyKeyValue) return STATUS_NO_MEMORY;
  memcpy(k->KeyValue, key, 16);
  memcpy(k->VerifyKeyValue, key, 16);
  return STATUS_SUCCESS;
}

#define STUB(field) table.field = (void *)unsupported_##field
#define UNSUPPORTED(field)                         \
  static NTSTATUS NTAPI unsupported_##field(void) { \
    logline("unsupported: " #field);              \
    return SEC_E_UNSUPPORTED_FUNCTION;             \
  }
UNSUPPORTED(QueryCredentialsAttributes)
UNSUPPORTED(SaveCredentials)
UNSUPPORTED(GetCredentials)
UNSUPPORTED(DeleteCredentials)
UNSUPPORTED(ApplyControlToken)
UNSUPPORTED(GetUserInfo)
UNSUPPORTED(SetExtendedInformation)
UNSUPPORTED(SetCredentialsAttributes)
UNSUPPORTED(AcceptCredentials)

static SECPKG_FUNCTION_TABLE table;

__declspec(dllexport) NTSTATUS NTAPI SpLsaModeInitialize(ULONG lsa_version, PULONG version,
                                                          PSECPKG_FUNCTION_TABLE *tables,
                                                          PULONG count) {
  logline("SpLsaModeInitialize: LSA version %lu", lsa_version);
  table.Initialize = initialize;
  table.Shutdown = shutdown_;
  table.GetInfo = get_info;
  table.GetExtendedInformation = get_extended_information;
  table.AcquireCredentialsHandle = acquire_credentials_handle;
  table.FreeCredentialsHandle = free_credentials_handle;
  table.InitLsaModeContext = init_context;
  table.AcceptLsaModeContext = accept_context;
  table.DeleteContext = delete_context;
  table.QueryContextAttributes = query_context_attributes;
  table.QueryMetaData = query_meta_data;
  table.ExchangeMetaData = exchange_meta_data;
  STUB(QueryCredentialsAttributes);
  STUB(SaveCredentials);
  STUB(GetCredentials);
  STUB(DeleteCredentials);
  STUB(ApplyControlToken);
  STUB(GetUserInfo);
  STUB(SetExtendedInformation);
  table.SetContextAttributes = set_context_attributes;
  STUB(SetCredentialsAttributes);
  STUB(AcceptCredentials);
  *version = SECPKG_INTERFACE_VERSION_6;
  *tables = &table;
  *count = 1;
  return STATUS_SUCCESS;
}
