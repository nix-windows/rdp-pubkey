/* rdppk-negotest [<package list>]: a Negotiate client and server in one process, exchanging
 * tokens until done, printing each step, the SPNEGO tokens in hex, and which package was
 * negotiated. With a package list (SEC_WINNT_AUTH_IDENTITY_EX's, e.g.
 * "rdppk-negoex,!kerberos,!ntlm"), the client offers only those. Shows whether Negotiate
 * offers and selects a third-party NEGOEX mechanism (the rdppk-negoex probe's log says which
 * of its entry points were called). */
#define UNICODE
#define _UNICODE
#define SECURITY_WIN32
#include <windows.h>
#include <sspi.h>

#include <stdio.h>
#include <string.h>

static void hex(const char *what, const BYTE *p, ULONG n) {
  printf("%s (%lu bytes):", what, n);
  for (ULONG i = 0; i < n && i < 160; i++) printf("%s%02x", i % 32 ? "" : "\n  ", p[i]);
  printf("\n");
}

int wmain(int argc, wchar_t **argv) {
  const wchar_t *pkg = L"Negotiate";
  const wchar_t *list = argc > 1 ? argv[1] : NULL;
  if (argc > 2) pkg = argv[2];
  SEC_WINNT_AUTH_IDENTITY_EXW id;
  memset(&id, 0, sizeof id);
  id.Version = SEC_WINNT_AUTH_IDENTITY_VERSION;
  id.Length = sizeof id;
  id.User = (unsigned short *)L"jcericson";
  id.UserLength = 9;
  id.Domain = (unsigned short *)L".";
  id.DomainLength = 1;
  id.Password = (unsigned short *)L"not-a-password";
  id.PasswordLength = 14;
  id.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE;
  if (list) {
    id.PackageList = (unsigned short *)list;
    id.PackageListLength = (unsigned long)wcslen(list);
  }
  CredHandle cc, sc;
  TimeStamp ts;
  SECURITY_STATUS st =
      AcquireCredentialsHandleW(NULL, (LPWSTR)pkg, SECPKG_CRED_OUTBOUND, NULL, &id, NULL, NULL, &cc, &ts);
  printf("client AcquireCredentialsHandle(%ls): 0x%08lx\n", pkg, st);
  if (st) return 1;
  st = AcquireCredentialsHandleW(NULL, (LPWSTR)pkg, SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sc, &ts);
  printf("server AcquireCredentialsHandle(%ls): 0x%08lx\n", pkg, st);
  if (st) return 1;

  CtxtHandle cx, sx;
  BOOL chave = FALSE, shave = FALSE;
  BYTE ctok[16384], stok[16384];
  ULONG clen = 0, slen = 0;
  SECURITY_STATUS cst = SEC_I_CONTINUE_NEEDED, sst = SEC_I_CONTINUE_NEEDED;
  for (int round = 0; round < 8; round++) {
    SecBuffer ib = {slen, SECBUFFER_TOKEN, stok}, ob = {sizeof ctok, SECBUFFER_TOKEN, ctok};
    SecBufferDesc in = {SECBUFFER_VERSION, 1, &ib}, out = {SECBUFFER_VERSION, 1, &ob};
    ULONG attr;
    if (cst == SEC_I_CONTINUE_NEEDED) {
      cst = InitializeSecurityContextW(&cc, chave ? &cx : NULL, (SEC_WCHAR *)L"host/localhost",
                                       ISC_REQ_CONNECTION | ISC_REQ_MUTUAL_AUTH, 0,
                                       SECURITY_NATIVE_DREP, round ? &in : NULL, 0, &cx, &out,
                                       &attr, &ts);
      chave = TRUE;
      clen = ob.cbBuffer;
      printf("round %d: client InitializeSecurityContext: 0x%08lx\n", round, cst);
      hex("  client token", ctok, clen);
      if (cst < 0) break;
    }
    if (clen == 0 && sst == SEC_E_OK) break;
    SecBuffer ib2 = {clen, SECBUFFER_TOKEN, ctok}, ob2 = {sizeof stok, SECBUFFER_TOKEN, stok};
    SecBufferDesc in2 = {SECBUFFER_VERSION, 1, &ib2}, out2 = {SECBUFFER_VERSION, 1, &ob2};
    if (sst == SEC_I_CONTINUE_NEEDED) {
      sst = AcceptSecurityContext(&sc, shave ? &sx : NULL, &in2, ASC_REQ_CONNECTION, SECURITY_NATIVE_DREP,
                                  &sx, &out2, &attr, &ts);
      shave = TRUE;
      slen = ob2.cbBuffer;
      printf("round %d: server AcceptSecurityContext: 0x%08lx\n", round, sst);
      hex("  server token", stok, slen);
      if (sst < 0) break;
    }
    if (cst == SEC_E_OK && sst == SEC_E_OK) break;
  }
  SecPkgContext_NegotiationInfoW ni;
  if (chave && QueryContextAttributesW(&cx, SECPKG_ATTR_NEGOTIATION_INFO, &ni) == SEC_E_OK)
    printf("client negotiated: %ls (state %lu)\n", ni.PackageInfo->Name, ni.NegotiationState);
  if (shave && QueryContextAttributesW(&sx, SECPKG_ATTR_NEGOTIATION_INFO, &ni) == SEC_E_OK)
    printf("server negotiated: %ls (state %lu)\n", ni.PackageInfo->Name, ni.NegotiationState);
  return 0;
}
