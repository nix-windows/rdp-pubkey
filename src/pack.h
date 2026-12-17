/* An rdp-pubkey logon as MSV1_0 takes it: an MSV1_0_SUBAUTH_LOGON naming our subauthentication
 * package, the token in AuthenticationInfo1 and 2, all in one buffer. With rel, string pointers
 * are offsets from the buffer's start (a credential provider's serialization, which Winlogon
 * passes on from another process); without, real pointers. */
#pragma once
#include <string.h>

/* HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0, value Auth<this> */
#define RDPPK_SUBAUTH_ID 101

static void *rdppk_pack_subauth(const wchar_t *domain, const wchar_t *user, const char *token,
                                size_t token_len, int rel, ULONG *out_len,
                                void *(*alloc)(size_t)) {
  size_t dl = wcslen(domain) * 2, ul = wcslen(user) * 2;
  size_t len = sizeof(MSV1_0_SUBAUTH_LOGON) + dl + ul + 2 * token_len;
  MSV1_0_SUBAUTH_LOGON *l = (MSV1_0_SUBAUTH_LOGON *)alloc(len);
  if (!l) return NULL;
  memset(l, 0, len);
  unsigned char *p = (unsigned char *)(l + 1);
  ULONG_PTR base = rel ? (ULONG_PTR)l : 0;
  l->MessageType = MsV1_0SubAuthLogon;
#define PUT(field, src, n, T)                                  \
  do {                                                         \
    memcpy(p, (src), (n));                                     \
    l->field.Length = l->field.MaximumLength = (USHORT)(n);    \
    l->field.Buffer = (T)((ULONG_PTR)p - base);                \
    p += (n);                                                  \
  } while (0)
  PUT(LogonDomainName, domain, dl, PWSTR);
  PUT(UserName, user, ul, PWSTR);
  PUT(AuthenticationInfo1, token, token_len, PCHAR);
  PUT(AuthenticationInfo2, token, token_len, PCHAR);
#undef PUT
  l->ParameterControl = MSV1_0_DONT_TRY_GUEST_ACCOUNT | MSV1_0_TRY_SPECIFIED_DOMAIN_ONLY |
                        ((ULONG)RDPPK_SUBAUTH_ID << MSV1_0_SUBAUTHENTICATION_DLL_SHIFT);
  l->SubAuthPackageId = RDPPK_SUBAUTH_ID;
  *out_len = (ULONG)len;
  return l;
}
