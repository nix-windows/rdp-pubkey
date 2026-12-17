/* What is submitted to our authentication package (LsaLogonUser with package RDPPK_PACKAGE_NAME):
 * the user and the token, in one buffer. With rel, string pointers are offsets from the
 * buffer's start, as a credential provider's serialization has them (Winlogon passes it on from
 * another process); without, real pointers in the caller. The package takes either. */
#pragma once
#include <string.h>

#define RDPPK_PACKAGE_NAME "rdppk"
#define RDPPK_PACKAGE_NAME_W L"rdppk"

#define RDPPK_LOGON_TOKEN 1

typedef struct {
  ULONG MessageType; /* RDPPK_LOGON_TOKEN */
  UNICODE_STRING UserName;
  STRING Token;
} RDPPK_LOGON;

static void *rdppk_pack(const wchar_t *user, const char *token, size_t token_len, int rel,
                        ULONG *out_len, void *(*alloc)(size_t)) {
  size_t ul = wcslen(user) * 2;
  size_t len = sizeof(RDPPK_LOGON) + ul + token_len;
  RDPPK_LOGON *l = (RDPPK_LOGON *)alloc(len);
  if (!l) return NULL;
  memset(l, 0, len);
  unsigned char *p = (unsigned char *)(l + 1);
  ULONG_PTR base = rel ? (ULONG_PTR)l : 0;
  l->MessageType = RDPPK_LOGON_TOKEN;
  memcpy(p, user, ul);
  l->UserName.Length = l->UserName.MaximumLength = (USHORT)ul;
  l->UserName.Buffer = (PWSTR)((ULONG_PTR)p - base);
  p += ul;
  memcpy(p, token, token_len);
  l->Token.Length = l->Token.MaximumLength = (USHORT)token_len;
  l->Token.Buffer = (PCHAR)((ULONG_PTR)p - base);
  *out_len = (ULONG)len;
  return l;
}
