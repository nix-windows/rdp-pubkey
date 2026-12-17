/* rdppk-subauth.dll: an MSV1_0 subauthentication package (registered as AuthN under
 * HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0). Loaded into LSASS; called by MSV1_0 for a
 * logon submitted as MSV1_0_SUBAUTH_LOGON with our SubAuthPackageId, it decides alone whether
 * the user is who they say: the logon carries an rdp-pubkey token, an SSH signature over the
 * user, this machine, the time and a nonce, which must verify against one of the user's
 * authorized keys. MSV1_0 then makes the logon session and token as for a password logon. */
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#define SECURITY_WIN32
#include <ntsecapi.h>
#include <subauth.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "sshsig.h"

#define DATA_DIR L"C:\\ProgramData\\rdp-pubkey"

static CRITICAL_SECTION lock;

/* nonces of logons accepted in the last 2 * RDPPK_MAX_SKEW seconds */
#define SEEN_MAX 1024
static struct {
  uint64_t time;
  uint8_t nonce[RDPPK_NONCE_LEN];
} seen[SEEN_MAX];
static size_t seen_next;

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved) {
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    DisableThreadLibraryCalls(inst);
    InitializeCriticalSection(&lock);
  }
  return TRUE;
}

static void logline(const char *fmt, ...) {
  char line[1024];
  SYSTEMTIME st;
  GetSystemTime(&st);
  int n = snprintf(line, sizeof line, "%04u-%02u-%02uT%02u:%02u:%02uZ ", st.wYear, st.wMonth,
                   st.wDay, st.wHour, st.wMinute, st.wSecond);
  va_list ap;
  va_start(ap, fmt);
  n += vsnprintf(line + n, sizeof line - (size_t)n - 2, fmt, ap);
  va_end(ap);
  if (n > (int)sizeof line - 2) n = (int)sizeof line - 2;
  line[n++] = '\r';
  line[n++] = '\n';
  HANDLE h = CreateFileW(DATA_DIR L"\\subauth.log", FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                         OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return;
  DWORD w;
  WriteFile(h, line, (DWORD)n, &w, NULL);
  CloseHandle(h);
}

static uint64_t unix_now(void) {
  FILETIME ft;
  GetSystemTimeAsFileTime(&ft);
  uint64_t t = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
  return t / 10000000ULL - 11644473600ULL;
}

/* a UNICODE_STRING as UTF-8, NUL-terminated */
static int utf8(const UNICODE_STRING *s, char *out, int cap) {
  int n = WideCharToMultiByte(CP_UTF8, 0, s->Buffer, s->Length / 2, out, cap - 1, NULL, NULL);
  if (n <= 0) return -1;
  out[n] = 0;
  return 0;
}

/* the whole file, up to cap bytes; its length or -1 */
static long read_file(const wchar_t *path, char *buf, DWORD cap) {
  HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return -1;
  DWORD got = 0, r;
  while (got < cap && ReadFile(h, buf + got, cap - got, &r, NULL) && r) got += r;
  CloseHandle(h);
  return (long)got;
}

/* the token from the logon: MSV1_0 hands a MSV1_0_SUBAUTH_LOGON's AuthenticationInfo1/2 on
 * as the network logon's challenge responses */
static const STRING *token_of(NETLOGON_LOGON_INFO_CLASS level, PVOID info) {
  if (level != NetlogonNetworkInformation && level != NetlogonNetworkTransitiveInformation)
    return NULL;
  NETLOGON_NETWORK_INFO *ni = info;
  size_t pl = strlen(RDPPK_TOKEN_PREFIX);
  if (ni->NtChallengeResponse.Length > pl &&
      memcmp(ni->NtChallengeResponse.Buffer, RDPPK_TOKEN_PREFIX, pl) == 0)
    return &ni->NtChallengeResponse;
  if (ni->LmChallengeResponse.Length > pl &&
      memcmp(ni->LmChallengeResponse.Buffer, RDPPK_TOKEN_PREFIX, pl) == 0)
    return &ni->LmChallengeResponse;
  return NULL;
}

static int replayed(const rdppk_token *tok, uint64_t now) {
  for (size_t i = 0; i < SEEN_MAX; i++)
    if (seen[i].time + 2 * RDPPK_MAX_SKEW >= now &&
        memcmp(seen[i].nonce, tok->nonce, RDPPK_NONCE_LEN) == 0)
      return 1;
  return 0;
}

static NTSTATUS check(NETLOGON_LOGON_INFO_CLASS level, PVOID info, ULONG flags,
                      PUSER_ALL_INFORMATION user) {
  char name[256], host[MAX_COMPUTERNAME_LENGTH + 1];
  static char keys[1 << 16];
  static char msg[1024];
  static rdppk_token tok;

  if (utf8(&user->UserName, name, sizeof name)) return STATUS_NO_SUCH_USER;
  if (flags & MSV1_0_GUEST_LOGON) return STATUS_WRONG_PASSWORD;
  if (user->UserAccountControl & USER_ACCOUNT_DISABLED) return STATUS_ACCOUNT_DISABLED;
  if (user->UserAccountControl & USER_ACCOUNT_AUTO_LOCKED) return STATUS_ACCOUNT_LOCKED_OUT;
  if (!(user->UserAccountControl & USER_NORMAL_ACCOUNT)) return STATUS_NO_SUCH_USER;
  {
    LARGE_INTEGER now;
    GetSystemTimeAsFileTime((FILETIME *)&now);
    if (user->AccountExpires.QuadPart && user->AccountExpires.QuadPart < now.QuadPart)
      return STATUS_ACCOUNT_EXPIRED;
  }

  const STRING *t = token_of(level, info);
  if (!t) {
    logline("%s: no rdp-pubkey token (logon level %d)", name, (int)level);
    return STATUS_WRONG_PASSWORD;
  }
  if (rdppk_token_decode(t->Buffer, t->Length, &tok)) {
    logline("%s: malformed token", name);
    return STATUS_WRONG_PASSWORD;
  }
  uint64_t now = unix_now();
  long long skew = (long long)now - (long long)tok.time;
  if (skew > RDPPK_MAX_SKEW || skew < -RDPPK_MAX_SKEW) {
    logline("%s: token %llds old", name, skew);
    return STATUS_WRONG_PASSWORD;
  }

  DWORD hl = sizeof host;
  if (!GetComputerNameExA(ComputerNameNetBIOS, host, &hl)) return STATUS_INTERNAL_ERROR;
  size_t ml = rdppk_message(msg, sizeof msg, name, host, &tok);
  if (!ml) return STATUS_WRONG_PASSWORD;

  /* the keys: our own per-user file, written by whoever configures the machine, else the
   * user's own as for sshd */
  wchar_t path[MAX_PATH];
  long kl;
  _snwprintf(path, MAX_PATH, DATA_DIR L"\\authorized_keys\\%.*s", user->UserName.Length / 2,
             user->UserName.Buffer);
  path[MAX_PATH - 1] = 0;
  kl = read_file(path, keys, sizeof keys);
  if (kl < 0) {
    _snwprintf(path, MAX_PATH, L"C:\\Users\\%.*s\\.ssh\\authorized_keys",
               user->UserName.Length / 2, user->UserName.Buffer);
    path[MAX_PATH - 1] = 0;
    kl = read_file(path, keys, sizeof keys);
  }
  if (kl < 0) {
    logline("%s: no authorized keys", name);
    return STATUS_WRONG_PASSWORD;
  }
  int line = rdppk_verify_authorized(keys, (size_t)kl, msg, ml, &tok);
  if (line < 0) {
    logline("%s: signature does not verify against %S", name, path);
    return STATUS_WRONG_PASSWORD;
  }
  if (replayed(&tok, now)) {
    logline("%s: replayed token", name);
    return STATUS_WRONG_PASSWORD;
  }
  seen[seen_next].time = now;
  memcpy(seen[seen_next].nonce, tok.nonce, RDPPK_NONCE_LEN);
  seen_next = (seen_next + 1) % SEEN_MAX;
  logline("%s: accepted, key on line %d of %S", name, line + 1, path);
  return STATUS_SUCCESS;
}

NTSTATUS NTAPI Msv1_0SubAuthenticationRoutine(NETLOGON_LOGON_INFO_CLASS LogonLevel,
                                              PVOID LogonInformation, ULONG Flags,
                                              PUSER_ALL_INFORMATION UserAll, PULONG WhichFields,
                                              PULONG UserFlags, PBOOLEAN Authoritative,
                                              PLARGE_INTEGER LogoffTime,
                                              PLARGE_INTEGER KickoffTime) {
  *WhichFields = 0;
  *UserFlags = 0;
  *Authoritative = TRUE;
  LogoffTime->QuadPart = 0x7FFFFFFFFFFFFFFFLL;
  KickoffTime->QuadPart = 0x7FFFFFFFFFFFFFFFLL;
  EnterCriticalSection(&lock);
  NTSTATUS st = check(LogonLevel, LogonInformation, Flags, UserAll);
  LeaveCriticalSection(&lock);
  return st;
}
