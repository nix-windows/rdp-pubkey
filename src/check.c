/* The decision, in LSASS: does this token show the user holds one of their authorized SSH
 * keys? The token is an SSH signature over the user, this machine, the time and a nonce; it
 * must verify against a key in the user's authorized_keys, be recent and not seen before. */
#include <windows.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "sshsig.h"

static SRWLOCK lock = SRWLOCK_INIT;

/* nonces of logons accepted in the last 2 * RDPPK_MAX_SKEW seconds */
#define SEEN_MAX 1024
static struct {
  uint64_t time;
  uint8_t nonce[RDPPK_NONCE_LEN];
} seen[SEEN_MAX];
static size_t seen_next;

void rdppk_log(const char *fmt, ...) {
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
  HANDLE h = CreateFileW(RDPPK_DATA_DIR L"\\rdp-pubkey.log", FILE_APPEND_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, NULL);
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

static int replayed(const rdppk_token *tok, uint64_t now) {
  for (size_t i = 0; i < SEEN_MAX; i++)
    if (seen[i].time + 2 * RDPPK_MAX_SKEW >= now &&
        memcmp(seen[i].nonce, tok->nonce, RDPPK_NONCE_LEN) == 0)
      return 1;
  return 0;
}

static int check(const wchar_t *user, const char *token, size_t token_len) {
  char name[256], host[MAX_COMPUTERNAME_LENGTH + 1];
  static char keys[1 << 16];
  static char msg[1024];
  static rdppk_token tok;

  int nl = WideCharToMultiByte(CP_UTF8, 0, user, -1, name, sizeof name, NULL, NULL);
  if (nl <= 1) return -1;
  if (rdppk_token_decode(token, token_len, &tok)) {
    rdppk_log("%s: malformed token", name);
    return -1;
  }
  uint64_t now = unix_now();
  long long skew = (long long)now - (long long)tok.time;
  if (skew > RDPPK_MAX_SKEW || skew < -RDPPK_MAX_SKEW) {
    rdppk_log("%s: token %llds old", name, skew);
    return -1;
  }
  DWORD hl = sizeof host;
  if (!GetComputerNameExA(ComputerNameNetBIOS, host, &hl)) return -1;
  size_t ml = rdppk_message(msg, sizeof msg, name, host, &tok);
  if (!ml) return -1;

  /* the keys: our own per-user file, written by whoever configures the machine, else the
   * user's own, as sshd reads it */
  wchar_t path[MAX_PATH];
  long kl;
  _snwprintf_s(path, MAX_PATH, _TRUNCATE, RDPPK_DATA_DIR L"\\authorized_keys\\%ls", user);
  kl = read_file(path, keys, sizeof keys);
  if (kl < 0) {
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"C:\\Users\\%ls\\.ssh\\authorized_keys", user);
    kl = read_file(path, keys, sizeof keys);
  }
  if (kl < 0) {
    rdppk_log("%s: no authorized keys", name);
    return -1;
  }
  int line = rdppk_verify_authorized(keys, (size_t)kl, msg, ml, &tok);
  if (line < 0) {
    rdppk_log("%s: signature does not verify against %ls", name, path);
    return -1;
  }
  if (replayed(&tok, now)) {
    rdppk_log("%s: replayed token", name);
    return -1;
  }
  seen[seen_next].time = now;
  memcpy(seen[seen_next].nonce, tok.nonce, RDPPK_NONCE_LEN);
  seen_next = (seen_next + 1) % SEEN_MAX;
  rdppk_log("%s: accepted, key on line %d of %ls", name, line + 1, path);
  return 0;
}

int rdppk_check(const wchar_t *user, const char *token, size_t token_len) {
  AcquireSRWLockExclusive(&lock);
  int r = check(user, token, token_len);
  ReleaseSRWLockExclusive(&lock);
  return r;
}
