/* Whether a token proves the user's possession of one of their authorized SSH keys: the
 * signature, its age, that it was not used before, against the user's keys. */
#pragma once
#include <wchar.h>
#include <stddef.h>

/* 0 if accepted. user is the account name as SAM has it */
int rdppk_check(const wchar_t *user, const char *token, size_t token_len);

void rdppk_log(const char *fmt, ...);

#define RDPPK_DATA_DIR L"C:\\ProgramData\\rdp-pubkey"
