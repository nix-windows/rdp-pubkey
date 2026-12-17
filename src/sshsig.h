/* Checking an SSH signature (the `ssh-keygen -Y sign` kind, SSHSIG) over an rdp-pubkey logon
 * message against the keys in an authorized_keys file. */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define RDPPK_NAMESPACE "rdp-pubkey"
#define RDPPK_TOKEN_PREFIX "sshsig1:"
#define RDPPK_NONCE_LEN 16
/* how far the client's clock may be from ours, in seconds */
#define RDPPK_MAX_SKEW 120

typedef struct {
  uint64_t time;                 /* unix seconds, the client's */
  uint8_t nonce[RDPPK_NONCE_LEN];
  const uint8_t *sig;            /* the SSH signature blob: string alg, string sig, ... */
  size_t sig_len;
  uint8_t storage[1024];
} rdppk_token;

/* Decodes "sshsig1:<base64url>" into tok. 0 on success. */
int rdppk_token_decode(const char *text, size_t len, rdppk_token *tok);

/* The message the client signs: the user and host names (lowercased ASCII), the time and the
 * nonce. Returns its length, or 0 if it does not fit. */
size_t rdppk_message(char *out, size_t cap, const char *user, const char *host,
                     const rdppk_token *tok);

/* Checks tok's signature over msg against each key in the authorized_keys text. Returns the
 * index (from 0) of the line that verified, or -1. */
int rdppk_verify_authorized(const char *keys, size_t keys_len, const char *msg, size_t msg_len,
                            const rdppk_token *tok);
