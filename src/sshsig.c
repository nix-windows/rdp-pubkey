#include "sshsig.h"

#include <string.h>

#include <openssl/bn.h>
#include <openssl/curve25519.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

/* ---- SSH wire format ---- */

typedef struct {
  const uint8_t *p;
  size_t n;
} span;

static int get_u32(span *b, uint32_t *v) {
  if (b->n < 4) return -1;
  *v = (uint32_t)b->p[0] << 24 | (uint32_t)b->p[1] << 16 | (uint32_t)b->p[2] << 8 | b->p[3];
  b->p += 4;
  b->n -= 4;
  return 0;
}

static int get_string(span *b, span *s) {
  uint32_t len;
  if (get_u32(b, &len) || len > b->n) return -1;
  s->p = b->p;
  s->n = len;
  b->p += len;
  b->n -= len;
  return 0;
}

static int get_u8(span *b, uint8_t *v) {
  if (b->n < 1) return -1;
  *v = b->p[0];
  b->p++;
  b->n--;
  return 0;
}

static int is(span s, const char *lit) {
  size_t n = strlen(lit);
  return s.n == n && memcmp(s.p, lit, n) == 0;
}

static uint8_t *put_string(uint8_t *o, const void *p, size_t n) {
  o[0] = (uint8_t)(n >> 24);
  o[1] = (uint8_t)(n >> 16);
  o[2] = (uint8_t)(n >> 8);
  o[3] = (uint8_t)n;
  memcpy(o + 4, p, n);
  return o + 4 + n;
}

/* ---- base64, both alphabets, padding optional ---- */

static int b64val(int c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+' || c == '-') return 62;
  if (c == '/' || c == '_') return 63;
  return -1;
}

static long b64decode(const char *in, size_t len, uint8_t *out, size_t cap) {
  uint32_t acc = 0;
  int bits = 0;
  size_t o = 0;
  for (size_t i = 0; i < len; i++) {
    if (in[i] == '=') break;
    int v = b64val((unsigned char)in[i]);
    if (v < 0) return -1;
    acc = acc << 6 | (uint32_t)v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (o >= cap) return -1;
      out[o++] = (uint8_t)(acc >> bits);
    }
  }
  return (long)o;
}

/* ---- the token and the message ---- */

int rdppk_token_decode(const char *text, size_t len, rdppk_token *tok) {
  size_t plen = strlen(RDPPK_TOKEN_PREFIX);
  if (len < plen || memcmp(text, RDPPK_TOKEN_PREFIX, plen) != 0) return -1;
  long n = b64decode(text + plen, len - plen, tok->storage, sizeof tok->storage);
  /* version, time, nonce, then at least a signature's two strings */
  if (n < 1 + 8 + RDPPK_NONCE_LEN + 8 || tok->storage[0] != 1) return -1;
  tok->time = 0;
  for (int i = 0; i < 8; i++) tok->time = tok->time << 8 | tok->storage[1 + i];
  memcpy(tok->nonce, tok->storage + 9, RDPPK_NONCE_LEN);
  tok->sig = tok->storage + 9 + RDPPK_NONCE_LEN;
  tok->sig_len = (size_t)n - 9 - RDPPK_NONCE_LEN;
  return 0;
}

static size_t lower_copy(char *o, size_t cap, const char *s) {
  size_t i = 0;
  for (; s[i]; i++) {
    if (i >= cap) return (size_t)-1;
    char c = s[i];
    o[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
  }
  return i;
}

size_t rdppk_message(char *out, size_t cap, const char *user, const char *host,
                     const rdppk_token *tok) {
  static const char hex[] = "0123456789abcdef";
  char tail[64 + 2 * RDPPK_NONCE_LEN];
  size_t o = 0, n;
  const char *head = "rdp-pubkey-v1\n";
  n = strlen(head);
  if (n > cap) return 0;
  memcpy(out, head, n);
  o = n;
  if ((n = lower_copy(out + o, cap - o, user)) == (size_t)-1) return 0;
  o += n;
  if (o >= cap) return 0;
  out[o++] = '\n';
  if ((n = lower_copy(out + o, cap - o, host)) == (size_t)-1) return 0;
  o += n;
  /* "\n<time>\n<nonce hex>" */
  char digits[24];
  int d = 0;
  uint64_t t = tok->time;
  do {
    digits[d++] = (char)('0' + t % 10);
    t /= 10;
  } while (t);
  size_t k = 0;
  tail[k++] = '\n';
  while (d) tail[k++] = digits[--d];
  tail[k++] = '\n';
  for (int i = 0; i < RDPPK_NONCE_LEN; i++) {
    tail[k++] = hex[tok->nonce[i] >> 4];
    tail[k++] = hex[tok->nonce[i] & 15];
  }
  if (o + k > cap) return 0;
  memcpy(out + o, tail, k);
  return o + k;
}

/* SSHSIG's signed data: "SSHSIG", namespace, reserved, hash algorithm, H(message) */
static size_t sshsig_signed_data(uint8_t out[256], const char *hashalg, const char *msg,
                                 size_t msg_len) {
  uint8_t h[64];
  size_t hl;
  if (strcmp(hashalg, "sha512") == 0) {
    SHA512((const uint8_t *)msg, msg_len, h);
    hl = 64;
  } else {
    SHA256((const uint8_t *)msg, msg_len, h);
    hl = 32;
  }
  uint8_t *o = out;
  memcpy(o, "SSHSIG", 6);
  o += 6;
  o = put_string(o, RDPPK_NAMESPACE, strlen(RDPPK_NAMESPACE));
  o = put_string(o, "", 0);
  o = put_string(o, hashalg, strlen(hashalg));
  o = put_string(o, h, hl);
  return (size_t)(o - out);
}

/* ---- per key type ---- */

static int ecdsa_check(int nid, span q, span sigrs, const uint8_t *dgst, size_t dlen) {
  int ok = 0;
  EC_KEY *key = EC_KEY_new_by_curve_name(nid);
  EC_POINT *pt = NULL;
  ECDSA_SIG *es = NULL;
  span r, s;
  if (!key) goto out;
  pt = EC_POINT_new(EC_KEY_get0_group(key));
  if (!pt || !EC_POINT_oct2point(EC_KEY_get0_group(key), pt, q.p, q.n, NULL) ||
      !EC_KEY_set_public_key(key, pt))
    goto out;
  if (get_string(&sigrs, &r) || get_string(&sigrs, &s) || sigrs.n) goto out;
  es = ECDSA_SIG_new();
  if (!es) goto out;
  if (!ECDSA_SIG_set0(es, BN_bin2bn(r.p, (int)r.n, NULL), BN_bin2bn(s.p, (int)s.n, NULL)))
    goto out;
  ok = ECDSA_do_verify(dgst, (int)dlen, es, key) == 1;
out:
  ECDSA_SIG_free(es);
  EC_POINT_free(pt);
  EC_KEY_free(key);
  return ok;
}

static int curve_nid(span name) {
  if (is(name, "nistp256")) return NID_X9_62_prime256v1;
  if (is(name, "nistp384")) return NID_secp384r1;
  if (is(name, "nistp521")) return NID_secp521r1;
  return 0;
}

/* security keys sign sha256(application) || flags || counter || sha256(data); user presence
 * (flags bit 0) is required, as sshd requires it by default */
static int sk_message(uint8_t out[69], span app, span *sigrest, const uint8_t *data, size_t dlen) {
  uint8_t flags;
  uint32_t counter;
  if (get_u8(sigrest, &flags) || get_u32(sigrest, &counter) || sigrest->n) return -1;
  if (!(flags & 0x01)) return -1;
  SHA256(app.p, app.n, out);
  out[32] = flags;
  out[33] = (uint8_t)(counter >> 24);
  out[34] = (uint8_t)(counter >> 16);
  out[35] = (uint8_t)(counter >> 8);
  out[36] = (uint8_t)counter;
  SHA256(data, dlen, out + 37);
  return 0;
}

/* pub: the public key blob; sig: the signature blob; data: what was signed */
static int verify_blob(span pub, span sig, const uint8_t *data, size_t dlen) {
  span ktype, stype, sbody;
  if (get_string(&pub, &ktype) || get_string(&sig, &stype) || get_string(&sig, &sbody)) return 0;

  if (is(ktype, "ssh-ed25519")) {
    span pk;
    if (!is(stype, "ssh-ed25519") || get_string(&pub, &pk) || pk.n != 32 || sbody.n != 64 ||
        sig.n)
      return 0;
    return ED25519_verify(data, dlen, sbody.p, pk.p) == 1;
  }
  if (is(ktype, "sk-ssh-ed25519@openssh.com")) {
    span pk, app;
    uint8_t m[69];
    if (!is(stype, "sk-ssh-ed25519@openssh.com") || get_string(&pub, &pk) || pk.n != 32 ||
        get_string(&pub, &app) || sbody.n != 64 || sk_message(m, app, &sig, data, dlen))
      return 0;
    return ED25519_verify(m, sizeof m, sbody.p, pk.p) == 1;
  }
  if (ktype.n > 11 && memcmp(ktype.p, "ecdsa-sha2-", 11) == 0) {
    span curve, q;
    uint8_t h[64];
    size_t hl;
    if (!(stype.n == ktype.n && memcmp(stype.p, ktype.p, ktype.n) == 0) || sig.n ||
        get_string(&pub, &curve) || get_string(&pub, &q))
      return 0;
    int nid = curve_nid(curve);
    if (nid == NID_X9_62_prime256v1) {
      SHA256(data, dlen, h);
      hl = 32;
    } else if (nid == NID_secp384r1) {
      SHA384(data, dlen, h);
      hl = 48;
    } else if (nid == NID_secp521r1) {
      SHA512(data, dlen, h);
      hl = 64;
    } else
      return 0;
    return ecdsa_check(nid, q, sbody, h, hl);
  }
  if (is(ktype, "sk-ecdsa-sha2-nistp256@openssh.com")) {
    span curve, q, app;
    uint8_t m[69], h[32];
    if (!is(stype, "sk-ecdsa-sha2-nistp256@openssh.com") || get_string(&pub, &curve) ||
        !is(curve, "nistp256") || get_string(&pub, &q) || get_string(&pub, &app) ||
        sk_message(m, app, &sig, data, dlen))
      return 0;
    SHA256(m, sizeof m, h);
    return ecdsa_check(NID_X9_62_prime256v1, q, sbody, h, 32);
  }
  if (is(ktype, "ssh-rsa")) {
    span e, n;
    uint8_t h[64];
    int nid, ok;
    unsigned hl;
    if (get_string(&pub, &e) || get_string(&pub, &n) || sig.n) return 0;
    if (is(stype, "rsa-sha2-256")) {
      SHA256(data, dlen, h);
      hl = 32;
      nid = NID_sha256;
    } else if (is(stype, "rsa-sha2-512")) {
      SHA512(data, dlen, h);
      hl = 64;
      nid = NID_sha512;
    } else
      return 0; /* not SHA-1 */
    RSA *rsa = RSA_new();
    if (!rsa) return 0;
    if (!RSA_set0_key(rsa, BN_bin2bn(n.p, (int)n.n, NULL), BN_bin2bn(e.p, (int)e.n, NULL),
                      NULL)) {
      RSA_free(rsa);
      return 0;
    }
    ok = RSA_bits(rsa) >= 2048 && RSA_verify(nid, h, hl, sbody.p, (unsigned)sbody.n, rsa) == 1;
    RSA_free(rsa);
    return ok;
  }
  return 0;
}

/* ---- authorized_keys ---- */

static int is_key_type(const char *p, size_t n) {
  static const char *types[] = {
      "ssh-ed25519",         "sk-ssh-ed25519@openssh.com",         "ecdsa-sha2-nistp256",
      "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com",
      "ssh-rsa",
  };
  for (size_t i = 0; i < sizeof types / sizeof *types; i++)
    if (strlen(types[i]) == n && memcmp(types[i], p, n) == 0) return 1;
  return 0;
}

int rdppk_verify_authorized(const char *keys, size_t keys_len, const char *msg, size_t msg_len,
                            const rdppk_token *tok) {
  uint8_t sd512[256], sd256[256];
  size_t sd512_len = sshsig_signed_data(sd512, "sha512", msg, msg_len);
  size_t sd256_len = sshsig_signed_data(sd256, "sha256", msg, msg_len);
  span sig = {tok->sig, tok->sig_len};
  const char *p = keys, *end = keys + keys_len;
  int line = 0;
  for (; p < end; line++) {
    const char *eol = memchr(p, '\n', (size_t)(end - p));
    if (!eol) eol = end;
    /* the key type is the first word that names one; options (unquoted spaces aside) precede it.
     * Options are not honoured: a key with options is still accepted */
    const char *w = p;
    while (w < eol) {
      while (w < eol && (*w == ' ' || *w == '\t' || *w == '\r')) w++;
      if (w < eol && *w == '#') break;
      const char *we = w;
      int quoted = 0;
      while (we < eol && (quoted || (*we != ' ' && *we != '\t'))) {
        if (*we == '"') quoted = !quoted;
        we++;
      }
      if (we > w && is_key_type(w, (size_t)(we - w))) {
        const char *b = we;
        while (b < eol && (*b == ' ' || *b == '\t')) b++;
        const char *be = b;
        while (be < eol && *be != ' ' && *be != '\t' && *be != '\r') be++;
        uint8_t blob[2048];
        long bl = b64decode(b, (size_t)(be - b), blob, sizeof blob);
        if (bl > 0) {
          span pub = {blob, (size_t)bl};
          /* ssh-keygen -Y sign hashes with sha512 unless told otherwise */
          if (verify_blob(pub, sig, sd512, sd512_len) || verify_blob(pub, sig, sd256, sd256_len))
            return line;
        }
        break;
      }
      w = we;
    }
    p = eol + 1;
  }
  return -1;
}
