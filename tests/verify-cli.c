/* verify-cli <authorized_keys> <user> <host> <token>: the server side's check, for testing the
 * token format against the client anywhere libressl builds */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/sshsig.h"

int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: %s <authorized_keys> <user> <host> <token>\n", argv[0]);
    return 2;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f) return perror(argv[1]), 2;
  static char keys[1 << 16];
  size_t kl = fread(keys, 1, sizeof keys, f);
  fclose(f);
  rdppk_token tok;
  if (rdppk_token_decode(argv[4], strlen(argv[4]), &tok)) return fprintf(stderr, "bad token\n"), 1;
  char msg[1024];
  size_t ml = rdppk_message(msg, sizeof msg, argv[2], argv[3], &tok);
  long skew = (long)time(NULL) - (long)tok.time;
  int line = rdppk_verify_authorized(keys, kl, msg, ml, &tok);
  printf("skew %lds, line %d\n", skew, line);
  return line < 0;
}
