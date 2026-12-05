// Makes SLH-DSA-SHA2-128s vectors with liboqs 0.16.0: one fresh key pair per
// line, reading one 32-byte hex message per stdin line. Output per line:
// `pk_hex msg_hex sig_hex`. Each signature is checked with OQS_SIG_verify
// before it is printed. No secret key is written anywhere.
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void hex(const uint8_t *b, size_t l) { for (size_t i = 0; i < l; i++) printf("%02x", b[i]); }
int main(void) {
  OQS_SIG *s = OQS_SIG_new("SLH_DSA_PURE_SHA2_128S");
  if (!s) { fprintf(stderr, "no alg\n"); return 1; }
  uint8_t *pk = malloc(s->length_public_key), *sk = malloc(s->length_secret_key), *sig = malloc(s->length_signature);
  char line[256];
  while (fgets(line, sizeof line, stdin)) {
    if (strlen(line) < 64) continue;
    uint8_t msg[32];
    for (int i = 0; i < 32; i++) { unsigned v; sscanf(line + 2 * i, "%2x", &v); msg[i] = (uint8_t)v; }
    size_t sl;
    if (OQS_SIG_keypair(s, pk, sk) != OQS_SUCCESS || OQS_SIG_sign(s, sig, &sl, msg, 32, sk) != OQS_SUCCESS) return 2;
    if (OQS_SIG_verify(s, msg, 32, sig, sl, pk) != OQS_SUCCESS || sl != 7856) return 3;
    OQS_MEM_cleanse(sk, s->length_secret_key);
    hex(pk, s->length_public_key); printf(" "); hex(msg, 32); printf(" "); hex(sig, sl); printf("\n");
  }
  return 0;
}
