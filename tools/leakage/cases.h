#include <stdint.h>
#include <string.h>

/* The cases are `curvy_core::leakage::CASES`, read from the library. */
extern const uint8_t *curvy_leakage_case_name(uint32_t operation, size_t *len);
extern void curvy_leakage_run(uint32_t operation, const uint8_t *input, uint8_t *output);

static int is_case(unsigned operation, const char *name) {
  size_t len = 0;
  const uint8_t *found = curvy_leakage_case_name(operation, &len);
  return found && len == strlen(name) && !memcmp(found, name, len);
}

static void constrain_input(unsigned operation, uint8_t input[96]) {
  /* Both scalar classes have the same bit length and are nonzero/canonical. */
  input[31] = (input[31] & 1) | 2;
  input[63] &= 0x7f;
  /* Big-endian BN254 element. */
  if (is_case(operation, "poseidon_secret") || is_case(operation, "poseidon_vartime")) input[0] &= 0x1f;
  const int delivered = is_case(operation, "delivered_note"), spend = is_case(operation, "spend_input");
  if (delivered || spend || is_case(operation, "nullifier")) input[0] &= 0x3f; /* Below 2^254. */
  if (delivered || spend) {
    /* A big-endian amount from 1 to 2^96 - 1. */
    for (unsigned j = 32; j < 36; j++) input[j] = 0;
    input[47] |= 1;
  }
  if (is_case(operation, "short_record")) input[43] |= 1; /* An amount from 1. */
  if (is_case(operation, "decimal") || is_case(operation, "owner_hash_decimal")) {
    for (unsigned j = 0; j < 78; j++) input[j] = '0' + input[j] % 10;
    input[0] = '0'; input[1] = '0'; /* Always below 2^256. */
  }
}

static int find_case(const char *name) {
  size_t len;
  for (unsigned i = 0; curvy_leakage_case_name(i, &len); i++)
    if (is_case(i, name)) return (int)i;
  return -1;
}
