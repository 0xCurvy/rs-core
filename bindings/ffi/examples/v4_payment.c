/*
 * A v4 payment through the C ABI: two accounts, an address record, a note in a
 * notes tree, a payment with change, what gets posted, and the payee receiving the
 * note once.
 *
 * No proving key is needed: the proof is a placeholder, so the arguments of the
 * pool call are built but no pool would accept them.
 *
 * Build and run, from bindings/ffi, after `cargo build --release -p curvy-ffi`
 * (see README.md):
 *
 *   cc -std=c11 -Iinclude examples/v4_payment.c -L../../target/release \
 *      -lcurvy_ffi -o v4_payment
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "curvy.h"

/* Stops at the first failed call. */
#define CHECK(call)                                                     \
  do {                                                                  \
    if ((call) != CurvyStatus_Ok) {                                     \
      fprintf(stderr, "line %d: %s (code %d)\n", __LINE__,              \
              curvy_last_error(), (int)curvy_last_error_code());        \
      return 1;                                                         \
    }                                                                   \
  } while (0)

#define REQUIRE(condition)                                              \
  do {                                                                  \
    if (!(condition)) {                                                 \
      fprintf(stderr, "line %d: %s\n", __LINE__, #condition);           \
      return 1;                                                         \
    }                                                                   \
  } while (0)

/* The notes and the pool of this example. */
static const uint64_t CHAIN_ID = 1;
static const uint32_t TOKEN = 7;
static const uint8_t POOL[20] = {0x44};

/* Proof JSON of the right shape; a prover's is the object under "proof". */
static const char *PLACEHOLDER_PROOF =
    "{\"pi_a\":[\"1\",\"2\",\"1\"],"
    "\"pi_b\":[[\"3\",\"4\"],[\"5\",\"6\"],[\"1\",\"0\"]],"
    "\"pi_c\":[\"7\",\"8\",\"1\"],"
    "\"protocol\":\"groth16\",\"curve\":\"bls12381\"}";

struct Account {
  uint64_t secret;
  uint64_t spend_key;
  uint64_t view_key;
  char *pk_hash;
  struct CurvyBytes address_record;
};

/* Copies string `index` of the JSON string array that follows `key`. */
static int json_string(const char *json, const char *key, int index, char *out,
                       size_t size) {
  const char *at = strstr(json, key);
  if (at == NULL) {
    return 0;
  }
  at += strlen(key);
  for (int i = 0;; i++) {
    const char *open = strchr(at, '"');
    const char *close = open == NULL ? NULL : strchr(open + 1, '"');
    if (close == NULL) {
      return 0;
    }
    if (i == index) {
      size_t length = (size_t)(close - open - 1);
      if (length >= size) {
        return 0;
      }
      memcpy(out, open + 1, length);
      out[length] = '\0';
      return 1;
    }
    at = close + 1;
  }
}

static int create_account(struct Account *account) {
  char *source = NULL;
  CHECK(curvy_account_secret_generate(&account->secret, &source));
  curvy_string_free(source);
  CHECK(curvy_bls12_381_spend_key_from_account_secret(account->secret,
                                                      &account->spend_key));
  CHECK(curvy_mlkem1024_view_key_from_account_secret(account->secret, 0,
                                                     &account->view_key));
  CHECK(curvy_bls12_381_spend_key_pk_hash(account->spend_key, &account->pk_hash));
  CHECK(curvy_bls12_381_account_address_record(account->secret, 0,
                                               &account->address_record));
  return 0;
}

static int free_account(struct Account *account) {
  curvy_string_free(account->pk_hash);
  curvy_bytes_free(account->address_record);
  CHECK(curvy_mlkem1024_view_key_free(account->view_key));
  CHECK(curvy_bls12_381_spend_key_free(account->spend_key));
  CHECK(curvy_account_secret_free(account->secret));
  return 0;
}

int main(void) {
  struct Account payer = {0};
  struct Account payee = {0};
  REQUIRE(create_account(&payer) == 0);
  REQUIRE(create_account(&payee) == 0);

  /* The payer's note of 1000 and its place in the notes tree. Its note secret
   * comes from the record that delivered it. */
  uint8_t note_secret[32];
  memset(note_secret, 1, sizeof note_secret);
  char *delivered = NULL;
  CHECK(curvy_bls12_381_hash_ownership_delivered_note(
      payer.pk_hash, note_secret, sizeof note_secret, "1000", TOKEN, &delivered));
  char note_id_text[80];
  REQUIRE(json_string(delivered, "[", 1, note_id_text, sizeof note_id_text));
  curvy_string_free(delivered);
  struct CurvyBytes note_id = {0};
  CHECK(curvy_bls12_381_field_to_bytes(note_id_text, &note_id));

  uint64_t tree = 0;
  uint32_t leaf = 0;
  struct CurvyBytes root = {0};
  struct CurvyBytes path = {0};
  CHECK(curvy_bls12_381_notes_mmr_new(&tree));
  CHECK(curvy_bls12_381_notes_mmr_append(tree, note_id.ptr, note_id.len, &leaf));
  CHECK(curvy_bls12_381_notes_mmr_root_at(tree, 1, &root));
  CHECK(curvy_bls12_381_notes_mmr_path(tree, leaf, 1, &path));

  /* Pay 600 to the payee and keep 400. */
  uint64_t builder = 0;
  CHECK(curvy_bls12_381_spend_builder_new(payer.spend_key, CHAIN_ID, POOL,
                                          sizeof POOL, 1, 2, TOKEN, root.ptr,
                                          root.len, &builder));
  CHECK(curvy_bls12_381_spend_builder_add_input(
      builder, note_secret, sizeof note_secret, "1000", path.ptr, path.len));
  struct CurvyBytes paid_id = {0};
  struct CurvyBytes payment_secret = {0};
  struct CurvyBytes change_id = {0};
  CHECK(curvy_bls12_381_spend_builder_pay(
      builder, 0, payee.address_record.ptr, payee.address_record.len, "600",
      &paid_id, &payment_secret));
  CHECK(curvy_bls12_381_spend_builder_keep(builder, 2, payer.view_key, "400",
                                           &change_id));
  /* A fee rate of 0 takes no fee note; with a rate, call _pay_fee here. */
  uint64_t spend = 0;
  CHECK(curvy_bls12_381_spend_builder_aggregation(builder, 0, "0", &spend));

  /* What is posted: the effects and the records of the four note slots. */
  struct CurvyBytes effects = {0};
  struct CurvyBytes proof_bytes = {0};
  CHECK(curvy_bls12_381_spend_effects(spend, &effects));
  CHECK(curvy_bls12_381_spend_proof_bytes(spend, PLACEHOLDER_PROOF, 0, 0,
                                          &proof_bytes));
  char *decoded = NULL;
  CHECK(curvy_bls12_381_decode_effects(effects.ptr, effects.len, &decoded));
  struct CurvyBytes records = {0};
  uintptr_t lengths[4];
  REQUIRE(proof_bytes.len > 549);
  CHECK(curvy_bls12_381_decode_records(proof_bytes.ptr + 549,
                                       proof_bytes.len - 549, &records, lengths));

  /* The payee scans the records and counts the match against the posted id of
   * its slot. */
  struct CurvyBytes found = {0};
  CHECK(curvy_mlkem1024_view_key_scan_announcements(
      payee.view_key, records.ptr, records.len, lengths, 4, &found));
  REQUIRE(found.len == 88);
  uint32_t slot = (uint32_t)found.ptr[0] << 24 | (uint32_t)found.ptr[1] << 16 |
                  (uint32_t)found.ptr[2] << 8 | (uint32_t)found.ptr[3];
  const uint8_t *opened = found.ptr + 36;
  char posted_text[80];
  REQUIRE(json_string(decoded, "\"noteIds\":[", (int)slot, posted_text,
                      sizeof posted_text));
  struct CurvyBytes posted = {0};
  CHECK(curvy_bls12_381_field_to_bytes(posted_text, &posted));

  uint64_t received = 0;
  struct CurvyBytes owner_hash = {0};
  CHECK(curvy_bls12_381_received_notes_new(payee.pk_hash, NULL, 0, &received));
  CHECK(curvy_bls12_381_received_notes_receive(received, opened, 52, posted.ptr,
                                               posted.len, &owner_hash));
  struct CurvyBytes again = {0};
  REQUIRE(curvy_bls12_381_received_notes_receive(received, opened, 52,
                                                 posted.ptr, posted.len,
                                                 &again) == CurvyStatus_Error);
  REQUIRE(curvy_last_error_code() == CurvyErrorCode_RepeatedNote);
  REQUIRE(again.ptr == NULL);

  char *amount = NULL;
  uint32_t token = 0;
  CHECK(curvy_mlkem1024_decode_opened_output(opened, 52, &amount, &token));
  REQUIRE(strcmp(amount, "600") == 0 && token == TOKEN);
  printf("the payee received %s of token %" PRIu32 " once\n", amount, token);

  curvy_string_free(amount);
  curvy_string_free(decoded);
  curvy_bytes_free(owner_hash);
  curvy_bytes_free(posted);
  curvy_bytes_free(found);
  curvy_bytes_free(records);
  curvy_bytes_free(proof_bytes);
  curvy_bytes_free(effects);
  curvy_bytes_free(change_id);
  curvy_bytes_free(payment_secret);
  curvy_bytes_free(paid_id);
  curvy_bytes_free(path);
  curvy_bytes_free(root);
  curvy_bytes_free(note_id);
  CHECK(curvy_bls12_381_received_notes_free(received));
  CHECK(curvy_bls12_381_spend_free(spend));
  CHECK(curvy_bls12_381_spend_builder_free(builder));
  CHECK(curvy_bls12_381_notes_mmr_free(tree));
  REQUIRE(free_account(&payee) == 0);
  REQUIRE(free_account(&payer) == 0);
  return 0;
}
