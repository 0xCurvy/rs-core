/* Links a C or C++ program against curvy.h and the library, and calls it. */
#include <stdio.h>
#include <string.h>

#include "curvy.h"

#define CHECK(condition)                                                    \
  do {                                                                      \
    if (!(condition)) {                                                     \
      const char *error = curvy_last_error();                               \
      fprintf(stderr, "line %d: %s (%s)\n", __LINE__, #condition,           \
              error ? error : "no error message");                          \
      return 1;                                                             \
    }                                                                       \
  } while (0)

int main(void) {
  char *version = NULL;
  CHECK(curvy_init() == CurvyStatus_Ok);
  CHECK(curvy_version(&version) == CurvyStatus_Ok && strlen(version) > 0);
  curvy_string_free(version);

  uint64_t secret = 0, restored = 0;
  char *source = NULL, *phrase = NULL, *again = NULL;
  CHECK(curvy_account_secret_generate(&secret, &source) == CurvyStatus_Ok);
  CHECK(curvy_account_secret_phrase(secret, &phrase) == CurvyStatus_Ok);
  CHECK(curvy_account_secret_from_phrase(phrase, &restored) == CurvyStatus_Ok);
  CHECK(curvy_account_secret_phrase(restored, &again) == CurvyStatus_Ok);
  CHECK(strcmp(phrase, again) == 0);
  CHECK(curvy_account_secret_free(restored) == CurvyStatus_Ok);
  CHECK(curvy_account_secret_from_phrase("abandon", &restored) == CurvyStatus_InvalidArgument);
  CHECK(curvy_last_error_code() == CurvyErrorCode_WordCount && curvy_last_error_value() == 1);

  curvy_string_free(source);
  curvy_string_free(phrase);
  curvy_string_free(again);
  CHECK(curvy_account_secret_free(secret) == CurvyStatus_Ok);
  puts("curvy.h links and runs");
  return 0;
}
