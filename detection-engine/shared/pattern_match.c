#include "pattern_match.h"
#include <ctype.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Knuth-Morris-Pratt string matching, used for case-insensitive pattern checks. */
int contains_case_insensitive(const char *text, const char *pattern) {
    if (text == NULL || pattern == NULL) return 0;

    size_t text_len = strlen(text);
    size_t pattern_len = strlen(pattern);
    if (pattern_len == 0) return 1;
    if (pattern_len > text_len) return 0;

    size_t *lps = (size_t *)calloc(pattern_len, sizeof(size_t));
    if (lps == NULL) return 0;

    size_t length = 0;
    size_t i = 1;
    while (i < pattern_len) {
        if (tolower((unsigned char)pattern[i]) == tolower((unsigned char)pattern[length])) {
            lps[i++] = ++length;
        } else if (length != 0) {
            length = lps[length - 1];
        } else {
            lps[i++] = 0;
        }
    }

    size_t text_index = 0;
    size_t pattern_index = 0;
    int found = 0;

    while (text_index < text_len) {
        if (tolower((unsigned char)text[text_index]) ==
            tolower((unsigned char)pattern[pattern_index])) {
            text_index++;
            pattern_index++;
            if (pattern_index == pattern_len) {
                found = 1;
                break;
            }
        } else if (pattern_index != 0) {
            pattern_index = lps[pattern_index - 1];
        } else {
            text_index++;
        }
    }

    free(lps);
    return found;
}
