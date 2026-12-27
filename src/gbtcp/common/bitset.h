// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_BITSET_H
#define GBTCP_BITSET_H

#include <limits.h>

#include <gbtcp/common/subr.h>

typedef unsigned long gt_bitset_word_t;

#define GT_BITSET_WORD_SIZE (sizeof(gt_bitset_word_t) * CHAR_BIT)
#define GT_BITSET_WORD_MASK (GT_BITSET_WORD_SIZE - 1)
#define GT_BITSET_WORD_ARRAY_SIZE(n) GT_DIV_ROUND_UP(n, GT_BITSET_WORD_SIZE)
#define GT_BITSET_MASK(i) ((gt_bitset_word_t)1 << ((i) & GT_BITSET_WORD_MASK))
#define GT_BITSET_WORD(i) ((i) / GT_BITSET_WORD_SIZE)

void gt_bitset_set(gt_bitset_word_t *bitset_words, unsigned long i);
void gt_bitset_clr(gt_bitset_word_t *bitset_words, unsigned long i);
int gt_bitset_get(const gt_bitset_word_t *bitset_words, unsigned long i);
unsigned long gt_bitset_find_zero(const gt_bitset_word_t *bitset_words,
				  unsigned long start, unsigned long n);

#endif // GBTCP_BITSET_H
