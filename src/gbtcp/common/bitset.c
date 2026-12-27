// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/bitset.h>

#define GT_BITSET_FIRST_WORD_MASK(i) \
	(~(gt_bitset_word_t)0 << ((i) & GT_BITSET_WORD_MASK))

void
gt_bitset_set(gt_bitset_word_t *bitset_words, unsigned long i)
{
	bitset_words[GT_BITSET_WORD(i)] |= GT_BITSET_MASK(i);
}

void
gt_bitset_clr(gt_bitset_word_t *bitset_words, unsigned long i)
{
	bitset_words[GT_BITSET_WORD(i)] &= ~GT_BITSET_MASK(i);
}

int
gt_bitset_get(const gt_bitset_word_t *bitset_words, unsigned long i)
{
	return (bitset_words[GT_BITSET_WORD(i)] & GT_BITSET_MASK(i)) != 0;
}

unsigned long
gt_bitset_find_zero(const gt_bitset_word_t *bitset_words, unsigned long start,
		    unsigned long n)
{
	unsigned long i;
	gt_bitset_word_t word;

	if (start >= n) {
		return n;
	}

	word = ~bitset_words[GT_BITSET_WORD(start)];

	word &= GT_BITSET_FIRST_WORD_MASK(start);

	i = start & ~GT_BITSET_WORD_MASK;

	while (word == 0) {
		i += GT_BITSET_WORD_SIZE;
		if (i >= n) {
			return n;
		}

		word = ~bitset_words[GT_BITSET_WORD(i)];
	}

	return GT_MIN(i + gt_ctz64(word), n);
}
