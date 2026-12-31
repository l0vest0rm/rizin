// SPDX-FileCopyrightText: 2018-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_util/rz_print.h>

#define PJ_BYTE_OVERFLOW (-2)

/** Bound both the content and the geometric growth of the backing buffer. */
static void pj_append_limited(PJ *j, const char *msg) {
	size_t used = rz_strbuf_length(&j->sb);
	size_t available = used < j->capacity ? j->capacity - used : 0;
	size_t len = rz_str_nlen(msg, available);
	if (len >= available) {
		j->level = PJ_BYTE_OVERFLOW;
		return;
	}
	size_t required = used + len;
	if (required >= sizeof(j->sb.buf) && (!j->sb.ptr || required >= j->sb.ptrlen)) {
		size_t grow = j->sb.ptr ? j->sb.ptrlen : sizeof(j->sb.buf);
		size_t target = grow > j->capacity / 2 ? j->capacity - 1 : RZ_MAX(required, grow * 2 - 1);
		if (!rz_strbuf_reserve(&j->sb, target)) {
			j->level = -1;
			return;
		}
	}
	if (!rz_strbuf_append_n(&j->sb, msg, len)) {
		j->level = -1;
	}
}

RZ_API void pj_raw(PJ *j, const char *msg) {
	rz_return_if_fail(j && msg);
	if (j->level < 0) {
		return;
	}
	if (*msg && j->capacity) {
		pj_append_limited(j, msg);
	} else if (*msg) {
		rz_strbuf_append(&j->sb, msg);
	}
}

static void pj_comma(PJ *j) {
	rz_return_if_fail(j);
	if (j->level < 0) {
		return;
	}
	if (!j->is_key) {
		if (!j->is_first) {
			pj_raw(j, ",");
		}
	}
	j->is_first = false;
	j->is_key = false;
}

RZ_API PJ *pj_new(void) {
	PJ *j = RZ_NEW0(PJ);
	if (j) {
		rz_strbuf_init(&j->sb);
		j->is_first = true;
	}
	return j;
}

/**
 * \brief Create a JSON writer with a maximum number of serialized bytes, excluding NUL.
 *
 * Escapes and delimiters count. Overflow invalidates the whole result: pj_string()
 * and pj_drain() return NULL. pj_reset() clears errors but retains the limit.
 * \return A new writer, or NULL on allocation failure or unrepresentable capacity.
 */
RZ_API RZ_OWN PJ *pj_new_limited(size_t max_bytes) {
	if (max_bytes > SIZE_MAX - 128) {
		return NULL;
	}
	PJ *j = pj_new();
	if (j) {
		j->capacity = max_bytes + 1;
	}
	return j;
}

/** \brief Distinguish a byte limit from nesting errors and allocation failures. */
RZ_API bool pj_overflowed(RZ_NONNULL const PJ *j) {
	rz_return_val_if_fail(j, false);
	return j->level == PJ_BYTE_OVERFLOW;
}

RZ_API void pj_free(PJ *pj) {
	if (!pj) {
		return;
	}
	rz_strbuf_fini(&pj->sb);
	free(pj);
}

RZ_API void pj_reset(PJ *j) {
	rz_return_if_fail(j);
	rz_strbuf_set(&j->sb, "");
	j->level = 0;
	j->is_first = true;
	j->is_key = false;
}

RZ_API char *pj_drain(PJ *pj) {
	if (!pj) {
		return NULL;
	}
	if (pj->level != 0) {
		// error case, invalid json, return NULL
		pj_free(pj);
		return NULL;
	}
	char *res = rz_strbuf_drain_nofree(&pj->sb);
	free(pj);
	return res;
}

RZ_API const char *pj_string(PJ *j) {
	return (j && j->level >= 0) ? rz_strbuf_get(&j->sb) : NULL;
}

static PJ *pj_begin(PJ *j, char type) {
	if (j) {
		if (j->level < 0) {
			return NULL;
		}
		if (j->level >= RZ_PRINT_JSON_DEPTH_LIMIT) {
			j->level = -1;
			RZ_LOG_ERROR("pj: JSON maximum depth of %d exceeded\n", RZ_PRINT_JSON_DEPTH_LIMIT);
			return NULL;
		}
		char msg[2] = { type, 0 };
		pj_raw(j, msg);
		if (j->level < 0) {
			return NULL;
		}
		j->braces[j->level] = (type == '{') ? '}' : ']';
		j->level++;
		j->is_first = true;
	}
	return j;
}

RZ_API PJ *pj_o(PJ *j) {
	rz_return_val_if_fail(j, j);
	pj_comma(j);
	return pj_begin(j, '{');
}

RZ_API PJ *pj_a(PJ *j) {
	rz_return_val_if_fail(j, j);
	pj_comma(j);
	return pj_begin(j, '[');
}

RZ_API PJ *pj_end(PJ *j) {
	rz_return_val_if_fail(j, j);
	if (j->level < 1) {
		return j;
	}
	if (--j->level < 1) {
		char msg[2] = { j->braces[j->level], 0 };
		pj_raw(j, msg);
		return j;
	}
	j->is_first = false;
	char msg[2] = { j->braces[j->level], 0 };
	pj_raw(j, msg);
	return j;
}

RZ_API PJ *pj_k(PJ *j, const char *k) {
	rz_return_val_if_fail(j && k, j);
	j->is_key = false;
	pj_s(j, k);
	pj_raw(j, ":");
	j->is_first = false;
	j->is_key = true;
	return j;
}

RZ_API PJ *pj_knull(PJ *j, const char *k) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_null(j);
	return j;
}

RZ_API PJ *pj_kn(PJ *j, const char *k, ut64 n) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_n(j, n);
	return j;
}

RZ_API PJ *pj_kN(PJ *j, const char *k, st64 n) {
	if (j && k) {
		pj_k(j, k);
		pj_N(j, n);
	}
	return j;
}

RZ_API PJ *pj_kd(PJ *j, const char *k, double d) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_d(j, d);
	return j;
}

RZ_API PJ *pj_kf(PJ *j, const char *k, float d) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_f(j, d);
	return j;
}
RZ_API PJ *pj_ki(PJ *j, const char *k, int i) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_i(j, i);
	return j;
}

RZ_API PJ *pj_ko(PJ *j, const char *k) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_o(j);
	return j;
}

RZ_API PJ *pj_ka(PJ *j, const char *k) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_a(j);
	return j;
}

RZ_API PJ *pj_ks(PJ *j, const char *k, const char *v) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_s(j, rz_str_get(v));
	return j;
}

RZ_API PJ *pj_kb(PJ *j, const char *k, bool v) {
	rz_return_val_if_fail(j && k, j);
	pj_k(j, k);
	pj_b(j, v);
	return j;
}

RZ_API PJ *pj_null(PJ *j) {
	rz_return_val_if_fail(j, j);
	pj_comma(j);
	pj_raw(j, "null");
	return j;
}

RZ_API PJ *pj_b(PJ *j, bool v) {
	rz_return_val_if_fail(j, j);
	pj_comma(j);
	pj_raw(j, rz_str_bool(v));
	return j;
}

/** Keep the escaping scratch buffer independent of the input size. Never split a UTF-8 sequence. */
static void pj_escape_limited(PJ *j, const char *s) {
	while (j->level >= 0 && *s) {
		size_t len = rz_str_nlen(s, 4096);
		if (len == 4096) {
			size_t start = len;
			while (len - start < 4 && ((ut8)s[start] & 0xc0) == 0x80) {
				start--;
			}
			// Four or more continuation bytes cannot straddle a valid sequence.
			if (len - start < 4) {
				len = start;
			}
		}
		char *escaped = rz_str_escape_utf8_for_json(s, (int)len);
		if (!escaped) {
			j->level = -1;
			return;
		}
		pj_raw(j, escaped);
		free(escaped);
		s += len;
	}
}

RZ_API PJ *pj_s(PJ *j, const char *k) {
	rz_return_val_if_fail(j && k, j);
	pj_comma(j);
	pj_raw(j, "\"");
	if (j->capacity) {
		pj_escape_limited(j, k);
		pj_raw(j, "\"");
		return j;
	}
	char *ek = rz_str_escape_utf8_for_json(k, -1);
	if (ek) {
		pj_raw(j, ek);
		free(ek);
	} else {
		eprintf("cannot escape string\n");
	}
	pj_raw(j, "\"");
	return j;
}

RZ_API PJ *pj_S(PJ *j, const char *k) {
	rz_return_val_if_fail(j && k, j);
	pj_comma(j);
	if (j->capacity) {
		pj_escape_limited(j, k);
		return j;
	}
	char *ek = rz_str_escape_utf8_for_json(k, -1);
	if (ek) {
		pj_raw(j, ek);
		free(ek);
	} else {
		eprintf("cannot escape string\n");
	}
	return j;
}

RZ_API PJ *pj_r(PJ *j, const ut8 *v, size_t v_len) {
	rz_return_val_if_fail(j && v, j);
	size_t i;
	pj_a(j);
	for (i = 0; i < v_len && j->level >= 0; i++) {
		pj_i(j, v[i]);
	}
	pj_end(j);
	return j;
}

RZ_API PJ *pj_kr(PJ *j, const char *k, const ut8 *v, size_t v_len) {
	rz_return_val_if_fail(j && k && v, j);
	pj_k(j, k);
	pj_r(j, v, v_len);
	return j;
}

RZ_API PJ *pj_j(PJ *j, const char *k) {
	rz_return_val_if_fail(j && k, j);
	if (*k) {
		pj_comma(j);
		pj_raw(j, k);
	}
	return j;
}

RZ_API PJ *pj_n(PJ *j, ut64 n) {
	rz_return_val_if_fail(j, j);
	pj_comma(j);
	char s[64] = { 0 };
	pj_raw(j, rz_strf(s, "%" PFMT64u, n));
	return j;
}

RZ_API PJ *pj_N(PJ *j, st64 n) {
	rz_return_val_if_fail(j, NULL);
	pj_comma(j);
	char s[64] = { 0 };
	pj_raw(j, rz_strf(s, "%" PFMT64d, n));
	return j;
}

/**
 * \brief Preserve non-finite values as strings, since JSON has no numeric representation for them.
 * \return false if \p d is finite and nothing was written
 */
static bool pj_non_finite(PJ *j, double d) {
	if (isnan(d)) {
		pj_raw(j, "\"NaN\"");
	} else if (isinf(d)) {
		pj_raw(j, d < 0 ? "\"-Infinity\"" : "\"Infinity\"");
	} else {
		return false;
	}
	return true;
}

/**
 * \brief Write a float using the round-trip precision of rz_num_float_to_str().
 *
 * Non-finite values use the same strings as pj_d().
 */
RZ_API PJ *pj_f(PJ *j, float f) {
	rz_return_val_if_fail(j, NULL);
	pj_comma(j);
	if (!pj_non_finite(j, f)) {
		char s[RZ_NUM_FLOAT_STR_SIZE];
		pj_raw(j, rz_num_float_to_str(s, sizeof(s), f));
	}
	return j;
}

/**
 * \brief Write a double using the round-trip precision of rz_num_double_to_str().
 *
 * JSON has no numeric representation for NaN or infinity. Preserve these as
 * the strings `"NaN"`, `"Infinity"` and `"-Infinity"`.
 */
RZ_API PJ *pj_d(PJ *j, double d) {
	rz_return_val_if_fail(j, NULL);
	pj_comma(j);
	if (!pj_non_finite(j, d)) {
		char s[RZ_NUM_FLOAT_STR_SIZE];
		pj_raw(j, rz_num_double_to_str(s, sizeof(s), d));
	}
	return j;
}

RZ_API PJ *pj_i(PJ *j, int i) {
	if (j) {
		pj_comma(j);
		char s[64] = { 0 };
		pj_raw(j, rz_strf(s, "%d", i));
	}
	return j;
}
