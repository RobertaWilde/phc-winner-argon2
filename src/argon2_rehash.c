/*
 * Argon2 parameter versioning and progressive rehash API.
 * See include/argon2_rehash.h for the documentation of the public
 * functions.
 *
 * This code is released under the same terms as the rest of the
 * package (CC0 1.0 / Apache 2.0, at your option).
 */

#include <stdio.h>
#include <string.h>

#include "argon2.h"
#include "argon2_rehash.h"

/* Decimal parser: consumes one or more digits into *out (uint32 range). */
static const char *parse_u32(const char *str, uint32_t *out) {
    unsigned long value = 0;

    if (*str < '0' || *str > '9') {
        return NULL;
    }
    while (*str >= '0' && *str <= '9') {
        value = value * 10 + (unsigned long)(*str - '0');
        if (value > UINT32_MAX) {
            return NULL;
        }
        str++;
    }
    *out = (uint32_t)value;
    return str;
}

/* Returns str advanced past prefix, or NULL if str does not start with it. */
static const char *expect(const char *str, const char *prefix) {
    size_t len = strlen(prefix);

    if (strncmp(str, prefix, len) != 0) {
        return NULL;
    }
    return str + len;
}

int argon2_extract_parameters(const char *encoded,
                              argon2_parameters *params) {
    const char *str;

    if (!encoded || !params) {
        return ARGON2_DECODING_FAIL;
    }
    memset(params, 0, sizeof(*params));

    str = expect(encoded, "$argon2");
    if (!str) {
        return ARGON2_DECODING_FAIL;
    }
    if (strncmp(str, "id", 2) == 0) {
        params->type = Argon2_id;
        str += 2;
    } else if (*str == 'i') {
        params->type = Argon2_i;
        str += 1;
    } else if (*str == 'd') {
        params->type = Argon2_d;
        str += 1;
    } else {
        return ARGON2_DECODING_FAIL;
    }

    str = expect(str, "$");
    if (!str) {
        return ARGON2_DECODING_FAIL;
    }

    /* Optional Argon2 version field, e.g. "v=19$". */
    if (strncmp(str, "v=", 2) == 0) {
        uint32_t ignored = 0;

        str = parse_u32(str + 2, &ignored);
        if (!str) {
            return ARGON2_DECODING_FAIL;
        }
        str = expect(str, "$");
        if (!str) {
            return ARGON2_DECODING_FAIL;
        }
    }

    str = expect(str, "m=");
    if (str) {
        str = parse_u32(str, &params->m_cost);
    }
    if (str) {
        str = expect(str, ",t=");
    }
    if (str) {
        str = parse_u32(str, &params->t_cost);
    }
    if (str) {
        str = expect(str, ",p=");
    }
    if (str) {
        str = parse_u32(str, &params->parallelism);
    }
    if (!str) {
        return ARGON2_DECODING_FAIL;
    }

    /* Optional parameter-set version bound by argon2_hash_versioned(). */
    params->version = ARGON2_KV_NONE;
    if (strncmp(str, ",kv=", 4) == 0) {
        str = parse_u32(str + 4, &params->version);
        if (!str) {
            return ARGON2_DECODING_FAIL;
        }
    }

    /* The parameter section must be terminated by the salt separator. */
    if (*str != '$') {
        return ARGON2_DECODING_FAIL;
    }
    return ARGON2_OK;
}

int argon2_needs_rehash(const char *encoded,
                        const argon2_parameters *current) {
    argon2_parameters actual;
    int rc;

    if (!current) {
        return ARGON2_INCORRECT_PARAMETER;
    }
    rc = argon2_extract_parameters(encoded, &actual);
    if (rc != ARGON2_OK) {
        return rc;
    }
    if (actual.version < current->version ||
        actual.m_cost < current->m_cost ||
        actual.t_cost < current->t_cost ||
        actual.parallelism < current->parallelism ||
        actual.type != current->type) {
        return 1;
    }
    return 0;
}

int argon2_hash_versioned(const argon2_parameters *params, const void *pwd,
                          size_t pwdlen, const void *salt, size_t saltlen,
                          size_t hashlen, char *encoded, size_t encodedlen) {
    char kv[16];
    char *param_end;
    size_t len;
    size_t kv_len;
    int rc;

    if (!params || !encoded) {
        return ARGON2_INCORRECT_PARAMETER;
    }

    rc = argon2_hash(params->t_cost, params->m_cost, params->parallelism,
                     pwd, pwdlen, salt, saltlen, NULL, hashlen, encoded,
                     encodedlen, params->type, ARGON2_VERSION_NUMBER);
    if (rc != ARGON2_OK) {
        return rc;
    }

    /* Bind the parameter-set version right after the "p=" field. */
    param_end = strstr(encoded, ",p=");
    if (!param_end) {
        return ARGON2_DECODING_FAIL;
    }
    param_end += 3;
    while (*param_end >= '0' && *param_end <= '9') {
        param_end++;
    }
    if (*param_end != '$') {
        return ARGON2_DECODING_FAIL;
    }

    kv_len = (size_t)sprintf(kv, ",kv=%lu", (unsigned long)params->version);
    len = strlen(encoded);
    if (len + kv_len + 1 > encodedlen) {
        return ARGON2_OUTPUT_TOO_SHORT;
    }
    memmove(param_end + kv_len, param_end, strlen(param_end) + 1);
    memcpy(param_end, kv, kv_len);
    return ARGON2_OK;
}

size_t argon2_versioned_encodedlen(const argon2_parameters *params,
                                   uint32_t saltlen, uint32_t hashlen) {
    if (!params) {
        return 0;
    }
    /* Room for the standard encoding plus ",kv=" and up to 10 digits. */
    return argon2_encodedlen(params->t_cost, params->m_cost,
                             params->parallelism, saltlen, hashlen,
                             params->type) +
           strlen(",kv=") + 10;
}

int argon2_verify_ex(const char *encoded, const void *pwd, size_t pwdlen,
                     const argon2_parameters *current, int *needs_rehash) {
    argon2_parameters actual;
    int rc;

    if (needs_rehash) {
        *needs_rehash = 0;
    }
    rc = argon2_extract_parameters(encoded, &actual);
    if (rc != ARGON2_OK) {
        return rc;
    }
    /* Verify with the type the hash was created with, not the current
     * one, so hashes from older parameter sets keep verifying. */
    rc = argon2_verify(encoded, pwd, pwdlen, actual.type);
    if (rc != ARGON2_OK) {
        return rc;
    }
    if (current && needs_rehash) {
        rc = argon2_needs_rehash(encoded, current);
        if (rc < 0) {
            return rc;
        }
        *needs_rehash = rc;
    }
    return ARGON2_OK;
}

int argon2_rehash_scan(const char *const *encoded_hashes, size_t count,
                        const argon2_parameters *current,
                        argon2_rehash_stats *stats) {
    size_t i;

    if (!current || !stats || (count > 0 && !encoded_hashes)) {
        return ARGON2_INCORRECT_PARAMETER;
    }
    memset(stats, 0, sizeof(*stats));
    stats->total = count;

    for (i = 0; i < count; i++) {
        int needs;

        if (!encoded_hashes[i]) {
            stats->invalid++;
            continue;
        }
        needs = argon2_needs_rehash(encoded_hashes[i], current);
        if (needs < 0) {
            stats->invalid++;
        } else if (needs) {
            stats->needs_upgrade++;
        } else {
            stats->up_to_date++;
        }
    }
    return ARGON2_OK;
}
