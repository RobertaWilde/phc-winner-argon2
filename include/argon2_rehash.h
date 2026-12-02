/*
 * Argon2 parameter versioning and progressive rehash API.
 *
 * Binds a parameter-set version ("kv") to each encoded hash, detects
 * hashes computed with weaker/older parameters, and supports
 * progressive (login-time) upgrades while staying fully compatible
 * with the existing argon2_verify() flow:
 *
 *   - hashes produced by argon2_hash_versioned() carry ",kv=N" in the
 *     parameter section and still verify with plain argon2_verify();
 *   - legacy hashes without a kv field verify with every function in
 *     this header and are reported as "needs upgrade" whenever the
 *     current parameter set declares a version > 0 or stronger costs.
 *
 * This code is released under the same terms as the rest of the
 * package (CC0 1.0 / Apache 2.0, at your option).
 */

#ifndef ARGON2_REHASH_H
#define ARGON2_REHASH_H

#include "argon2.h"

#if defined(__cplusplus)
extern "C" {
#endif

/* Parameter-set version of legacy hashes that carry no kv field. */
#define ARGON2_KV_NONE UINT32_C(0)

/*
 * A named parameter set. `version` identifies the set as a whole and is
 * bound into the encoded hash; the cost fields are what actually gets
 * enforced when deciding whether an old hash is too weak.
 */
typedef struct Argon2_parameters {
    uint32_t version;     /* parameter-set version, 0 = legacy/unversioned */
    uint32_t m_cost;      /* memory cost, in kibibytes */
    uint32_t t_cost;      /* number of passes */
    uint32_t parallelism; /* lanes / threads */
    argon2_type type;     /* Argon2_d, Argon2_i or Argon2_id */
} argon2_parameters;

/* Aggregate result of scanning a collection of encoded hashes. */
typedef struct Argon2_rehash_stats {
    size_t total;         /* number of hashes scanned */
    size_t up_to_date;    /* hashes matching or exceeding `current` */
    size_t needs_upgrade; /* hashes weaker/older than `current` */
    size_t invalid;       /* entries that could not be parsed */
} argon2_rehash_stats;

/*
 * Hashes `pwd` with the given parameter set and writes an encoded hash
 * that binds params->version into the parameter section as ",kv=N".
 *
 * `encoded` must hold at least argon2_versioned_encodedlen() bytes.
 *
 * @return ARGON2_OK on success, an Argon2 error code otherwise
 */
ARGON2_PUBLIC int argon2_hash_versioned(const argon2_parameters *params,
                                        const void *pwd, size_t pwdlen,
                                        const void *salt, size_t saltlen,
                                        size_t hashlen, char *encoded,
                                        size_t encodedlen);

/*
 * Size (including the terminating NUL) of an encoded hash produced by
 * argon2_hash_versioned() for the given parameter set and salt/hash
 * lengths.
 */
ARGON2_PUBLIC size_t
argon2_versioned_encodedlen(const argon2_parameters *params,
                            uint32_t saltlen, uint32_t hashlen);

/*
 * Extracts the parameter set bound to an encoded hash. Hashes without a
 * kv field report version ARGON2_KV_NONE.
 *
 * @return ARGON2_OK on success, ARGON2_DECODING_FAIL on malformed input
 */
ARGON2_PUBLIC int argon2_extract_parameters(const char *encoded,
                                            argon2_parameters *params);

/*
 * Decides whether `encoded` was computed with parameters weaker or
 * older than `current`. A hash needs rehashing when its bound version
 * is lower than current->version, or any of its cost parameters is
 * lower than the current one, or its Argon2 type differs.
 *
 * @return 1 if the hash should be re-computed, 0 if it is up to date,
 *         or a (negative) Argon2 error code if `encoded` is malformed
 */
ARGON2_PUBLIC int argon2_needs_rehash(const char *encoded,
                                      const argon2_parameters *current);

/*
 * Verifies `pwd` against `encoded`, regardless of the Argon2 type the
 * hash was created with (the type is read from the encoded string, so
 * hashes from older parameter sets keep verifying after the current
 * set switches to a different type).
 *
 * If `needs_rehash` is non-NULL and verification succeeds, it is set to
 * 1 when the hash uses weaker/older parameters than `current` (or to 0
 * otherwise); the caller should then re-hash the password with
 * argon2_hash_versioned() and replace the stored hash. `current` may be
 * NULL if no rehash check is desired.
 *
 * @return ARGON2_OK if the password matches, ARGON2_VERIFY_MISMATCH if
 *         it does not, or another Argon2 error code
 */
ARGON2_PUBLIC int argon2_verify_ex(const char *encoded, const void *pwd,
                                   size_t pwdlen,
                                   const argon2_parameters *current,
                                   int *needs_rehash);

/*
 * Scans `count` encoded hashes and counts how many are up to date, how
 * many were computed with weaker/older parameters than `current`, and
 * how many are malformed. This answers "which fraction of the database
 * needs re-hashing?" without touching any password.
 *
 * @return ARGON2_OK on success (individual malformed hashes are counted
 *         in stats->invalid, they do not fail the scan)
 */
ARGON2_PUBLIC int argon2_rehash_scan(const char *const *encoded_hashes,
                                      size_t count,
                                      const argon2_parameters *current,
                                      argon2_rehash_stats *stats);

#if defined(__cplusplus)
}
#endif

#endif /* ARGON2_REHASH_H */
