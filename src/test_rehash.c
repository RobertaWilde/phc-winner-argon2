/*
 * Acceptance tests for the parameter versioning / progressive rehash
 * API (include/argon2_rehash.h):
 *
 *   1. Three parameter sets (v1 weak, v2 intermediate, v3 current) plus
 *      legacy unversioned hashes are mixed in a mock database; the
 *      rehash statistics must report the exact proportion of hashes
 *      needing an upgrade against each of the three parameter sets.
 *   2. A progressive upgrade pass (verify at login, re-hash when weak)
 *      must leave every hash verifying, old-format and new-format
 *      alike, with the plain existing argon2_verify().
 *
 * This code is released under the same terms as the rest of the
 * package (CC0 1.0 / Apache 2.0, at your option).
 */

#include <stdio.h>
#include <string.h>

#include "argon2.h"
#include "argon2_rehash.h"

#define SALTLEN 16
#define HASHLEN 16
#define ENCODED_MAX 256
#define DB_SIZE 10

static int failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            failures++;                                                    \
        }                                                                  \
    } while (0)

/* The three parameter combinations under test. */
static const argon2_parameters params_v1 = {1, 32, 3, 4, Argon2_i};
static const argon2_parameters params_v2 = {2, 64, 3, 4, Argon2_i};
static const argon2_parameters params_v3 = {3, 256, 3, 4, Argon2_id};

static void make_password(char *out, size_t outlen, int user) {
    sprintf(out, "password-%d", user);
    (void)outlen;
}

static void make_salt(unsigned char *salt, int user) {
    memset(salt, 0xA0 + user, SALTLEN);
}

static void hash_versioned(char *out, const argon2_parameters *params,
                           int user) {
    char pwd[32];
    unsigned char salt[SALTLEN];
    int rc;

    make_password(pwd, sizeof(pwd), user);
    make_salt(salt, user);
    rc = argon2_hash_versioned(params, pwd, strlen(pwd), salt, SALTLEN,
                               HASHLEN, out, ENCODED_MAX);
    CHECK(rc == ARGON2_OK);
}

static void hash_legacy(char *out, int user) {
    char pwd[32];
    unsigned char salt[SALTLEN];
    int rc;

    make_password(pwd, sizeof(pwd), user);
    make_salt(salt, user);
    /* Legacy rows: hashed with the old weak costs, no version bound. */
    rc = argon2_hash(3, 32, 4, pwd, strlen(pwd), salt, SALTLEN, NULL,
                     HASHLEN, out, ENCODED_MAX, Argon2_i,
                     ARGON2_VERSION_NUMBER);
    CHECK(rc == ARGON2_OK);
}

static void check_stats(const char *const *db, size_t count,
                        const argon2_parameters *current, size_t up_to_date,
                        size_t needs_upgrade, size_t invalid) {
    argon2_rehash_stats stats;
    int rc;

    memset(&stats, 0, sizeof(stats));
    rc = argon2_rehash_scan(db, count, current, &stats);
    CHECK(rc == ARGON2_OK);
    CHECK(stats.total == count);
    CHECK(stats.up_to_date == up_to_date);
    CHECK(stats.needs_upgrade == needs_upgrade);
    CHECK(stats.invalid == invalid);
    CHECK(stats.up_to_date + stats.needs_upgrade + stats.invalid ==
          stats.total);
}

int main(void) {
    static char db[DB_SIZE][ENCODED_MAX];
    const char *db_view[DB_SIZE];
    char pwd[32];
    char legacy_copy[ENCODED_MAX];
    char v1_copy[ENCODED_MAX];
    char garbage[ENCODED_MAX];
    argon2_parameters extracted;
    size_t encoded_len;
    int rc;
    int i;
    int upgraded;
    int needs;

    /* --- build the mock database -------------------------------------
     * users 0..3: v1 (weak, versioned)     users 4..5: v2 (versioned)
     * user  6   : v3 (current)             users 7..9: legacy (no kv)
     */
    for (i = 0; i < DB_SIZE; i++) {
        if (i < 4) {
            hash_versioned(db[i], &params_v1, i);
        } else if (i < 6) {
            hash_versioned(db[i], &params_v2, i);
        } else if (i < 7) {
            hash_versioned(db[i], &params_v3, i);
        } else {
            hash_legacy(db[i], i);
        }
        db_view[i] = db[i];
    }

    /* --- parameter version is bound to the hash ---------------------- */
    CHECK(strstr(db[0], ",kv=1$") != NULL);
    CHECK(strstr(db[4], ",kv=2$") != NULL);
    CHECK(strstr(db[6], ",kv=3$") != NULL);
    CHECK(strstr(db[7], ",kv=") == NULL);

    rc = argon2_extract_parameters(db[4], &extracted);
    CHECK(rc == ARGON2_OK);
    CHECK(extracted.version == 2);
    CHECK(extracted.m_cost == 64);
    CHECK(extracted.t_cost == 3);
    CHECK(extracted.parallelism == 4);
    CHECK(extracted.type == Argon2_i);

    rc = argon2_extract_parameters(db[7], &extracted);
    CHECK(rc == ARGON2_OK);
    CHECK(extracted.version == ARGON2_KV_NONE);

    encoded_len = argon2_versioned_encodedlen(&params_v3, SALTLEN, HASHLEN);
    CHECK(encoded_len > strlen(db[6]));
    CHECK(encoded_len <= ENCODED_MAX);

    /* --- exact upgrade proportions for all 3 parameter sets ---------- */
    check_stats(db_view, DB_SIZE, &params_v1, 6, 4, 0);
    check_stats(db_view, DB_SIZE, &params_v2, 2, 8, 0);
    check_stats(db_view, DB_SIZE, &params_v3, 1, 9, 0);

    /* malformed rows are counted, not fatal */
    strcpy(garbage, "this-is-not-an-argon2-hash");
    db_view[9] = garbage;
    check_stats(db_view, DB_SIZE, &params_v3, 1, 8, 1);
    db_view[9] = db[9];

    /* --- existing verification accepts both old and new hashes ------- */
    strcpy(legacy_copy, db[7]);
    strcpy(v1_copy, db[0]);
    for (i = 0; i < DB_SIZE; i++) {
        make_password(pwd, sizeof(pwd), i);
        rc = argon2_verify(db[i], pwd, strlen(pwd),
                           i == 6 ? Argon2_id : Argon2_i);
        CHECK(rc == ARGON2_OK);
    }

    /* --- progressive upgrade at login time --------------------------- */
    upgraded = 0;
    for (i = 0; i < DB_SIZE; i++) {
        unsigned char salt[SALTLEN];

        make_password(pwd, sizeof(pwd), i);
        needs = -1;
        rc = argon2_verify_ex(db[i], pwd, strlen(pwd), &params_v3, &needs);
        CHECK(rc == ARGON2_OK);
        if (needs == 1) {
            make_salt(salt, 100 + i);
            rc = argon2_hash_versioned(&params_v3, pwd, strlen(pwd), salt,
                                       SALTLEN, HASHLEN, db[i],
                                       ENCODED_MAX);
            CHECK(rc == ARGON2_OK);
            upgraded++;
        } else {
            CHECK(needs == 0);
        }
    }
    CHECK(upgraded == 9);

    /* after the pass, nothing is left to upgrade */
    check_stats(db_view, DB_SIZE, &params_v3, DB_SIZE, 0, 0);

    /* upgraded hashes verify with the existing argon2_verify() */
    for (i = 0; i < DB_SIZE; i++) {
        make_password(pwd, sizeof(pwd), i);
        rc = argon2_verify(db[i], pwd, strlen(pwd), Argon2_id);
        CHECK(rc == ARGON2_OK);
        rc = argon2_verify(db[i], "wrong-password", 14, Argon2_id);
        CHECK(rc == ARGON2_VERIFY_MISMATCH);
    }

    /* untouched old-format hashes still verify after the upgrade */
    make_password(pwd, sizeof(pwd), 7);
    rc = argon2_verify(legacy_copy, pwd, strlen(pwd), Argon2_i);
    CHECK(rc == ARGON2_OK);
    needs = -1;
    rc = argon2_verify_ex(legacy_copy, pwd, strlen(pwd), &params_v3, &needs);
    CHECK(rc == ARGON2_OK);
    CHECK(needs == 1);

    make_password(pwd, sizeof(pwd), 0);
    rc = argon2_verify(v1_copy, pwd, strlen(pwd), Argon2_i);
    CHECK(rc == ARGON2_OK);
    rc = argon2_verify(v1_copy, "wrong-password", 14, Argon2_i);
    CHECK(rc == ARGON2_VERIFY_MISMATCH);

    /* --- error handling ---------------------------------------------- */
    CHECK(argon2_extract_parameters(garbage, &extracted) ==
          ARGON2_DECODING_FAIL);
    CHECK(argon2_needs_rehash(garbage, &params_v3) < 0);
    CHECK(argon2_verify_ex(garbage, pwd, strlen(pwd), &params_v3, &needs) ==
          ARGON2_DECODING_FAIL);

    if (failures > 0) {
        printf("rehash tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("rehash tests: all passed\n");
    return 0;
}
