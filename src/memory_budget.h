/*
 * Internal admission-control helpers for Argon2 hashing.
 */

#ifndef ARGON2_MEMORY_BUDGET_H
#define ARGON2_MEMORY_BUDGET_H

#include "argon2.h"

/*
 * Acquire a reservation with an automatically generated task id. The returned
 * id must be passed to argon2_memory_budget_release().
 */
int argon2_memory_budget_submit_auto(uint64_t memory_cost,
                                     argon2_memory_policy policy,
                                     uint64_t *task_id);

#endif
