/*
 * Process-wide memory admission control for Argon2.
 *
 * The live table is keyed by task id. It records the estimated memory cost,
 * the number of bytes currently charged to the budget, and the task state.
 * Queue positions are derived in submission order when the table is sampled.
 */

#include <stdlib.h>
#include <string.h>

#include "argon2.h"
#include "core.h"
#include "memory_budget.h"

#if defined(ARGON2_NO_THREADS)
typedef int budget_mutex_t;
typedef int budget_cond_t;
#define BUDGET_MUTEX_INITIALIZER 0
#define BUDGET_COND_INITIALIZER 0

static void budget_mutex_lock(budget_mutex_t *mutex) { (void)mutex; }
static void budget_mutex_unlock(budget_mutex_t *mutex) { (void)mutex; }
static void budget_cond_broadcast(budget_cond_t *cond) { (void)cond; }
#elif defined(_WIN32)
#include <windows.h>

typedef SRWLOCK budget_mutex_t;
typedef CONDITION_VARIABLE budget_cond_t;
#define BUDGET_MUTEX_INITIALIZER SRWLOCK_INIT
#define BUDGET_COND_INITIALIZER CONDITION_VARIABLE_INIT

static void budget_mutex_lock(budget_mutex_t *mutex) {
    AcquireSRWLockExclusive(mutex);
}
static void budget_mutex_unlock(budget_mutex_t *mutex) {
    ReleaseSRWLockExclusive(mutex);
}
static int budget_cond_wait(budget_cond_t *cond, budget_mutex_t *mutex) {
    return SleepConditionVariableSRW(cond, mutex, INFINITE, 0) ? 0 : -1;
}
static void budget_cond_broadcast(budget_cond_t *cond) {
    WakeAllConditionVariable(cond);
}
#else
#include <pthread.h>

typedef pthread_mutex_t budget_mutex_t;
typedef pthread_cond_t budget_cond_t;
#define BUDGET_MUTEX_INITIALIZER PTHREAD_MUTEX_INITIALIZER
#define BUDGET_COND_INITIALIZER PTHREAD_COND_INITIALIZER

static void budget_mutex_lock(budget_mutex_t *mutex) {
    (void)pthread_mutex_lock(mutex);
}
static void budget_mutex_unlock(budget_mutex_t *mutex) {
    (void)pthread_mutex_unlock(mutex);
}
static int budget_cond_wait(budget_cond_t *cond, budget_mutex_t *mutex) {
    return pthread_cond_wait(cond, mutex);
}
static void budget_cond_broadcast(budget_cond_t *cond) {
    (void)pthread_cond_broadcast(cond);
}
#endif

typedef struct budget_task {
    uint64_t task_id;
    uint64_t memory_cost;
    uint64_t occupied;
    uint32_t state;

    struct budget_task *all_prev;
    struct budget_task *all_next;
    struct budget_task *hash_next;
    struct budget_task *queue_prev;
    struct budget_task *queue_next;
} budget_task;

static budget_mutex_t budget_mutex = BUDGET_MUTEX_INITIALIZER;
static budget_cond_t budget_cond = BUDGET_COND_INITIALIZER;

static uint64_t budget_limit = ARGON2_MEMORY_BUDGET_UNLIMITED;
static uint64_t budget_used = 0;
static uint32_t budget_active_count = 0;
static uint32_t budget_queued_count = 0;
static argon2_memory_policy budget_policy = ARGON2_MEMORY_POLICY_WAIT;

static budget_task *budget_all_head = NULL;
static budget_task *budget_all_tail = NULL;
static budget_task *budget_queue_head = NULL;
static budget_task *budget_queue_tail = NULL;

static budget_task **budget_buckets = NULL;
static size_t budget_bucket_count = 0;
static size_t budget_task_count = 0;

static uint64_t budget_next_auto_id = 1;

static size_t budget_hash(uint64_t task_id, size_t bucket_count) {
    task_id ^= task_id >> 33;
    task_id *= UINT64_C(0xFF51AFD7ED558CCD);
    task_id ^= task_id >> 33;
    task_id *= UINT64_C(0xC4CEB9FE1A85EC53);
    task_id ^= task_id >> 33;
    return (size_t)(task_id % (uint64_t)bucket_count);
}

static budget_task *budget_find_locked(uint64_t task_id) {
    budget_task *task;
    size_t bucket;

    if (budget_bucket_count == 0) {
        return NULL;
    }

    bucket = budget_hash(task_id, budget_bucket_count);
    task = budget_buckets[bucket];
    while (task != NULL) {
        if (task->task_id == task_id) {
            return task;
        }
        task = task->hash_next;
    }
    return NULL;
}

static int budget_rehash_locked(size_t new_count) {
    budget_task **new_buckets;
    budget_task *task;
    size_t bucket;

    new_buckets = (budget_task **)calloc(new_count, sizeof(budget_task *));
    if (new_buckets == NULL) {
        return -1;
    }

    task = budget_all_head;
    while (task != NULL) {
        bucket = budget_hash(task->task_id, new_count);
        task->hash_next = new_buckets[bucket];
        new_buckets[bucket] = task;
        task = task->all_next;
    }

    free(budget_buckets);
    budget_buckets = new_buckets;
    budget_bucket_count = new_count;
    return 0;
}

static int budget_prepare_table_locked(void) {
    if (budget_bucket_count == 0) {
        if (budget_rehash_locked(64) != 0) {
            return -1;
        }
    }

    if ((budget_task_count + 1) * 4 > budget_bucket_count * 3) {
        if (budget_rehash_locked(budget_bucket_count * 2) != 0) {
            return -1;
        }
    }
    return 0;
}

static int budget_insert_locked(budget_task *task) {
    size_t bucket;

    if (budget_prepare_table_locked() != 0) {
        return -1;
    }

    bucket = budget_hash(task->task_id, budget_bucket_count);
    task->hash_next = budget_buckets[bucket];
    budget_buckets[bucket] = task;

    task->all_prev = budget_all_tail;
    task->all_next = NULL;
    if (budget_all_tail != NULL) {
        budget_all_tail->all_next = task;
    } else {
        budget_all_head = task;
    }
    budget_all_tail = task;

    budget_task_count++;
    return 0;
}

static void budget_remove_locked(budget_task *task) {
    budget_task **link;
    size_t bucket;

    bucket = budget_hash(task->task_id, budget_bucket_count);
    link = &budget_buckets[bucket];
    while (*link != NULL) {
        if (*link == task) {
            *link = task->hash_next;
            break;
        }
        link = &(*link)->hash_next;
    }

    if (task->all_prev != NULL) {
        task->all_prev->all_next = task->all_next;
    } else {
        budget_all_head = task->all_next;
    }
    if (task->all_next != NULL) {
        task->all_next->all_prev = task->all_prev;
    } else {
        budget_all_tail = task->all_prev;
    }

    budget_task_count--;
    free(task);
}

#if !defined(ARGON2_NO_THREADS)
static void budget_queue_append_locked(budget_task *task) {
    task->queue_prev = budget_queue_tail;
    task->queue_next = NULL;
    if (budget_queue_tail != NULL) {
        budget_queue_tail->queue_next = task;
    } else {
        budget_queue_head = task;
    }
    budget_queue_tail = task;
}
#endif

static void budget_queue_remove_locked(budget_task *task) {
    if (task->queue_prev != NULL) {
        task->queue_prev->queue_next = task->queue_next;
    } else {
        budget_queue_head = task->queue_next;
    }
    if (task->queue_next != NULL) {
        task->queue_next->queue_prev = task->queue_prev;
    } else {
        budget_queue_tail = task->queue_prev;
    }
    task->queue_prev = NULL;
    task->queue_next = NULL;
}

static int budget_fits_locked(uint64_t memory_cost) {
    if (budget_used > budget_limit) {
        return 0;
    }
    return memory_cost <= budget_limit - budget_used;
}

static void budget_activate_locked(budget_task *task) {
    task->state = ARGON2_MEMORY_TASK_ACTIVE;
    task->occupied = task->memory_cost;
    if (task->memory_cost != 0) {
        budget_used += task->memory_cost;
    }
    budget_active_count++;
}

static void budget_promote_queue_locked(void) {
    while (budget_queue_head != NULL &&
           budget_fits_locked(budget_queue_head->memory_cost)) {
        budget_task *task = budget_queue_head;
        budget_queue_remove_locked(task);
        budget_queued_count--;
        budget_activate_locked(task);
    }
    budget_cond_broadcast(&budget_cond);
}

static int budget_submit_locked(uint64_t task_id, uint64_t memory_cost,
                                argon2_memory_policy policy) {
    budget_task *task;
#if !defined(ARGON2_NO_THREADS)
    int result;
#endif

    if (policy != ARGON2_MEMORY_POLICY_WAIT &&
        policy != ARGON2_MEMORY_POLICY_REJECT) {
        return ARGON2_INCORRECT_PARAMETER;
    }

    if (budget_find_locked(task_id) != NULL) {
        return ARGON2_MEMORY_TASK_DUPLICATE;
    }

    if (memory_cost > budget_limit) {
        return ARGON2_MEMORY_BUDGET_EXCEEDED;
    }

    if (memory_cost == 0) {
        task = (budget_task *)calloc(1, sizeof(budget_task));
        if (task == NULL) {
            return ARGON2_MEMORY_ALLOCATION_ERROR;
        }
        task->task_id = task_id;
        task->memory_cost = 0;
        if (budget_insert_locked(task) != 0) {
            free(task);
            return ARGON2_MEMORY_ALLOCATION_ERROR;
        }
        budget_activate_locked(task);
        return ARGON2_OK;
    }

    if (policy == ARGON2_MEMORY_POLICY_REJECT) {
        if (budget_queue_head != NULL || !budget_fits_locked(memory_cost)) {
            return ARGON2_MEMORY_BUDGET_EXCEEDED;
        }
        task = (budget_task *)calloc(1, sizeof(budget_task));
        if (task == NULL) {
            return ARGON2_MEMORY_ALLOCATION_ERROR;
        }
        task->task_id = task_id;
        task->memory_cost = memory_cost;
        if (budget_insert_locked(task) != 0) {
            free(task);
            return ARGON2_MEMORY_ALLOCATION_ERROR;
        }
        budget_activate_locked(task);
        return ARGON2_OK;
    }

    if (budget_queue_head == NULL && budget_fits_locked(memory_cost)) {
        task = (budget_task *)calloc(1, sizeof(budget_task));
        if (task == NULL) {
            return ARGON2_MEMORY_ALLOCATION_ERROR;
        }
        task->task_id = task_id;
        task->memory_cost = memory_cost;
        if (budget_insert_locked(task) != 0) {
            free(task);
            return ARGON2_MEMORY_ALLOCATION_ERROR;
        }
        budget_activate_locked(task);
        return ARGON2_OK;
    }

#if defined(ARGON2_NO_THREADS)
    return ARGON2_MEMORY_BUDGET_EXCEEDED;
#else
    task = (budget_task *)calloc(1, sizeof(budget_task));
    if (task == NULL) {
        return ARGON2_MEMORY_ALLOCATION_ERROR;
    }
    task->task_id = task_id;
    task->memory_cost = memory_cost;
    task->state = ARGON2_MEMORY_TASK_QUEUED;
    if (budget_insert_locked(task) != 0) {
        free(task);
        return ARGON2_MEMORY_ALLOCATION_ERROR;
    }
    budget_queue_append_locked(task);
    budget_queued_count++;

    result = ARGON2_OK;
    while (task->state == ARGON2_MEMORY_TASK_QUEUED) {
        if (budget_cond_wait(&budget_cond, &budget_mutex) != 0) {
            result = ARGON2_THREAD_FAIL;
            break;
        }
    }
    if (result != ARGON2_OK) {
        if (task->state == ARGON2_MEMORY_TASK_QUEUED) {
            budget_queue_remove_locked(task);
            budget_queued_count--;
        } else if (task->state == ARGON2_MEMORY_TASK_ACTIVE) {
            if (task->occupied != 0) {
                budget_used -= task->occupied;
            }
            budget_active_count--;
        }
        budget_remove_locked(task);
    }
    return result;
#endif
}

int argon2_memory_budget_init(uint64_t limit_bytes) {
    int result = ARGON2_OK;

    budget_mutex_lock(&budget_mutex);
    if (budget_task_count != 0) {
        result = ARGON2_MEMORY_BUDGET_BUSY;
    } else {
        budget_limit = limit_bytes;
        budget_used = 0;
        budget_policy = ARGON2_MEMORY_POLICY_WAIT;
    }
    budget_mutex_unlock(&budget_mutex);
    return result;
}

int argon2_memory_budget_set_limit(uint64_t limit_bytes) {
    budget_mutex_lock(&budget_mutex);
    budget_limit = limit_bytes;
    budget_promote_queue_locked();
    budget_mutex_unlock(&budget_mutex);
    return ARGON2_OK;
}

uint64_t argon2_memory_budget_limit(void) {
    uint64_t result;

    budget_mutex_lock(&budget_mutex);
    result = budget_limit;
    budget_mutex_unlock(&budget_mutex);
    return result;
}

uint64_t argon2_memory_budget_used(void) {
    uint64_t result;

    budget_mutex_lock(&budget_mutex);
    result = budget_used;
    budget_mutex_unlock(&budget_mutex);
    return result;
}

void argon2_memory_budget_set_policy(argon2_memory_policy policy) {
    if (policy != ARGON2_MEMORY_POLICY_WAIT &&
        policy != ARGON2_MEMORY_POLICY_REJECT) {
        return;
    }

    budget_mutex_lock(&budget_mutex);
    budget_policy = policy;
    budget_mutex_unlock(&budget_mutex);
}

argon2_memory_policy argon2_memory_budget_get_policy(void) {
    argon2_memory_policy result;

    budget_mutex_lock(&budget_mutex);
    result = budget_policy;
    budget_mutex_unlock(&budget_mutex);
    return result;
}

uint64_t argon2_memory_cost_estimate(uint32_t m_cost, uint32_t lanes) {
    uint64_t memory_blocks;
    uint64_t segment_length;
    uint64_t lanes_and_slices;

    if (m_cost == 0 || lanes == 0) {
        return 0;
    }

    memory_blocks = (uint64_t)m_cost;
    lanes_and_slices = (uint64_t)lanes * ARGON2_SYNC_POINTS;

    if (memory_blocks < UINT64_C(2) * lanes_and_slices) {
        memory_blocks = UINT64_C(2) * lanes_and_slices;
    }

    segment_length = memory_blocks / lanes_and_slices;
    memory_blocks = segment_length * lanes_and_slices;

    return memory_blocks * (uint64_t)ARGON2_BLOCK_SIZE;
}

uint32_t argon2_memory_budget_parallelism(uint64_t memory_cost) {
    uint64_t limit;
    uint64_t parallelism;

    if (memory_cost == 0) {
        return UINT32_MAX;
    }

    budget_mutex_lock(&budget_mutex);
    limit = budget_limit;
    budget_mutex_unlock(&budget_mutex);

    if (limit == ARGON2_MEMORY_BUDGET_UNLIMITED) {
        return UINT32_MAX;
    }
    if (limit < memory_cost) {
        return 0;
    }

    parallelism = limit / memory_cost;
    if (parallelism > UINT64_C(0xFFFFFFFF)) {
        return UINT32_MAX;
    }
    return (uint32_t)parallelism;
}

int argon2_memory_budget_submit(uint64_t task_id, uint64_t memory_cost,
                                argon2_memory_policy policy) {
    int result;

    budget_mutex_lock(&budget_mutex);
    result = budget_submit_locked(task_id, memory_cost, policy);
    budget_mutex_unlock(&budget_mutex);
    return result;
}

int argon2_memory_budget_submit_auto(uint64_t memory_cost,
                                     argon2_memory_policy policy,
                                     uint64_t *task_id) {
    int result;
    uint64_t candidate;

    if (task_id == NULL) {
        return ARGON2_INCORRECT_PARAMETER;
    }

    budget_mutex_lock(&budget_mutex);
    do {
        candidate = budget_next_auto_id++;
    } while (budget_find_locked(candidate) != NULL);

    result = budget_submit_locked(candidate, memory_cost, policy);
    if (result == ARGON2_OK) {
        *task_id = candidate;
    }
    budget_mutex_unlock(&budget_mutex);
    return result;
}

int argon2_memory_budget_release(uint64_t task_id) {
    budget_task *task;
    int result = ARGON2_OK;

    budget_mutex_lock(&budget_mutex);
    task = budget_find_locked(task_id);
    if (task == NULL) {
        result = ARGON2_MEMORY_TASK_NOT_FOUND;
    } else if (task->state != ARGON2_MEMORY_TASK_ACTIVE) {
        result = ARGON2_MEMORY_TASK_NOT_ACTIVE;
    } else {
        if (task->occupied != 0) {
            budget_used -= task->occupied;
        }
        budget_active_count--;
        budget_remove_locked(task);
        budget_promote_queue_locked();
    }
    budget_mutex_unlock(&budget_mutex);
    return result;
}

size_t argon2_memory_budget_snapshot(argon2_memory_task_info *tasks,
                                     size_t capacity) {
    budget_task *task;
    size_t total = 0;
    size_t copied = 0;
    uint32_t queue_position = 0;

    budget_mutex_lock(&budget_mutex);
    task = budget_all_head;
    while (task != NULL) {
        if (task->state == ARGON2_MEMORY_TASK_QUEUED) {
            queue_position++;
        }

        if (tasks != NULL && copied < capacity) {
            tasks[copied].task_id = task->task_id;
            tasks[copied].memory_cost = task->memory_cost;
            tasks[copied].occupied = task->occupied;
            tasks[copied].queue_position =
                task->state == ARGON2_MEMORY_TASK_QUEUED ? queue_position : 0;
            tasks[copied].state = task->state;
            copied++;
        }

        total++;
        task = task->all_next;
    }
    budget_mutex_unlock(&budget_mutex);
    return total;
}
