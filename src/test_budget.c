/*
 * Admission-control tests for Argon2 memory budgeting.
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "argon2.h"

#if !defined(ARGON2_NO_THREADS)
#include <pthread.h>
#endif

#define COST UINT64_C(8192)

static void reset_budget(uint64_t limit, argon2_memory_policy policy) {
    int result = argon2_memory_budget_init(limit);
    assert(result == ARGON2_OK);
    argon2_memory_budget_set_policy(policy);
}

static void test_cost_estimate(void) {
    uint64_t estimate;

    estimate = argon2_memory_cost_estimate(0, 1);
    assert(estimate == 0);

    estimate = argon2_memory_cost_estimate(8, 1);
    assert(estimate == UINT64_C(8192));

    estimate = argon2_memory_cost_estimate(9, 1);
    assert(estimate == UINT64_C(8192));

    estimate = argon2_memory_cost_estimate(256, 2);
    assert(estimate == UINT64_C(262144));

    estimate = argon2_memory_cost_estimate(10, 3);
    assert(estimate == UINT64_C(24576));

    printf("Memory cost estimation: PASS\n");
}

static void test_single_task_over_budget(void) {
    int result;

    reset_budget(COST / 2, ARGON2_MEMORY_POLICY_WAIT);

    result = argon2_memory_budget_submit(1, COST, ARGON2_MEMORY_POLICY_WAIT);
    assert(result == ARGON2_MEMORY_BUDGET_EXCEEDED);
    assert(argon2_memory_budget_used() == 0);
    assert(argon2_memory_budget_snapshot(NULL, 0) == 0);

    printf("Single task larger than budget: PASS\n");
}

static void test_budget_exactly_used(void) {
    int result;

    reset_budget(2 * COST, ARGON2_MEMORY_POLICY_REJECT);

    result = argon2_memory_budget_submit(2, COST, ARGON2_MEMORY_POLICY_REJECT);
    assert(result == ARGON2_OK);
    assert(argon2_memory_budget_used() == COST);

    result = argon2_memory_budget_submit(3, COST, ARGON2_MEMORY_POLICY_REJECT);
    assert(result == ARGON2_OK);
    assert(argon2_memory_budget_used() == 2 * COST);

    result = argon2_memory_budget_submit(4, COST, ARGON2_MEMORY_POLICY_REJECT);
    assert(result == ARGON2_MEMORY_BUDGET_EXCEEDED);
    assert(argon2_memory_budget_used() == 2 * COST);

    result = argon2_memory_budget_release(2);
    assert(result == ARGON2_OK);
    result = argon2_memory_budget_release(3);
    assert(result == ARGON2_OK);
    assert(argon2_memory_budget_used() == 0);

    printf("Budget exactly used: PASS\n");
}

static void test_zero_cost_task(void) {
    argon2_memory_task_info task;
    int result;
    size_t count;

    reset_budget(0, ARGON2_MEMORY_POLICY_REJECT);

    result =
        argon2_memory_budget_submit(5, 0, ARGON2_MEMORY_POLICY_REJECT);
    assert(result == ARGON2_OK);
    assert(argon2_memory_budget_used() == 0);

    count = argon2_memory_budget_snapshot(&task, 1);
    assert(count == 1);
    assert(task.task_id == 5);
    assert(task.memory_cost == 0);
    assert(task.occupied == 0);
    assert(task.queue_position == 0);
    assert(task.state == ARGON2_MEMORY_TASK_ACTIVE);

    result = argon2_memory_budget_release(5);
    assert(result == ARGON2_OK);
    assert(argon2_memory_budget_snapshot(NULL, 0) == 0);

    printf("Zero-cost task: PASS\n");
}

#if !defined(ARGON2_NO_THREADS)
typedef struct SubmitArgs {
    uint64_t task_id;
    uint64_t cost;
    argon2_memory_policy policy;
    int result;
} SubmitArgs;

static void *submit_thread(void *opaque) {
    SubmitArgs *args = (SubmitArgs *)opaque;
    args->result =
        argon2_memory_budget_submit(args->task_id, args->cost, args->policy);
    return NULL;
}

typedef struct HashArgs {
    int result;
    unsigned char hash[32];
} HashArgs;

static void *hash_thread(void *opaque) {
    HashArgs *args = (HashArgs *)opaque;
    char salt[9] = "somesalt";

    args->result = argon2id_hash_raw(1, 64, 1, "password", 8, salt, 8,
                                     args->hash, 32);
    return NULL;
}

static void wait_for_task_count(size_t expected) {
    size_t count;
    size_t spin;

    spin = 0;
    do {
        count = argon2_memory_budget_snapshot(NULL, 0);
        if (count == expected) {
            return;
        }
        spin++;
    } while (spin < 10000000);

    assert(count == expected);
}

static void test_waiter_and_queue_positions(void) {
    argon2_memory_task_info tasks[3];
    SubmitArgs second;
    SubmitArgs third;
    pthread_t second_thread;
    pthread_t third_thread;
    int result;
    size_t count;

    reset_budget(COST, ARGON2_MEMORY_POLICY_WAIT);

    result = argon2_memory_budget_submit(10, COST, ARGON2_MEMORY_POLICY_WAIT);
    assert(result == ARGON2_OK);

    second.task_id = 11;
    second.cost = COST;
    second.policy = ARGON2_MEMORY_POLICY_WAIT;
    second.result = ARGON2_OK;
    assert(pthread_create(&second_thread, NULL, submit_thread, &second) == 0);
    wait_for_task_count(2);

    third.task_id = 12;
    third.cost = COST;
    third.policy = ARGON2_MEMORY_POLICY_WAIT;
    third.result = ARGON2_OK;
    assert(pthread_create(&third_thread, NULL, submit_thread, &third) == 0);
    wait_for_task_count(3);

    count = argon2_memory_budget_snapshot(tasks, 3);
    assert(count == 3);
    assert(tasks[0].task_id == 10);
    assert(tasks[0].state == ARGON2_MEMORY_TASK_ACTIVE);
    assert(tasks[1].task_id == 11);
    assert(tasks[1].queue_position == 1);
    assert(tasks[2].task_id == 12);
    assert(tasks[2].queue_position == 2);

    result = argon2_memory_budget_release(10);
    assert(result == ARGON2_OK);
    assert(pthread_join(second_thread, NULL) == 0);
    assert(second.result == ARGON2_OK);

    count = argon2_memory_budget_snapshot(tasks, 3);
    assert(count == 2);
    assert(tasks[0].task_id == 11);
    assert(tasks[0].state == ARGON2_MEMORY_TASK_ACTIVE);
    assert(tasks[1].task_id == 12);
    assert(tasks[1].queue_position == 1);

    result = argon2_memory_budget_release(11);
    assert(result == ARGON2_OK);
    assert(pthread_join(third_thread, NULL) == 0);
    assert(third.result == ARGON2_OK);

    result = argon2_memory_budget_release(12);
    assert(result == ARGON2_OK);
    assert(argon2_memory_budget_used() == 0);

    printf("FIFO queue and queue positions: PASS\n");
}

#define DUPLICATE_THREADS 8

static void test_concurrent_duplicate_submit(void) {
    SubmitArgs args[DUPLICATE_THREADS];
    pthread_t threads[DUPLICATE_THREADS];
    int ok_count = 0;
    int duplicate_count = 0;
    int i;
    int result;

    reset_budget(COST, ARGON2_MEMORY_POLICY_REJECT);

    for (i = 0; i < DUPLICATE_THREADS; i++) {
        args[i].task_id = 20;
        args[i].cost = COST;
        args[i].policy = ARGON2_MEMORY_POLICY_REJECT;
        args[i].result = ARGON2_MEMORY_BUDGET_EXCEEDED;
        assert(pthread_create(&threads[i], NULL, submit_thread, &args[i]) == 0);
    }

    for (i = 0; i < DUPLICATE_THREADS; i++) {
        assert(pthread_join(threads[i], NULL) == 0);
        if (args[i].result == ARGON2_OK) {
            ok_count++;
        } else if (args[i].result == ARGON2_MEMORY_TASK_DUPLICATE) {
            duplicate_count++;
        }
    }

    assert(ok_count == 1);
    assert(duplicate_count == DUPLICATE_THREADS - 1);
    assert(argon2_memory_budget_used() == COST);
    assert(argon2_memory_budget_snapshot(NULL, 0) == 1);

    result = argon2_memory_budget_release(20);
    assert(result == ARGON2_OK);
    assert(argon2_memory_budget_used() == 0);

    printf("Concurrent duplicate task id: PASS\n");
}

static void test_concurrent_hash_admission(void) {
    enum { THREAD_COUNT = 4 };
    uint64_t cost = argon2_memory_cost_estimate(64, 1);
    HashArgs args[THREAD_COUNT];
    pthread_t threads[THREAD_COUNT];
    int i;

    reset_budget(cost, ARGON2_MEMORY_POLICY_WAIT);

    for (i = 0; i < THREAD_COUNT; i++) {
        args[i].result = ARGON2_MEMORY_BUDGET_EXCEEDED;
        memset(args[i].hash, 0, sizeof(args[i].hash));
        assert(pthread_create(&threads[i], NULL, hash_thread, &args[i]) == 0);
    }

    for (i = 0; i < THREAD_COUNT; i++) {
        assert(pthread_join(threads[i], NULL) == 0);
        assert(args[i].result == ARGON2_OK);
    }

    assert(argon2_memory_budget_used() == 0);
    assert(argon2_memory_budget_snapshot(NULL, 0) == 0);

    printf("Concurrent hashes share one-task budget: PASS\n");
}
#endif

static void test_existing_api_admission(void) {
    unsigned char hash_a[32];
    unsigned char hash_b[32];
    char salt[9] = "somesalt";
    int result;

    result = argon2_memory_budget_init(ARGON2_MEMORY_BUDGET_UNLIMITED);
    assert(result == ARGON2_OK);
    result = argon2id_hash_raw(1, 8, 1, "password", 8, salt, 8, hash_a, 32);
    assert(result == ARGON2_OK);

    reset_budget(COST, ARGON2_MEMORY_POLICY_REJECT);
    result = argon2id_hash_raw(1, 8, 1, "password", 8, salt, 8, hash_b, 32);
    assert(result == ARGON2_OK);
    assert(memcmp(hash_a, hash_b, 32) == 0);
    assert(argon2_memory_budget_used() == 0);

    result = argon2_memory_budget_init(COST - 1);
    assert(result == ARGON2_OK);
    result = argon2id_hash_raw(1, 8, 1, "password", 8, salt, 8, hash_b, 32);
    assert(result == ARGON2_MEMORY_BUDGET_EXCEEDED);
    assert(argon2_memory_budget_used() == 0);

    result = argon2_memory_budget_init(ARGON2_MEMORY_BUDGET_UNLIMITED);
    assert(result == ARGON2_OK);

    printf("Existing hash API uses admission control: PASS\n");
}

static void test_budget_decision_performance(void) {
    enum { TASK_COUNT = 10000 };
    uint64_t cost = UINT64_C(4096);
    uint64_t limit = cost * TASK_COUNT;
    clock_t start;
    clock_t finish;
    double elapsed_ms;
    int i;
    int result;

    reset_budget(limit, ARGON2_MEMORY_POLICY_REJECT);

    start = clock();
    for (i = 0; i < TASK_COUNT; i++) {
        result = argon2_memory_budget_submit(
            (uint64_t)(TASK_COUNT + i), cost, ARGON2_MEMORY_POLICY_REJECT);
        assert(result == ARGON2_OK);
    }
    finish = clock();

    elapsed_ms = (double)(finish - start) * 1000.0 / (double)CLOCKS_PER_SEC;
    assert(argon2_memory_budget_used() == limit);
    assert(argon2_memory_budget_snapshot(NULL, 0) == TASK_COUNT);
    assert(elapsed_ms <= 100.0);
    printf("10000 budget decisions: %.3f ms (limit 100 ms): PASS\n",
           elapsed_ms);

    for (i = 0; i < TASK_COUNT; i++) {
        result = argon2_memory_budget_release((uint64_t)(TASK_COUNT + i));
        assert(result == ARGON2_OK);
    }
    assert(argon2_memory_budget_used() == 0);
    assert(argon2_memory_budget_snapshot(NULL, 0) == 0);
}

int main(void) {
    test_cost_estimate();
    test_single_task_over_budget();
    test_budget_exactly_used();
    test_zero_cost_task();
#if !defined(ARGON2_NO_THREADS)
    test_waiter_and_queue_positions();
    test_concurrent_duplicate_submit();
    test_concurrent_hash_admission();
#endif
    test_existing_api_admission();
    test_budget_decision_performance();

    printf("All memory budget tests passed\n");
    return 0;
}
