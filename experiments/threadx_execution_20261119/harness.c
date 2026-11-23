#include "tx_api.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static TX_THREAD application;
static ULONG stack_memory[4096];
static TX_QUEUE queue;
static TX_SEMAPHORE semaphore;
static TX_EVENT_FLAGS_GROUP flags;
static TX_MUTEX mutex;
static TX_BLOCK_POOL pool;
static const char *selected;

static void require_success(UINT status, const char *operation)
{
    if (status != TX_SUCCESS) {
        fprintf(stderr, "setup_failed %s %u\n", operation, status);
        fflush(stderr);
        _Exit(3);
    }
}

#define CHECK(call) require_success((call), #call)

static void queue_case(void)
{
    static ULONG storage[2];
    ULONG first, second;
    if (strcmp(selected, "queue_front") == 0) {
        ULONG a = 17, b = 29;
        CHECK(tx_queue_create(&queue, "queue", TX_1_ULONG, storage, sizeof(storage)));
        CHECK(tx_queue_send(&queue, &a, TX_NO_WAIT));
        CHECK(tx_queue_front_send(&queue, &b, TX_NO_WAIT));
        CHECK(tx_queue_receive(&queue, &first, TX_NO_WAIT));
        CHECK(tx_queue_receive(&queue, &second, TX_NO_WAIT));
        printf("{\"first\":%lu,\"second\":%lu}", (unsigned long)first, (unsigned long)second);
    } else {
        ULONG a = 13, b = 34;
        CHECK(tx_queue_create(&queue, "queue", TX_1_ULONG, storage, sizeof(ULONG)));
        CHECK(tx_queue_send(&queue, &a, TX_NO_WAIT));
        UINT rc = tx_queue_send(&queue, &b, TX_NO_WAIT);
        CHECK(tx_queue_receive(&queue, &first, TX_NO_WAIT));
        printf("{\"send_status\":%u,\"received\":%lu}", rc, (unsigned long)first);
    }
}

static void semaphore_case(void)
{
    UINT initial, first, second;
    if (strcmp(selected, "sem_ceiling") == 0) {
        CHECK(tx_semaphore_create(&semaphore, "sem", 1));
        initial = tx_semaphore_ceiling_put(&semaphore, 1);
        first = tx_semaphore_get(&semaphore, TX_NO_WAIT);
        second = tx_semaphore_get(&semaphore, TX_NO_WAIT);
        printf("{\"ceiling_status\":%u,\"first_get\":%u,\"second_get\":%u}", initial, first, second);
    } else {
        CHECK(tx_semaphore_create(&semaphore, "sem", 0));
        initial = tx_semaphore_get(&semaphore, TX_NO_WAIT);
        CHECK(tx_semaphore_put(&semaphore));
        first = tx_semaphore_get(&semaphore, TX_NO_WAIT);
        second = tx_semaphore_get(&semaphore, TX_NO_WAIT);
        printf("{\"initial_get\":%u,\"first_get\":%u,\"second_get\":%u}", initial, first, second);
    }
}

static void flags_case(void)
{
    ULONG actual;
    CHECK(tx_event_flags_create(&flags, "flags"));
    if (strcmp(selected, "flags_clear") == 0) {
        CHECK(tx_event_flags_set(&flags, 0x6, TX_OR));
        CHECK(tx_event_flags_get(&flags, 0x2, TX_OR_CLEAR, &actual, TX_NO_WAIT));
        UINT repeated = tx_event_flags_get(&flags, 0x2, TX_OR, &actual, TX_NO_WAIT);
        UINT other = tx_event_flags_get(&flags, 0x4, TX_OR, &actual, TX_NO_WAIT);
        printf("{\"repeat_status\":%u,\"other_status\":%u}", repeated, other);
    } else {
        CHECK(tx_event_flags_set(&flags, 0x1, TX_OR));
        CHECK(tx_event_flags_set(&flags, 0x4, TX_OR));
        UINT first = tx_event_flags_get(&flags, 0x5, TX_AND, &actual, TX_NO_WAIT);
        UINT second = tx_event_flags_get(&flags, 0x5, TX_AND, &actual, TX_NO_WAIT);
        printf("{\"first_status\":%u,\"second_status\":%u}", first, second);
    }
}

static void mutex_case(void)
{
    ULONG count;
    TX_THREAD *owner = TX_NULL;
    CHECK(tx_mutex_create(&mutex, "mutex", TX_NO_INHERIT));
    CHECK(tx_mutex_get(&mutex, TX_NO_WAIT));
    CHECK(tx_mutex_get(&mutex, TX_NO_WAIT));
    CHECK(tx_mutex_put(&mutex));
    CHECK(tx_mutex_info_get(&mutex, TX_NULL, &count, &owner, TX_NULL, TX_NULL, TX_NULL));
    printf("{\"current_owner\":%d,\"ownership_count\":%lu}", owner == tx_thread_identify(), (unsigned long)count);
}

static void block_case(void)
{
    static union { void *align; UCHAR bytes[512]; } memory;
    VOID *a = TX_NULL, *b = TX_NULL;
    ULONG initial, after;
    CHECK(tx_block_pool_create(&pool, "pool", 32, memory.bytes, sizeof(memory.bytes)));
    CHECK(tx_block_pool_info_get(&pool, TX_NULL, &initial, TX_NULL, TX_NULL, TX_NULL, TX_NULL));
    CHECK(tx_block_allocate(&pool, &a, TX_NO_WAIT));
    CHECK(tx_block_allocate(&pool, &b, TX_NO_WAIT));
    int distinct = a != b;
    CHECK(tx_block_release(a));
    CHECK(tx_block_pool_info_get(&pool, TX_NULL, &after, TX_NULL, TX_NULL, TX_NULL, TX_NULL));
    printf("{\"initial_minus_available\":%lld,\"distinct_allocations\":%d}", (long long)initial - (long long)after, distinct);
}

static void entry(ULONG input)
{
    (void)input;
    fprintf(stderr, "app_entered %s\n", selected);
    fflush(stderr);
    if (!strcmp(selected, "queue_front") || !strcmp(selected, "queue_full")) queue_case();
    else if (!strcmp(selected, "sem_ceiling") || !strcmp(selected, "sem_one")) semaphore_case();
    else if (!strcmp(selected, "flags_clear") || !strcmp(selected, "flags_and")) flags_case();
    else if (!strcmp(selected, "mutex_nested")) mutex_case();
    else if (!strcmp(selected, "block_return")) block_case();
    else _Exit(4);
    putchar('\n');
    fflush(stdout);
    fprintf(stderr, "observation_finished %s\n", selected);
    fflush(stderr);
    _Exit(0);
}

void tx_application_define(void *unused)
{
    (void)unused;
    CHECK(tx_thread_create(&application, "observation", entry, 0, stack_memory,
                           sizeof(stack_memory), 8, 8, TX_NO_TIME_SLICE, TX_AUTO_START));
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    selected = argv[1];
    fprintf(stderr, "kernel_enter %s\n", selected);
    fflush(stderr);
    tx_kernel_enter();
    return 5;
}
