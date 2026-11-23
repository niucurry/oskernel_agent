/* Diagnostic only: force a legal cancellation-before-signal ordering.
 * Include the unchanged helper to inspect its mutex; this is not a public API
 * or whole-kernel test. The wrapper only announces entry to cond_wait. */
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "upstream/portable/ThirdParty/GCC/Posix/utils/wait_for_event.c"

static atomic_int entered;
int __real_pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *);
int __wrap_pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex) {
    atomic_store_explicit(&entered, 1, memory_order_release);
    return __real_pthread_cond_wait(cond, mutex);
}
static void *waiter(void *arg) {
    event_wait(arg);
    return NULL;
}
int main(int argc, char **argv) {
    if (argc != 2) return 80;
    int normal = !strcmp(argv[1], "normal_signal");
    int inspect = !strcmp(argv[1], "cancel_inspect");
    int signal_after = !strcmp(argv[1], "cancel_then_signal");
    if (!normal && !inspect && !signal_after) return 81;
    struct event *ev = event_create();
    assert(ev);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, waiter, ev) == 0);
    while (!atomic_load_explicit(&entered, memory_order_acquire)) sched_yield();
    /* Acquiring the mutex after the wrapper flag ensures cond_wait released it.
     * Even after a spurious wake, cancellation must reacquire it before exit. */
    assert(pthread_mutex_lock(&ev->mutex) == 0);
    assert(pthread_mutex_unlock(&ev->mutex) == 0);
    void *ret = NULL;
    if (normal) {
        event_signal(ev);
        assert(pthread_join(thread, &ret) == 0);
        int lock_rc = pthread_mutex_trylock(&ev->mutex);
        if (lock_rc == 0) assert(pthread_mutex_unlock(&ev->mutex) == 0);
        printf("{\"waiter_returned\":%d,\"mutex_available\":%d}\n", ret == NULL, lock_rc == 0);
        event_delete(ev);
        return 0;
    }
    assert(pthread_cancel(thread) == 0);
    /* Join is diagnostic synchronization, selecting cancellation completion
     * before event_signal; port.c itself calls event_signal before join. */
    assert(pthread_join(thread, &ret) == 0);
    int lock_rc = pthread_mutex_trylock(&ev->mutex);
    if (lock_rc == 0) assert(pthread_mutex_unlock(&ev->mutex) == 0);
    if (inspect) {
        printf("{\"waiter_cancelled\":%d,\"mutex_busy\":%d}\n", ret == PTHREAD_CANCELED, lock_rc == EBUSY);
        return 0;
    }
    assert(ret == PTHREAD_CANCELED && lock_rc == EBUSY);
    static const char phase[] = "cancelled_joined_mutex_busy; before_event_signal\n";
    assert(write(STDERR_FILENO, phase, sizeof(phase)-1) == sizeof(phase)-1);
    event_signal(ev);
    return 82; /* Reaching this contradicts the fixed diagnostic expectation. */
}
