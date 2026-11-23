/* Evaluator-owned fixture. Real sleeplock functions are included verbatim below.
 * Dependencies are deterministic stubs, not the kernel scheduler or spinlock implementation. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sleeplock.h"
struct proc { int pid; };
static struct proc process = {7};
static struct proc *current = &process;
static int acquisitions, releases, sleeps, wakes, process_queries, wake_after_clear;
static char trace[64];
static unsigned trace_n;
static void event(char c) { if (trace_n >= 63) exit(80); trace[trace_n++] = c; }
void initlock(struct spinlock *lk, char *name) { lk->locked = 0; lk->name = name; lk->cpu = NULL; event('I'); }
void acquire(struct spinlock *lk) { if (lk->locked) exit(81); lk->locked = 1; acquisitions++; event('A'); }
void release(struct spinlock *lk) { if (!lk->locked) exit(82); lk->locked = 0; releases++; event('R'); }
struct proc *myproc(void) { process_queries++; event('P'); return current; }
void sleep_on_chan(void *chan, struct spinlock *guard) {
    struct sleeplock *lk = chan;
    if (guard != &lk->lk || !guard->locked || ++sleeps > 2) exit(83);
    event('S');
    /* First wake leaves the lock occupied; second makes it available.
     * Kernel scheduling and concurrent interleavings are deliberately outside this fixture. */
    if (sleeps == 2) lk->locked = 0;
}
void wakeup(void *chan) {
    struct sleeplock *lk = chan;
    if (!lk->lk.locked) exit(84);
    wakes++; wake_after_clear = !lk->locked && !lk->pid; event('W');
}
#include "subject.inc"
int main(int argc, char **argv) {
    if (argc != 2) return 85;
    struct sleeplock lk = {.locked = 1, .pid = 7};
    int result = -1;
    if (!strcmp(argv[1], "initialize")) {
        lk.locked = 99; lk.pid = 99; initsleeplock(&lk, "evaluator");
        if (strcmp(lk.name, "evaluator") || strcmp(lk.lk.name, "sleep lock")) return 86;
    } else if (!strcmp(argv[1], "acquire_free")) {
        lk.locked = 0; lk.pid = 0; acquiresleep(&lk);
    } else if (!strcmp(argv[1], "acquire_two_wakes")) {
        lk.pid = 9; acquiresleep(&lk);
    } else if (!strcmp(argv[1], "release_owner")) {
        releasesleep(&lk);
    } else if (!strcmp(argv[1], "release_nonowner")) {
        lk.pid = 9; releasesleep(&lk);
    } else if (!strcmp(argv[1], "holding_owner")) {
        result = holdingsleep(&lk);
    } else if (!strcmp(argv[1], "holding_nonowner")) {
        lk.pid = 9; result = holdingsleep(&lk);
    } else if (!strcmp(argv[1], "holding_unlocked_no_process")) {
        lk.locked = 0; lk.pid = 0; current = NULL; result = holdingsleep(&lk);
    } else return 87;
    printf("{\"locked\":%u,\"pid\":%d,\"result\":%d,\"acquire\":%d,\"release\":%d,\"sleep\":%d,\"wakeup\":%d,\"myproc\":%d,\"wake_after_clear\":%d,\"trace\":\"%s\"}\n",
           lk.locked, lk.pid, result, acquisitions, releases, sleeps, wakes, process_queries, wake_after_clear, trace);
    return 0;
}
