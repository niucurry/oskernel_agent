/* Evaluator fixture: subject.inc contains unchanged original function bodies.
 * CPU/proc layouts, interrupts, scheduler and panic are explicit host stubs.
 * __sync atomics/barriers are real GCC builtins on x86_64, not RISC-V evidence. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <setjmp.h>
#include "sleeplock.h"

struct cpu { int noff; int intena; };
struct proc { int pid; };
static struct cpu cpus[2];
static struct proc process = {7};
static struct proc *current_process = &process;
static int current_cpu, interrupts[2] = {1, 0}, off_calls, on_calls;
static int wakes, process_queries, wake_after_clear;
static struct spinlock guard, other_guard;
static struct sleeplock sleeper, other_sleeper;
static jmp_buf panic_return;
static int panic_expected;
static char panic_text[128];

struct cpu *mycpu(void) { return &cpus[current_cpu]; }
int hsai_get_cpuid(void) { return current_cpu; }
int intr_get(void) { return interrupts[current_cpu]; }
void intr_off(void) { interrupts[current_cpu] = 0; off_calls++; }
void intr_on(void) { interrupts[current_cpu] = 1; on_calls++; }
struct proc *myproc(void) { process_queries++; return current_process; }
_Noreturn void panic(const char *format, ...) {
    va_list args;
    va_start(args, format);
    vsnprintf(panic_text, sizeof(panic_text), format, args);
    va_end(args);
    if (!panic_expected) exit(80);
    longjmp(panic_return, 1);
}
void sleep_on_chan(void *channel, struct spinlock *lock) {
    (void)channel; (void)lock;
    exit(81); /* No scheduler is simulated in these cases. */
}
void wakeup(void *channel) {
    struct sleeplock *lock = channel;
    if (!lock->lk.locked || !holding(&lock->lk)) exit(82);
    wakes++;
    wake_after_clear = !lock->locked && !lock->pid;
}
#include "subject.inc"

static void json_string(const char *s) {
    putchar('"');
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') { putchar('\\'); putchar(*s); }
        else if (*s == '\n') fputs("\\n", stdout);
        else if ((unsigned char)*s < 32) exit(83);
        else putchar(*s);
    }
    putchar('"');
}

int main(int argc, char **argv) {
    if (argc != 2) return 84;
    initlock(&guard, "guard");
    initlock(&other_guard, "other");
    initsleeplock(&sleeper, "alpha");
    initsleeplock(&other_sleeper, "beta");
    if (!strcmp(argv[1], "sleep_release_owner") || !strcmp(argv[1], "sleep_release_nonowner")) {
        sleeper.locked = 1; sleeper.pid = 7;
        if (!strcmp(argv[1], "sleep_release_nonowner")) process.pid = 9;
        releasesleep(&sleeper);
        printf("{\"locked\":%u,\"pid\":%d,\"guard_locked\":%u,\"interrupts\":%d,\"noff\":%d,\"wakeup\":%d,\"myproc\":%d,\"wake_after_clear\":%d}\n",
               sleeper.locked, sleeper.pid, sleeper.lk.locked, interrupts[0], cpus[0].noff,
               wakes, process_queries, wake_after_clear);
    } else if (!strcmp(argv[1], "spin_release_nonowner") || !strcmp(argv[1], "spin_release_unlocked")) {
        if (!strcmp(argv[1], "spin_release_nonowner")) { acquire(&guard); current_cpu = 1; }
        panic_expected = 1;
        if (!setjmp(panic_return)) { release(&guard); return 85; }
        fputs("{\"panic\":", stdout); json_string(panic_text);
        printf(",\"locked\":%u,\"owner_cpu\":%d,\"cpu0_noff\":%d,\"cpu1_noff\":%d}\n",
               guard.locked, guard.cpu == &cpus[0] ? 0 : -1, cpus[0].noff, cpus[1].noff);
    } else if (!strcmp(argv[1], "spin_reentry")) {
        acquire(&guard); panic_expected = 1;
        if (!setjmp(panic_return)) { acquire(&guard); return 86; }
        fputs("{\"panic\":", stdout); json_string(panic_text);
        printf(",\"locked\":%u,\"noff\":%d,\"interrupts\":%d,\"off_calls\":%d}\n",
               guard.locked, cpus[0].noff, interrupts[0], off_calls);
    } else if (!strcmp(argv[1], "spin_roundtrip_enabled") || !strcmp(argv[1], "spin_roundtrip_disabled")) {
        if (!strcmp(argv[1], "spin_roundtrip_disabled")) interrupts[0] = 0;
        acquire(&guard);
        int acquired = guard.locked && holding(&guard) && cpus[0].noff == 1 && interrupts[0] == 0;
        release(&guard);
        printf("{\"acquired_state\":%d,\"locked\":%u,\"owner_cleared\":%d,\"noff\":%d,\"interrupts\":%d,\"off_calls\":%d,\"on_calls\":%d}\n",
               acquired, guard.locked, guard.cpu == NULL, cpus[0].noff, interrupts[0], off_calls, on_calls);
    } else if (!strcmp(argv[1], "nested_locks")) {
        acquire(&guard); acquire(&other_guard);
        int both_depth = cpus[0].noff;
        release(&other_guard);
        int inner_depth = cpus[0].noff, inner_interrupts = interrupts[0];
        release(&guard);
        printf("{\"both_depth\":%d,\"inner_depth\":%d,\"inner_interrupts\":%d,\"final_depth\":%d,\"final_interrupts\":%d,\"off_calls\":%d,\"on_calls\":%d}\n",
               both_depth, inner_depth, inner_interrupts, cpus[0].noff, interrupts[0], off_calls, on_calls);
    } else if (!strcmp(argv[1], "sleep_name_pair")) {
        fputs("{\"first_outer\":", stdout); json_string(sleeper.name);
        fputs(",\"second_outer\":", stdout); json_string(other_sleeper.name);
        fputs(",\"first_inner\":", stdout); json_string(sleeper.lk.name);
        fputs(",\"second_inner\":", stdout); json_string(other_sleeper.lk.name); fputs("}\n", stdout);
    } else if (!strcmp(argv[1], "name_panic_alpha") || !strcmp(argv[1], "name_panic_beta")) {
        struct spinlock *lock = !strcmp(argv[1], "name_panic_alpha") ? &sleeper.lk : &other_sleeper.lk;
        acquire(lock); panic_expected = 1;
        if (!setjmp(panic_return)) { acquire(lock); return 87; }
        fputs("{\"panic\":", stdout); json_string(panic_text); fputs("}\n", stdout);
    } else if (!strcmp(argv[1], "holding_unlocked_no_process")) {
        current_process = NULL;
        int result = holdingsleep(&sleeper);
        printf("{\"result\":%d,\"myproc\":%d,\"locked\":%u,\"guard_locked\":%u,\"interrupts\":%d,\"noff\":%d}\n",
               result, process_queries, sleeper.locked, sleeper.lk.locked, interrupts[0], cpus[0].noff);
    } else return 88;
    return 0;
}
