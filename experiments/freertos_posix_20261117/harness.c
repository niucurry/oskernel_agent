/* Uses unchanged upstream FreeRTOS with its POSIX port; no mocked kernel APIs.
 * One task writes the result buffer and phase records. Final stdout is emitted
 * only after scheduler exit; pre-exit observations never substitute for exit. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdatomic.h>
#include <errno.h>
#include <unistd.h>
#include "FreeRTOS.h"
#include "task.h"
#include "queue.h"
#include "semphr.h"

static const char *selected;
static char result[2048];
static atomic_int complete;
static atomic_int trace_index;
static atomic_int events[4];
static QueueHandle_t request_queue, reply_queue;
static void record_phase(const char *text) {
    size_t remaining = strlen(text);
    while (remaining) {
        ssize_t written = write(STDERR_FILENO, text, remaining);
        if (written < 0 && errno == EINTR) continue;
        configASSERT(written > 0);
        text += written;
        remaining -= (size_t)written;
    }
}
static void event(int n) {
    int i = atomic_fetch_add(&trace_index, 1);
    configASSERT(i >= 0 && i < 4);
    atomic_store(&events[i], n);
}
static void worker(void *unused) {
    (void)unused;
    int value = 0;
    event(1);
    configASSERT(xQueueReceive(request_queue, &value, portMAX_DELAY) == pdPASS);
    event(3);
    value += 1;
    configASSERT(xQueueSend(reply_queue, &value, 0) == pdPASS);
    vTaskDelete(NULL);
    abort();
}
static void controller(void *unused) {
    (void)unused;
    record_phase("api_started\n");
    if (!strcmp(selected, "queue_fifo_full")) {
        QueueHandle_t q = xQueueCreate(2, sizeof(int));
        configASSERT(q);
        int a = 11, b = 22, c = 33, x = -1, y = -1;
        int s1 = xQueueSendToBack(q, &a, 0) == pdPASS;
        int s2 = xQueueSendToBack(q, &b, 0) == pdPASS;
        int s3 = xQueueSendToBack(q, &c, 0) == pdPASS;
        int r1 = xQueueReceive(q, &x, 0) == pdPASS;
        int r2 = xQueueReceive(q, &y, 0) == pdPASS;
        snprintf(result, sizeof(result), "{\"send\":[%d,%d,%d],\"receive\":[%d,%d],\"values\":[%d,%d],\"remaining\":%lu}",
                 s1,s2,s3,r1,r2,x,y,(unsigned long)uxQueueMessagesWaiting(q));
        vQueueDelete(q);
    } else if (!strcmp(selected, "queue_peek")) {
        QueueHandle_t q = xQueueCreate(2, sizeof(int));
        configASSERT(q);
        int a = 11, b = 22, peek = -1, value = -1;
        configASSERT(xQueueSend(q, &a, 0) == pdPASS);
        configASSERT(xQueueSend(q, &b, 0) == pdPASS);
        int p = xQueuePeek(q, &peek, 0) == pdPASS;
        unsigned long count = uxQueueMessagesWaiting(q);
        int r = xQueueReceive(q, &value, 0) == pdPASS;
        snprintf(result,sizeof(result),"{\"peek_success\":%d,\"peek_value\":%d,\"count_after_peek\":%lu,\"receive_success\":%d,\"receive_value\":%d,\"remaining\":%lu}",
                 p,peek,count,r,value,(unsigned long)uxQueueMessagesWaiting(q));
        vQueueDelete(q);
    } else if (!strcmp(selected, "queue_empty")) {
        QueueHandle_t q = xQueueCreate(2, sizeof(int));
        configASSERT(q);
        int value = -1;
        int r = xQueueReceive(q, &value, 0) == pdPASS;
        snprintf(result,sizeof(result),"{\"receive_success\":%d,\"remaining\":%lu}",r,(unsigned long)uxQueueMessagesWaiting(q));
        vQueueDelete(q);
    } else if (!strcmp(selected, "binary_semaphore")) {
        SemaphoreHandle_t s = xSemaphoreCreateBinary();
        configASSERT(s);
        int t1 = xSemaphoreTake(s, 0) == pdTRUE;
        int g1 = xSemaphoreGive(s) == pdTRUE;
        int g2 = xSemaphoreGive(s) == pdTRUE;
        int t2 = xSemaphoreTake(s, 0) == pdTRUE;
        int t3 = xSemaphoreTake(s, 0) == pdTRUE;
        snprintf(result,sizeof(result),"{\"initial_take\":%d,\"give\":[%d,%d],\"later_take\":[%d,%d]}",t1,g1,g2,t2,t3);
        vSemaphoreDelete(s);
    } else if (!strcmp(selected, "heap_lifecycle")) {
        size_t before = xPortGetFreeHeapSize();
        unsigned char *a = pvPortMalloc(64), *b = pvPortMalloc(64);
        configASSERT(a && b);
        memset(a, 0x5a, 64); memset(b, 0xa5, 64);
        int separate = a != b, contents = 1;
        for (int i=0;i<64;i++) if (a[i]!=0x5a || b[i]!=0xa5) contents=0;
        int aligned = (uintptr_t)a % portBYTE_ALIGNMENT == 0 && (uintptr_t)b % portBYTE_ALIGNMENT == 0;
        int reduced = xPortGetFreeHeapSize() < before;
        size_t minimum = xPortGetMinimumEverFreeHeapSize();
        vPortFree(a); vPortFree(b);
        snprintf(result,sizeof(result),"{\"separate\":%d,\"contents\":%d,\"aligned\":%d,\"free_decreased\":%d,\"free_restored\":%d,\"minimum_preserved\":%d}",
                 separate,contents,aligned,reduced,xPortGetFreeHeapSize()==before,xPortGetMinimumEverFreeHeapSize()==minimum);
    } else if (!strcmp(selected, "heap_oversize")) {
        size_t before = xPortGetFreeHeapSize();
        void *p = pvPortMalloc(configTOTAL_HEAP_SIZE * 2);
        snprintf(result,sizeof(result),"{\"returned_null\":%d,\"free_unchanged\":%d}",p==NULL,xPortGetFreeHeapSize()==before);
        vPortFree(p);
    } else if (!strcmp(selected, "heap_free_null")) {
        size_t before = xPortGetFreeHeapSize();
        vPortFree(NULL);
        snprintf(result,sizeof(result),"{\"free_unchanged\":%d}",xPortGetFreeHeapSize()==before);
    } else if (!strcmp(selected, "scheduler_handoff")) {
        request_queue = xQueueCreate(1, sizeof(int)); reply_queue = xQueueCreate(1, sizeof(int));
        configASSERT(request_queue && reply_queue);
        configASSERT(xTaskCreate(worker,"worker",configMINIMAL_STACK_SIZE,NULL,3,NULL)==pdPASS);
        event(2);
        int value = 41, reply = -1;
        int sent = xQueueSend(request_queue,&value,0)==pdPASS;
        event(4);
        int received = xQueueReceive(reply_queue,&reply,10)==pdPASS;
        snprintf(result,sizeof(result),"{\"sent\":%d,\"received\":%d,\"reply\":%d,\"events\":[%d,%d,%d,%d],\"event_count\":%d}",
                 sent,received,reply,atomic_load(&events[0]),atomic_load(&events[1]),atomic_load(&events[2]),atomic_load(&events[3]),atomic_load(&trace_index));
        vQueueDelete(request_queue); vQueueDelete(reply_queue);
    } else abort();
    record_phase("api_observation:");
    record_phase(result);
    record_phase("\ncleanup_started\n");
    atomic_store_explicit(&complete, 1, memory_order_release);
    vTaskEndScheduler();
    abort();
}
int main(int argc, char **argv) {
    if (argc != 2) return 80;
    selected = argv[1];
    if (xTaskCreate(controller,"controller",configMINIMAL_STACK_SIZE,NULL,2,NULL)!=pdPASS) return 81;
    vTaskStartScheduler();
    if (!atomic_load_explicit(&complete,memory_order_acquire)) return 82;
    puts(result);
    return 0;
}
