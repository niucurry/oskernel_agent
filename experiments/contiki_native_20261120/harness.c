#include "contiki.h"
#include "lib/list.h"
#include "lib/memb.h"
#include "lib/ringbuf.h"

#include <stdio.h>
#include <string.h>

static int starts, poll_count, deliveries;
static int values[2] = {-999, -999};
static process_event_t message;
PROCESS(receiver, "finite observation");

PROCESS_THREAD(receiver, ev, data)
{
  PROCESS_BEGIN();
  ++starts;
  while(1) {
    PROCESS_YIELD();
    if(ev == PROCESS_EVENT_POLL) {
      ++poll_count;
    } else if(ev == message) {
      if(deliveries < 2 && data != NULL) {
        values[deliveries] = *(const int *)data;
      }
      ++deliveries;
    }
  }
  PROCESS_END();
}

static void observe_process(int fifo)
{
  int first = 17, second = 29;
  int post_first = -1, post_second = -1;
  process_init();
  message = process_alloc_event();
  process_start(&receiver, NULL);
  int running = process_is_running(&receiver) != 0;
  if(fifo) {
    post_first = process_post(&receiver, message, &first);
    post_second = process_post(&receiver, message, &second);
  } else {
    process_poll(&receiver);
    process_poll(&receiver);
  }
  for(int i = 0; i < 8; ++i) {
    process_run();
  }
  printf("{\"starts\":%d,\"running\":%d,\"pending\":%d,", starts, running, process_nevents());
  if(fifo) {
    printf("\"post_first\":%d,\"post_second\":%d,\"deliveries\":%d,\"first\":%d,\"second\":%d}\n",
           post_first, post_second, deliveries, values[0], values[1]);
  } else {
    printf("\"polls\":%d}\n", poll_count);
  }
}

static void observe_ring(int fifo)
{
  uint8_t storage[8];
  struct ringbuf ring;
  ringbuf_init(&ring, storage, sizeof(storage));
  int initial = ringbuf_elements(&ring);
  int put_first = ringbuf_put(&ring, 9) != 0;
  printf("{\"initial\":%d,\"put_first\":%d,", initial, put_first);
  if(fifo) {
    int put_second = ringbuf_put(&ring, 14) != 0;
    printf("\"put_second\":%d,\"first\":%d}\n", put_second, ringbuf_get(&ring));
  } else {
    int first = ringbuf_get(&ring);
    int second = ringbuf_get(&ring);
    printf("\"first\":%d,\"second\":%d}\n", first, second);
  }
}

MEMB(blocks, int, 2);

static void observe_pool(int two)
{
  memb_init(&blocks);
  size_t initial = memb_numfree(&blocks);
  void *a = memb_alloc(&blocks);
  void *b = memb_alloc(&blocks);
  int distinct = a != NULL && b != NULL && a != b;
  int release = a == NULL ? -1 : memb_free(&blocks, a);
  int first = memb_alloc(&blocks) != NULL;
  printf("{\"initial\":%zu,\"distinct\":%d,\"release\":%d,\"first\":%d",
         initial, distinct, release, first);
  if(two) {
    int second = memb_alloc(&blocks) != NULL;
    printf(",\"second\":%d", second);
  }
  puts("}");
}

struct item { struct item *next; };
LIST(nodes);

static void observe_list(int front)
{
  struct item a = {0}, b = {0}, c = {0};
  list_init(nodes);
  int initial = list_length(nodes);
  list_add(nodes, &a);
  list_add(nodes, &b);
  int added = list_length(nodes);
  int in_order = list_head(nodes) == &a && list_tail(nodes) == &b;
  printf("{\"initial\":%d,\"added\":%d,\"in_order\":%d,", initial, added, in_order);
  if(front) {
    list_push(nodes, &c);
    printf("\"third_at_head\":%d}\n", list_head(nodes) == &c);
  } else {
    void *popped = list_pop(nodes);
    printf("\"popped_first\":%d,\"remaining\":%d}\n", popped == &a, list_length(nodes));
  }
}

int main(int argc, char **argv)
{
  if(argc != 2) {
    return 2;
  }
  const char *id = argv[1];
  fprintf(stderr, "begin %s\n", id);
  if(strcmp(id, "event_fifo") == 0 || strcmp(id, "poll_twice") == 0) {
    observe_process(strcmp(id, "event_fifo") == 0);
  } else if(strcmp(id, "ring_fifo") == 0 || strcmp(id, "ring_empty") == 0) {
    observe_ring(strcmp(id, "ring_fifo") == 0);
  } else if(strcmp(id, "pool_reuse") == 0 || strcmp(id, "pool_two") == 0) {
    observe_pool(strcmp(id, "pool_two") == 0);
  } else if(strcmp(id, "list_front") == 0 || strcmp(id, "list_pop") == 0) {
    observe_list(strcmp(id, "list_front") == 0);
  } else {
    return 2;
  }
  fprintf(stderr, "end %s\n", id);
  return 0;
}
