// Copyright 2026 Kryptkeeper Authors
// SPDX-License-Identifier: Apache-2.0
//
// One WASI reactor per language. The host copies source into guest memory,
// calls kk_parse once and reads back a flat pre-order node table, so a file
// costs one boundary crossing instead of one per node (W42-01).
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <tree_sitter/api.h>

extern const TSLanguage *KK_LANGUAGE(void);

#define KK_WORDS 6
#define KK_NO_PARENT 0xffffffffu

static TSParser *parser;
static uint32_t *table;
static uint32_t table_cap; // in nodes
static uint32_t *stack;
static uint32_t stack_cap;

__attribute__((export_name("kk_alloc"))) void *kk_alloc(uint32_t n) { return malloc(n); }
__attribute__((export_name("kk_free"))) void kk_free(void *p) { free(p); }

static const TSLanguage *lang(void) { return KK_LANGUAGE(); }

__attribute__((export_name("kk_symbol_count"))) uint32_t kk_symbol_count(void) { return ts_language_symbol_count(lang()); }
__attribute__((export_name("kk_symbol_name"))) const char *kk_symbol_name(uint32_t s) { return ts_language_symbol_name(lang(), (TSSymbol)s); }
__attribute__((export_name("kk_field_count"))) uint32_t kk_field_count(void) { return ts_language_field_count(lang()); }
__attribute__((export_name("kk_field_name"))) const char *kk_field_name(uint32_t f) { return ts_language_field_name_for_id(lang(), (TSFieldId)f); }

// The deadline is checked inside the guest through tree-sitter's progress
// callback, so the host can run without wazero's per-call context checks,
// which cost about four times the parse speed (W42-01). A runaway that never
// reaches the callback still hits the host memory cap.
static struct timespec deadline;

static bool past_deadline(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return now.tv_sec > deadline.tv_sec || (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec);
}

static bool progress(TSParseState *st) { (void)st; return past_deadline(); }

typedef struct { const char *src; uint32_t len; } source;

static const char *read_src(void *payload, uint32_t at, TSPoint pos, uint32_t *n) {
  (void)pos;
  source *s = payload;
  if (at >= s->len) { *n = 0; return ""; }
  *n = s->len - at;
  return s->src + at;
}

static bool grow(uint32_t **buf, uint32_t *cap, uint32_t need, uint32_t words) {
  if (need <= *cap) return true;
  uint32_t c = *cap ? *cap : 4096;
  while (c < need) c *= 2;
  uint32_t *b = realloc(*buf, (size_t)c * words * sizeof(uint32_t));
  if (!b) return false;
  *buf = b;
  *cap = c;
  return true;
}

// Each node is KK_WORDS words: symbol, start byte, end byte, parent index,
// flags (bit0 named, bit1 error or missing), field id (0 = none).
// Returns the node count, or -1 language mismatch, -3 out of memory, -4 deadline.
__attribute__((export_name("kk_parse"))) int32_t kk_parse(const char *src, uint32_t len, uint32_t budget_ms) {
  if (!parser) {
    parser = ts_parser_new();
    if (!ts_parser_set_language(parser, lang())) return -1;
  }
  clock_gettime(CLOCK_MONOTONIC, &deadline);
  deadline.tv_sec += budget_ms / 1000;
  deadline.tv_nsec += (long)(budget_ms % 1000) * 1000000L;
  if (deadline.tv_nsec >= 1000000000L) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000L; }
  source s = {src, len};
  TSInput in = {&s, read_src, TSInputEncodingUTF8, NULL};
  TSParseOptions opt = {NULL, progress};
  TSTree *tree = ts_parser_parse_with_options(parser, NULL, in, opt);
  if (!tree) { ts_parser_reset(parser); return -4; }
  TSTreeCursor c = ts_tree_cursor_new(ts_tree_root_node(tree));
  uint32_t n = 0, depth = 0;
  int32_t rc = 0;
  for (;;) {
    if ((n & 0xffff) == 0 && n && past_deadline()) { rc = -4; break; }
    if (!grow(&table, &table_cap, n + 1, KK_WORDS)) { rc = -3; break; }
    TSNode node = ts_tree_cursor_current_node(&c);
    uint32_t *e = table + (size_t)n * KK_WORDS;
    e[0] = ts_node_symbol(node);
    e[1] = ts_node_start_byte(node);
    e[2] = ts_node_end_byte(node);
    e[3] = depth ? stack[depth - 1] : KK_NO_PARENT;
    e[4] = (ts_node_is_named(node) ? 1u : 0u) | ((ts_node_is_error(node) || ts_node_is_missing(node)) ? 2u : 0u);
    e[5] = ts_tree_cursor_current_field_id(&c);
    if (ts_tree_cursor_goto_first_child(&c)) {
      if (!grow(&stack, &stack_cap, depth + 1, 1)) { rc = -3; break; }
      stack[depth++] = n++;
      continue;
    }
    n++;
    while (!ts_tree_cursor_goto_next_sibling(&c)) {
      if (!ts_tree_cursor_goto_parent(&c)) goto done;
      depth--;
    }
  }
done:
  ts_tree_cursor_delete(&c);
  ts_tree_delete(tree);
  return rc ? rc : (int32_t)n;
}

__attribute__((export_name("kk_table"))) uint32_t *kk_table(void) { return table; }
