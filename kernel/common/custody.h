/* SPDX-License-Identifier: GPL-2.0 */
#ifndef STAGEC_CUSTODY_H
#define STAGEC_CUSTODY_H
#define SC_BLOCKS 4
#define SC_PAGE 4096ULL
typedef unsigned long long sc_u64;
enum sc_state { SC_IDLE, SC_ACQUIRING, SC_HELD, SC_RELEASED, SC_FAILED, SC_QUARANTINED };
enum sc_result { SC_OK=0, SC_ESTATE=-1, SC_EPIN=-2, SC_EALLOC=-3, SC_ECHECK=-4, SC_EFREE=-5 };
struct sc_request { const char *name; unsigned long pages; unsigned int align; };
extern const struct sc_request sc_requests[SC_BLOCKS];
struct sc_block { void *handle; sc_u64 pa; };
struct sc_ops {
 int (*pin)(void *);
 void (*unpin)(void *);
 void *(*alloc)(void *, unsigned int);
 int (*inspect)(void *, unsigned int, void *, sc_u64 *);
 int (*release)(void *, unsigned int, void *);
};
struct sc_context { enum sc_state state; int attempted, pinned; struct sc_block block[SC_BLOCKS]; };
void sc_init(struct sc_context *);
int sc_acquire(struct sc_context *,const struct sc_ops *,void *);
int sc_verify(struct sc_context *,const struct sc_ops *,void *);
int sc_release(struct sc_context *,const struct sc_ops *,void *);
#endif
