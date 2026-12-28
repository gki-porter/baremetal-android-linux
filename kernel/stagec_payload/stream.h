/* SPDX-License-Identifier: GPL-2.0 */
#ifndef STAGEC_STREAM_H
#define STAGEC_STREAM_H
#include "custody.h"
#define STREAM_CHUNK 65536UL
#define STREAM_BYTES (13226ULL * SC_PAGE)
struct stream_slice { unsigned int role; unsigned long page,offset,bytes; };
/* Return exactly one bounded page piece; pos is logical, never a physical address. */
int stream_slice(sc_u64 pos,unsigned long remaining,struct stream_slice *s);
int stream_write_allowed(int held,int failed,sc_u64 written,sc_u64 pos,unsigned long bytes);
#endif
