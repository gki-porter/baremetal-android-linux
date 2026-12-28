/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only prototype envelope; the proof bits require a future trusted
 * kernel preparer. Setting them is not evidence or an activation interface. */
#define ENT_MAGIC 0
#define ENT_BYTES 8
#define ENT_FLAGS 16
#define ENT_PROOFS 24
#define ENT_ROOT 32
#define ENT_MAIR 40
#define ENT_TCR 48
#define ENT_SCTLR 56
#define ENT_CODE 64
#define ENT_HIGH_CODE 72
#define ENT_CONTROL 80
#define ENT_CONTEXT 88
#define ENT_SELF 96
#define ENT_VECTORS 104
#define ENT_FAULT 112
#define ENT_STACK_TOP 120
#define ENT_EMPTY_ROOT 128
#define ENT_HIGH_SELF 136
#define ENT_HIGH_CONTEXT 144
#define ENT_HIGH_EMPTY_ROOT 152
#define ENT_PAGES 160
#define ENT_HIGH_FAULT 224
#define ENT_RESERVED 232
#define ENT_MAGIC_VALUE 0x313030544e454e56
#define ENT_PROOF_MASK 63
#define FAULT_MAGIC 0x313030544c464e56
#define FAULT_PHASE 40
#define FAULT_BYTES 320
