/* SPDX-License-Identifier: GPL-2.0-only */
/* Shared production/return-fixture prefix. It can only read trusted parameters
 * and the two basic EL state registers, or branch to a rejection target. */
.macro imm64 reg, value
    movz \reg, #((\value) & 65535)
    movk \reg, #(((\value) >> 16) & 65535), lsl #16
    movk \reg, #(((\value) >> 32) & 65535), lsl #32
    movk \reg, #(((\value) >> 48) & 65535), lsl #48
.endm
.macro native_entry_initial_checks reject
    .inst 0xd503245f /* bti c */
    mrs x8, CurrentEL
    cmp x8, #4
    b.ne \reject
    mrs x8, SPSel
    cmp x8, #1
    b.ne \reject
    ldr x8, [x0, #ENT_MAGIC]
    imm64 x9, ENT_MAGIC_VALUE
    cmp x8, x9
    b.ne \reject
    ldr x8, [x0, #ENT_BYTES]
    cmp x8, #256
    b.ne \reject
    ldr x8, [x0, #ENT_FLAGS]
    cmp x8, #1
    b.ne \reject
    ldr x8, [x0, #ENT_PROOFS]
    cmp x8, #ENT_PROOF_MASK
    b.ne \reject
.endm
