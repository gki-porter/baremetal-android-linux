/* SPDX-License-Identifier: GPL-2.0-only */
/* OFFLINE ONLY. No callable device bridge or live allocation backend exists.
 * x0: trusted readable high alias of an immutable envelope.
 * Pre-commit failure returns -EINVAL without touching callee-saved registers.
 * After commit there is no Android rollback or reboot implementation.
 * Private table permissions, whole pool ownership, translation extensions,
 * cache preparation, CPU/DMA quiescence and lifetime must be proved outside.
 * No extension register (TCR2/MMFR3) is read here. */
#include "entry_envelope.h"
#include "control_context.h"
.section .entry.text,"ax"
.balign 4096
#include "native_entry_prefix.inc"
.macro check_page reg
    cbz \reg, native_entry_reject
    tst \reg, #4095
    b.ne native_entry_reject
    lsr x16, \reg, #39
    cbnz x16, native_entry_reject
.endm
.macro compare_page field,index,subtract=0
    ldr x8, [x0, #\field]
    .if \subtract
    sub x8, x8, #\subtract
    .endif
    check_page x8
    ldr x9, [x0, #(ENT_PAGES + 8*\index)]
    cmp x8, x9
    b.ne native_entry_reject
.endm
.global native_entry_page_base
native_entry_page_base:
#ifdef NATIVE_ENTRY_KCFI_TYPE
    /* Keep all role addresses page-based. A typed C caller targets +16;
     * its KCFI check reads the compiler-derived type word at target-4. */
    .space 12
    .word NATIVE_ENTRY_KCFI_TYPE
#endif
.global native_entry_start
native_entry_start:
    native_entry_initial_checks native_entry_reject
#ifdef NATIVE_TEST_RETURN_ONLY
.global native_entry_test_stop
native_entry_test_stop:
    b native_entry_reject /* Hard ceiling for live layout/return testing. */
#endif
    ldr x8, [x0, #ENT_HIGH_SELF]
    cmp x8, x0
    b.ne native_entry_reject
    ldp x8, x9, [x0, #ENT_RESERVED]
    ldr x10, [x0, #(ENT_RESERVED+16)]
    orr x8, x8, x9
    orr x8, x8, x10
    cbnz x8, native_entry_reject
    adr x8, native_entry_page_base
    ldr x9, [x0, #ENT_HIGH_CODE]
    cmp x8, x9
    b.ne native_entry_reject
    ldr x8, [x0, #ENT_CODE]
#ifndef NATIVE_SPLIT_PAGES
    ldr x9, [x0, #ENT_CONTROL]
    add x10, x8, #4096
    cmp x9, x10
    b.ne native_entry_reject
#endif
    ldr x9, [x0, #ENT_VECTORS]
    add x10, x8, #2048
    cmp x9, x10
    b.ne native_entry_reject
    compare_page ENT_CODE,0
    compare_page ENT_CONTROL,1
    compare_page ENT_CONTEXT,2
    compare_page ENT_SELF,3
    compare_page ENT_FAULT,4
    compare_page ENT_STACK_TOP,5,4096
    compare_page ENT_EMPTY_ROOT,6
    compare_page ENT_ROOT,7
    ldr x8, [x0, #ENT_FAULT]
    adr x9, native_entry_fault_pointer
    ldr x9, [x9]
    cmp x8, x9
    b.ne native_entry_reject
    ldr x8, [x0, #ENT_HIGH_FAULT]
    adr x9, native_entry_fault_pointer
    ldr x9, [x9, #8]
    cmp x8, x9
    b.ne native_entry_reject
    ldr x1, [x0, #ENT_HIGH_CONTEXT]
    ldr x8, [x1, #CTL_MAGIC]
    imm64 x9, CTL_MAGIC_VALUE
    cmp x8, x9
    b.ne native_entry_reject
    ldr x8, [x1, #CTL_ROOT]
    ldr x9, [x0, #ENT_ROOT]
    cmp x8, x9
    b.ne native_entry_reject
    ldr x8, [x1, #CTL_CODE]
    ldr x9, [x0, #ENT_CONTROL]
    cmp x8, x9
    b.ne native_entry_reject
    ldr x8, [x1, #CTL_SELF]
    ldr x9, [x0, #ENT_CONTEXT]
    cmp x8, x9
    b.ne native_entry_reject
    ldr x8, [x1, #CTL_DESCS]
    cmp x8, #CTL_MAX_DESCS
    b.hi native_entry_reject
    cbz x8, native_entry_reject
    ldr x9, [x1, #CTL_VECTOR_PAGES]
    cmp x9, #CTL_MAX_VECTOR_PAGES
    b.hi native_entry_reject
    cbz x9, native_entry_reject
    add x15, x8, x9
    ldr x8, [x1, #CTL_BYTES]
    lsl x9, x15, #3
    add x9, x9, #CTL_DESCRIPTOR_LIST
    cmp x8, x9
    b.ne native_entry_reject
    /* Eight page roles must be unique, outside all target intervals and
     * separate from v3 metadata. Context/control are the two shared roles. */
    mov x2, #0
.Lowned_page:
    add x8, x0, #ENT_PAGES
    ldr x11, [x8, x2, lsl #3]
    mov x3, #0
1:
    cmp x3, x2
    b.eq 2f
    ldr x9, [x8, x3, lsl #3]
    cmp x11, x9
    b.eq native_entry_reject
    add x3, x3, #1
    b 1b
2:
    mov x3, #CTL_KERNEL_BASE
3:
    ldr x9, [x1, x3]
    add x10, x3, #8
    ldr x10, [x1, x10]
    cmp x9, x10
    b.hs native_entry_reject
    cmp x11, x9
    b.lo 4f
    cmp x11, x10
    b.lo native_entry_reject
4:
    add x3, x3, #16
    cmp x3, #CTL_RANGES_END
    b.ne 3b
    cmp x2, #1
    b.eq .Lowned_next
    cmp x2, #2
    b.eq .Lowned_next
    mov x3, #CTL_CODE
5:
    ldr x9, [x1, x3]
    cmp x11, x9
    b.eq native_entry_reject
    add x3, x3, #8
    cmp x3, #(CTL_ZERO+8)
    b.ne 5b
    mov x3, #0
    add x10, x1, #CTL_DESCRIPTOR_LIST
6:
    ldr x9, [x10, x3, lsl #3]
    cmp x11, x9
    b.eq native_entry_reject
    add x3, x3, #1
    cmp x3, x15
    b.lo 6b
.Lowned_next:
    add x2, x2, #1
    cmp x2, #8
    b.lo .Lowned_page
    ldr x1, [x0, #ENT_HIGH_EMPTY_ROOT]
    mov x2, #0
1:
    ldr x8, [x1, x2]
    cbnz x8, native_entry_reject
    add x2, x2, #8
    cmp x2, #4096
    b.ne 1b
    ldr x1, [x0, #ENT_HIGH_FAULT]
    ldr x8, [x1]
    cbnz x8, native_entry_reject
    mrs x8, mair_el1
    ldr x9, [x0, #ENT_MAIR]
    cmp x8, x9
    b.ne native_entry_reject
    and x8, x8, #255
    cmp x8, #255
    b.ne native_entry_reject
    mrs x8, tcr_el1
    ldr x9, [x0, #ENT_TCR]
    cmp x8, x9
    b.ne native_entry_reject
    tbnz x8, #23, native_entry_reject
    tbnz x8, #59, native_entry_reject
    and x9, x8, #65535
    mov x10, #0x3519
    cmp x9, x10
    b.ne native_entry_reject
    ubfx x9, x8, #32, #3
    cmp x9, #4
    b.ne native_entry_reject
    mrs x8, sctlr_el1
    ldr x9, [x0, #ENT_SCTLR]
    cmp x8, x9
    b.ne native_entry_reject
    mov x9, #0x1005
    and x8, x8, x9
    cmp x8, x9
    b.ne native_entry_reject
    /* No high envelope loads after jumping to the low alias. */
    ldr x1, [x0, #ENT_EMPTY_ROOT]
    ldr x2, [x0, #ENT_ROOT]
    ldr x3, [x0, #ENT_CODE]
    add x3, x3, #(native_entry_low-native_entry_page_base)
    ldr x4, [x0, #ENT_HIGH_CODE]
    add x4, x4, #2048
    ldr x0, [x0, #ENT_SELF]
.global native_entry_commit
native_entry_commit:
    msr daifset, #15
    msr vbar_el1, x4
    isb
    dsb sy
    msr ttbr0_el1, x1
    isb
.global native_entry_empty_installed
native_entry_empty_installed:
    tlbi vmalle1
    dsb sy
    isb
    msr ttbr0_el1, x2
    isb
    br x3
.global native_entry_reject
native_entry_reject:
    mov x0, #-22
    ret
.global native_entry_low
native_entry_low:
    .inst 0xd503249f /* bti j */
    ldr x8, [x0, #ENT_VECTORS]
    msr vbar_el1, x8
    isb
    ldr x8, [x0, #ENT_STACK_TOP]
    mov sp, x8
    ldr x9, [x0, #ENT_FAULT]
    mov x8, #1
    str x8, [x9, #FAULT_PHASE]
.global native_entry_vectors_ready
native_entry_vectors_ready:
#ifdef NATIVE_SPLIT_PAGES
    /* This register is reserved by the control program after commit. ADR
     * stays within this entry page, so its low PA does not assume adjacency. */
    adr x30, native_entry_software_fail
#endif
    ldr x16, [x0, #ENT_CONTROL]
    ldr x0, [x0, #ENT_CONTEXT]
    mov x8, #2
    str x8, [x9, #FAULT_PHASE]
    br x16
.global native_entry_software_fail
native_entry_software_fail:
#ifdef NATIVE_SPLIT_PAGES
    .inst 0xd503249f /* bti j for control-page BR x30 */
#endif
    mov x16, #16
    b native_entry_record_fault
.global native_entry_record_fault
native_entry_record_fault:
    msr daifset, #15
    adr x17, native_entry_fault_pointer
    tbnz x17, #63, .Lhigh_fault_pointer
    ldr x17, [x17]
    b .Lfault_pointer_ready
.Lhigh_fault_pointer:
    ldr x17, [x17, #8]
.Lfault_pointer_ready:
    ldr x8, [x17]
    cbnz x8, native_entry_park /* keep first record or an in-progress record */
    mov x8, #-1
    str x8, [x17]
    dsb sy
    stp x0, x1, [x17, #96]
    stp x2, x3, [x17, #112]
    stp x4, x5, [x17, #128]
    stp x6, x7, [x17, #144]
    stp x19, x20, [x17, #160]
    stp x21, x22, [x17, #176]
    stp x23, x24, [x17, #192]
    stp x25, x26, [x17, #208]
    stp x27, x28, [x17, #224]
    stp x29, x30, [x17, #240]
    mov x8, #1
    str x8, [x17, #8]
    str x16, [x17, #16]
    cmp x16, #16
    b.eq .Lsoftware_record
    str x8, [x17, #24]
    str xzr, [x17, #32]
    mrs x0, elr_el1
    mrs x1, esr_el1
    stp x0, x1, [x17, #48]
    mrs x0, far_el1
    mrs x1, spsr_el1
    stp x0, x1, [x17, #64]
    b .Lrecord_tail
.Lsoftware_record:
    mov x8, #2
    str x8, [x17, #24]
    str x9, [x17, #32]
#ifdef NATIVE_SPLIT_PAGES
    mov x0, x10 /* actual control failure PC, supplied from its own page */
#else
    adr x0, native_control_fail
#endif
    str x0, [x17, #48]
    str xzr, [x17, #56]
    stp xzr, xzr, [x17, #64]
.Lrecord_tail:
    mov x0, sp
    mrs x1, CurrentEL
    stp x0, x1, [x17, #80]
    mrs x0, sctlr_el1
    mrs x1, tcr_el1
    stp x0, x1, [x17, #256]
    mrs x0, ttbr0_el1
    mrs x1, vbar_el1
    stp x0, x1, [x17, #272]
    mrs x0, daif
    str x0, [x17, #288]
    dsb sy
    imm64 x8, FAULT_MAGIC
    str x8, [x17] /* commit last; no cross-reset durability is claimed */
    dsb sy
.global native_entry_park
native_entry_park:
    wfe
    b native_entry_park
.global native_entry_code_end
native_entry_code_end:
.org 0x7f0
.global native_entry_fault_pointer
native_entry_fault_pointer:
#ifdef NATIVE_BIND_FAULT_PA
    /* Build-time binding for a future module producer; never patched after
     * loader sealing. Live ownership and these two addresses must agree. */
    .quad NATIVE_BIND_FAULT_PA
    .quad NATIVE_BIND_FAULT_HIGH
#else
    .quad 0 /* patched and sealed by the host-only fixture producer */
    .quad 0 /* high fault-buffer alias, used during TTBR0 break-before-make */
#endif
.global native_entry_vectors
native_entry_vectors:
.set vector_id,0
.rept 16
    .inst 0xd503249f
    mov x16, #vector_id
    b native_entry_record_fault
    .space 128-12
    .set vector_id,vector_id+1
.endr
.global native_entry_page_end
native_entry_page_end:
.section .note.GNU-stack,"",%progbits
