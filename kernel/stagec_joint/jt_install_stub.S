/* SPDX-License-Identifier: GPL-2.0-only */
/* One-way install + branch for the Stage C install window (control=9).
 *
 * C prototype:  long jt_install_jump(unsigned long entry, unsigned long root, unsigned long env)
 *               x0 = high executable copy of the entry page (vmap page, 4 KiB aligned),
 *               x1 = candidate root table PA, x2 = high linear alias of the envelope (plan A')
 * Returns only if the FIXTURE REJECTS BEFORE ITS COMMIT; on accept it never returns.
 *
 * Why a rollback is legal: native_entry_review.S writes TTBR0_EL1 only inside native_entry_commit,
 * which runs after every pre-commit check. A reject before that point is a plain `mov x0,#-22; ret`
 * to x30, and the fixture has not touched TTBR0/VBAR/TCR. This stub therefore:
 *   1. saves x19/x20/x21/x30, the old TTBR0_EL1 and the old DAIF on the kernel stack (TTBR1, valid);
 *   2. points x30 at jt_install_reject, masks DAIF, installs the candidate root and TLBI;
 *   3. branches into the entry copy with x0 = envelope.
 * On a pre-commit reject the reject path restores the saved TTBR0_EL1, TLBI + DSB/ISB, restores DAIF
 * and the callee-saved registers, and returns to C with x0 = the fixture's -22. The device stays alive
 * and the reason "fixture rejected before commit" is observable in dmesg. On accept the fixture commits
 * (empty root -> root -> low code) and none of this runs again.
 *
 * After the commit there is no return path: control failures park in the fixture's own fault handler. */
    .text
    .balign 16
    .global jt_install_jump
    .type jt_install_jump,%function
jt_install_jump:
    stp     x19, x20, [sp, #-48]!
    str     x21, [sp, #16]
    str     x30, [sp, #24]
    mov     x3, x0
    mrs     x19, ttbr0_el1
    mrs     x20, daif
    adr     x30, jt_install_reject
    msr     daifset, #15
    msr     ttbr0_el1, x1
    dsb     sy
    isb
    tlbi    vmalle1
    dsb     sy
    isb
    mov     x0, x2
    br      x3
/* Pre-commit fixture reject: x0 = -22. Roll TTBR0/DAIF back and return to C. */
jt_install_reject:
    mov     x21, x0
    msr     ttbr0_el1, x19
    dsb     sy
    isb
    tlbi    vmalle1
    dsb     sy
    isb
    msr     daif, x20
    mov     x0, x21
    ldr     x30, [sp, #24]
    ldr     x21, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret
    .size jt_install_jump, .-jt_install_jump

/* Diagnostic ladder stubs (reviewed design). jt_probe_fetch: branch to the entry copy WITHOUT touching
 * TTBR0, to isolate "can the CPU fetch/execute the vmap copy at all". x0=entry, x1=env. */
    .balign 16
    .global jt_probe_fetch
    .type jt_probe_fetch,%function
jt_probe_fetch:
    mov     x2, x0
    mov     x0, x1
    br      x2
    .size jt_probe_fetch, .-jt_probe_fetch

/* jt_probe_switch: install the candidate root and roll it back immediately, no branch, to isolate the
 * TTBR0 switch/rollback itself. x0=root PA. */
    .balign 16
    .global jt_probe_switch
    .type jt_probe_switch,%function
jt_probe_switch:
    stp     x19, x20, [sp, #-32]!
    str     x30, [sp, #16]
    mrs     x19, ttbr0_el1
    mrs     x20, daif
    msr     daifset, #15
    msr     ttbr0_el1, x0
    dsb     sy
    isb
    tlbi    vmalle1
    dsb     sy
    isb
    msr     ttbr0_el1, x19
    dsb     sy
    isb
    tlbi    vmalle1
    dsb     sy
    isb
    msr     daif, x20
    ldr     x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    mov     x0, #0
    ret
    .size jt_probe_switch, .-jt_probe_switch
    .section .note.GNU-stack,"",%progbits
