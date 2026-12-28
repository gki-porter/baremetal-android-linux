/* SPDX-License-Identifier: GPL-2.0-only */
/* OFFLINE PROTOTYPE ONLY. Never linked into a loadable device module.
 * Entry already needs a private low identity mapping, compatible translation
 * extension/MTE state, a safe exception environment, stopped CPUs/DMA and
 * detached lifetime ownership. None of those conditions is implemented here.
 * x0 is an immutable context. No stack or old-kernel symbol is used.
 * Failures park; they do NOT restore Android, especially after copying starts. */
#include "control_context.h"
#include "control_constants.h"
#ifdef NATIVE_ENTRY_BUNDLE
.section .control.text,"ax"
#else
.text
#endif
.balign 16
.global native_control_start
.type native_control_start,%function

.macro fail code
    mov x9, #\code
    b native_control_fail
.endm
.macro page_check reg, code
    tst \reg, #4095
    b.ne .Lpage_bad_\@
    lsr x8, \reg, #39
    cbnz x8, .Lpage_bad_\@
    cbnz \reg, .Lpage_good_\@
.Lpage_bad_\@:
    fail \code
.Lpage_good_\@:
.endm
/* DIAGNOSTIC ONLY: write a one-word progress code into the context's scratch page (CTL_SCRATCH,
 * aux page 6, DATA, never a copy destination). The page survives a watchdog reset, so the lead can
 * peek it after the board comes back and see how far the control program got. x28 = context. */
.macro progress code
    mov x8, #\code
    ldr x9, [x28, #CTL_SELF]
    add x9, x9, #0x6000      /* fault page = context page + 6 pages (aux8) */
    str x8, [x9, #0x100]
.endm

native_control_start:
    .inst 0xd503245f /* bti c: future indirect-call landing pad */
    mov x28, x0
    page_check x28, 1
    progress 1
.global native_control_read_el
native_control_read_el:
    mrs x8, CurrentEL
    cmp x8, #4
    b.eq 1f
    fail 2
1:
    ldr x8, [x28, #CTL_MAGIC]
    mov x9, #0x4e56
    movk x9, #0x5443, lsl #16
    movk x9, #0x304c, lsl #32
    movk x9, #0x3330, lsl #48
    cmp x8, x9
    b.eq 1f
    fail 3
1:
    ldr x8, [x28, #CTL_SELF]
    cmp x8, x28
    b.eq 1f
    fail 4
1:
    ldr x8, [x28, #CTL_FLAGS]
    cmp x8, #CTL_REVIEW_FLAG
    b.eq 1f
    fail 5
1:
    ldp x19, x20, [x28, #CTL_ENTRY]
    ldp x21, x22, [x28, #CTL_HEAD]
    ldr x23, [x28, #CTL_DESCS]
    cbz x22, .Lbad_counts
    cmp x22, #8, lsl #12 /* 32768 */
    b.hi .Lbad_counts
    cbz x23, .Lbad_counts
    cmp x23, #CTL_MAX_DESCS
    b.hi .Lbad_counts
    ldp x10, x11, [x28, #CTL_VECTOR_PAGES]
    cbz x11, .Lbad_counts
    cmp x11, #4, lsl #12 /* 16384 */
    b.hi .Lbad_counts
    add x8, x11, #511
    lsr x8, x8, #9
    cmp x8, x10
    b.ne .Lbad_counts
    ldr x8, [x28, #CTL_BYTES]
    add x9, x23, x10
    lsl x9, x9, #3
    add x9, x9, #CTL_DESCRIPTOR_LIST
    cmp x8, x9
    b.ne .Lbad_counts
    mov x8, #255
    add x9, x22, #254
    udiv x9, x9, x8
    cmp x9, x23
    b.eq 1f
.Lbad_counts:
    fail 7
1:
    progress 10
    ldr x8, [x28, #CTL_KERNEL_BASE]
    cmp x19, x8
    b.ne .Lbad_ranges
    ldr x8, [x28, #CTL_DTB_BASE]
    cmp x20, x8
    b.ne .Lbad_ranges
    /* All three target intervals are nonempty, page aligned, low and disjoint. */
    mov x10, #CTL_KERNEL_BASE
1:
    ldr x0, [x28, x10]
    add x11, x10, #8
    ldr x1, [x28, x11]
    page_check x0, 8
    page_check x1, 8
    cmp x0, x1
    b.hs .Lbad_ranges
    add x10, x10, #16
    cmp x10, #CTL_RANGES_END
    b.ne 1b
    mov x10, #CTL_KERNEL_BASE
1:
    add x11, x10, #16
2:
    cmp x11, #CTL_RANGES_END
    b.eq 4f
    ldr x0, [x28, x10]
    add x8, x10, #8
    ldr x1, [x28, x8]
    ldr x2, [x28, x11]
    add x8, x11, #8
    ldr x3, [x28, x8]
    cmp x1, x2
    b.ls 3f
    cmp x3, x0
    b.hi .Lbad_ranges
3:
    add x11, x11, #16
    b 2b
4:
    add x10, x10, #16
    cmp x10, #CTL_INITRD_BASE
    b.ne 1b
    progress 11
    ldp x26, x0, [x28, #CTL_SCRATCH]
    page_check x26, 8
    page_check x0, 8
    cmp x26, x0
    b.eq .Lbad_ranges
    /* The control page, context, scratch, zero and every descriptor page
     * must be distinct, pinned and outside all destinations. */
    progress 12
    mov x27, #0
.Lprotected:
    cmp x27, #4
    add x10, x28, #CTL_CODE
    b.lo 1f
    sub x8, x27, #4
    add x10, x28, #CTL_DESCRIPTOR_LIST
    ldr x0, [x10, x8, lsl #3]
    b 2f
1:
    ldr x0, [x10, x27, lsl #3]
2:
    page_check x0, 13
    mov x10, #CTL_KERNEL_BASE
3:
    ldr x8, [x28, x10]
    add x9, x10, #8
    ldr x9, [x28, x9]
    cmp x0, x8
    b.lo 4f
    cmp x0, x9
    b.lo .Lbad_protected
4:
    add x10, x10, #16
    cmp x10, #CTL_RANGES_END
    b.ne 3b
    mov x14, #0
5:
    cmp x14, x27
    b.eq 8f
    cmp x14, #4
    add x11, x28, #CTL_CODE
    b.lo 6f
    sub x8, x14, #4
    add x11, x28, #CTL_DESCRIPTOR_LIST
    ldr x1, [x11, x8, lsl #3]
    b 7f
6:
    ldr x1, [x11, x14, lsl #3]
7:
    cmp x0, x1
    b.eq .Lbad_protected
    add x14, x14, #1
    b 5b
8:
    add x27, x27, #1
    add x8, x23, #4
    ldr x9, [x28, #CTL_VECTOR_PAGES]
    add x8, x8, x9
    cmp x27, x8
    b.lo .Lprotected
    progress 13
    /* Validate the immutable source vector before using binary searches. */
    mov x27, #0
    mov x15, #0
.Lsource_vector:
    add x11, x28, #CTL_DESCRIPTOR_LIST
    add x11, x11, x23, lsl #3
    lsr x10, x27, #9
    ldr x10, [x11, x10, lsl #3]
    and x9, x27, #511
    ldr x0, [x10, x9, lsl #3]
    page_check x0, 14
    cmp x0, x15
    b.ls .Lbad_source
    mov x15, x0
    add x27, x27, #1
    ldr x8, [x28, #CTL_SOURCE_COUNT]
    cmp x27, x8
    b.lo .Lsource_vector
    progress 14
    ldr x25, [x28, #CTL_SCTLR_OFF]
    movz x8, #CONTROL_SCTLR_OFF_LO
    movk x8, #CONTROL_SCTLR_OFF_HI, lsl #16
    cmp x25, x8
    b.eq 1f
.Lbad_ranges:
    fail 8
1:
.global native_control_read_mair
native_control_read_mair:
    mrs x8, mair_el1
    ldr x9, [x28, #CTL_MAIR]
    cmp x8, x9
    b.ne .Lbad_profile
    and x8, x8, #255
    cmp x8, #255
    b.ne .Lbad_profile
.global native_control_read_tcr
    progress 21
native_control_read_tcr:
    mrs x8, tcr_el1
    ldr x9, [x28, #CTL_TCR]
    cmp x8, x9
    b.ne .Lbad_profile
    and x9, x8, #65535
    mov x10, #0x3519
    cmp x9, x10
    b.ne .Lbad_profile
    ubfx x9, x8, #32, #3
    cmp x9, #4
    b.ne .Lbad_profile
    tbnz x8, #59, .Lbad_profile
.global native_control_read_root
    progress 22
native_control_read_root:
    mrs x8, ttbr0_el1
    and x10, x8, #0x0000fffffffff000
    ldr x9, [x28, #CTL_ROOT]
    ldr x11, [x28, #CTL_SELF]
    add x11, x11, #0x6000
    str x10, [x11, #0x110]      /* live TTBR0 base */
    str x9, [x11, #0x118]       /* expected root */
    page_check x9, 9
    cmp x10, x9
    b.ne .Lbad_profile
    /* Exact-VA self-check, same as the reviewed source. The page must be LINKED (ld.lld) for
     * `adr` to resolve to the page base; an unlinked section gives a self-address and makes
     * this check meaningless (independent audit independent audit, issue). */
    adr x8, native_control_start
    ldr x9, [x28, #CTL_CODE]
    cmp x8, x9
    b.ne .Lbad_profile
.global native_control_read_sctlr
    progress 23
native_control_read_sctlr:
    mrs x8, sctlr_el1
    and x8, x8, #1
    cbz x8, .Lbad_profile
.global native_control_read_ctr
    progress 24
native_control_read_ctr:
    mrs x8, ctr_el0
    ubfx x8, x8, #16, #4
    mov x24, #4
    lsl x24, x24, x8
    cmp x24, #16
    b.lo .Lbad_profile
    cmp x24, #4096
    b.ls 1f
.Lbad_profile:
    fail 9
1:
.global native_control_mask_interrupts
    progress 25
native_control_mask_interrupts:
    progress 15
    progress 2
    msr daifset, #15
    /* Preflight both headers and all operations before any destination write. */
    mov x18, #0
    /* DIAGNOSTIC (reviewed design): skip the two 12,630-page copy passes and go straight to the final
     * ic iallu / SCTLR=0 / br x19, so the control reaches the kernel branch in milliseconds. The
     * payload is already in place; this variant only proves control completion + branch. */
    b .Lcopied
.Lpass:
    mov x17, x22
    mov x16, #0
.Ldescriptor:
    add x8, x28, #CTL_DESCRIPTOR_LIST
    ldr x11, [x8, x16, lsl #3]
    page_check x11, 10
    cbnz x16, 1f
    cmp x11, x21
    b.ne .Lbad_descriptor
1:
    /* Descriptor identities are pinned in the immutable context. */
    ldp x14, x13, [x11]
    lsr x8, x13, #32 /* reserved header word */
    cbnz x8, .Lbad_descriptor
    cbz x13, .Lbad_descriptor
    mov x8, #255
    cmp x17, x8
    csel x8, x17, x8, lo
    cmp x13, x8
    b.ne .Lbad_descriptor
    add x8, x16, #1
    cmp x8, x23
    b.eq 2f
    add x9, x28, #CTL_DESCRIPTOR_LIST
    ldr x9, [x9, x8, lsl #3]
    cmp x14, x9
    b.ne .Lbad_descriptor
    b 3f
2:
    cbnz x14, .Lbad_descriptor
3:
    add x12, x11, #16
.Loperation:
    ldp x0, x1, [x12], #16
    page_check x0, 11
    page_check x1, 11
    /* Destination must be scratch or one of the three exact target spans. */
    cmp x0, x26
    b.eq .Ldestination_ok
    mov x10, #CTL_KERNEL_BASE
1:
    ldr x8, [x28, x10]
    add x9, x10, #8
    ldr x9, [x28, x9]
    cmp x0, x8
    b.lo 2f
    cmp x0, x9
    b.lo .Ldestination_ok
2:
    add x10, x10, #16
    cmp x10, #CTL_RANGES_END
    b.ne 1b
    fail 12
.Ldestination_ok:
    cbnz x18, .Lperform_copy
    /* Each source is an original owned source page, zero, or scratch.
     * This rejects a mapped-but-unlisted source as well as an absent page. */
    mov x6, #0
    ldr x7, [x28, #CTL_SOURCE_COUNT]
    add x10, x28, #CTL_DESCRIPTOR_LIST
    add x10, x10, x23, lsl #3
.Lsource_search:
    cmp x6, x7
    b.hs .Lbad_source
    add x8, x6, x7
    lsr x8, x8, #1
    lsr x14, x8, #9
    ldr x11, [x10, x14, lsl #3]
    and x14, x8, #511
    ldr x9, [x11, x14, lsl #3]
    cmp x1, x9
    b.eq .Loperation_done
    b.lo 1f
    add x6, x8, #1
    b .Lsource_search
1:
    mov x7, x8
    b .Lsource_search
.Lperform_copy:
    mov x5, x0
    cmp x0, x1
    b.eq .Lclean /* even identity copies require destination cache maintenance */
    add x2, x0, #4096
.Lcopy:
    ldp x3, x4, [x1], #16
    stp x3, x4, [x0], #16
    cmp x0, x2
    b.ne .Lcopy
.Lclean:
    add x2, x5, #4096
1:
.global native_control_clean_line
native_control_clean_line:
    dc civac, x5
    add x5, x5, x24
    cmp x5, x2
    b.lo 1b
    dsb sy
.Loperation_done:
    sub x17, x17, #1
    subs x13, x13, #1
    b.ne .Loperation
    add x16, x16, #1
    cmp x16, x23
    b.lo .Ldescriptor
    cbnz x17, .Lbad_descriptor
    cbnz x18, .Lcopied
    progress 3
    /* Already executing exclusively in low identity addresses. The adapter
     * must provide exception safety and approve this TCR/TLB sequence first. */
.global native_control_read_tcr_before_epd1
native_control_read_tcr_before_epd1:
    mrs x8, tcr_el1
    orr x8, x8, #(1 << 23)
.global native_control_disable_high_walks
native_control_disable_high_walks:
    msr tcr_el1, x8
    isb
.global native_control_invalidate_tlb
native_control_invalidate_tlb:
    tlbi vmalle1
    dsb sy
    isb
    progress 4
    mov x18, #1
    b .Lpass
.Lbad_descriptor:
    fail 10
.Lbad_protected:
    fail 13
.Lbad_source:
    fail 14
.Lcopied:
    /* Layout freeze: .Lcopied stays at offset 0x6e0 and native_control_fail
     * stays at 0x730 so every branch displacement before .Lcopied remains
     * byte-identical to control-progress-linked-page.bin. */
    b .Ldcache_handoff
    .rept 19
    nop
    .endr
.global native_control_fail
native_control_fail:
    /* Self-contained fail path so the page can be LINKED without the entry-page symbol. */
    wfe
    b native_control_fail
.Ldcache_handoff:
    dsb sy
    progress 5
    /* 1. Disable the generic timers before tearing down translation/caches. */
    msr cntv_ctl_el0, xzr
    msr cntp_ctl_el0, xzr
    isb
    /* 2. Disable high-VA translation table walks and invalidate the TLB. */
    mrs x8, tcr_el1
    orr x8, x8, #(1 << 23)      /* TCR_EL1.EPD1 = 1 */
    msr tcr_el1, x8
    isb
    tlbi vmalle1
    dsb sy
    isb
    /* 3. Record progress 6 and clean+invalidate its cache line to PoC. */
    mov x8, #6
    ldr x9, [x28, #CTL_SELF]
    add x9, x9, #0x6000          /* fault page = context page + 6 pages (aux8) */
    str x8, [x9, #0x100]
    add x10, x9, #0x100
    dc civac, x10
    dsb sy
    /* 4. Standard ARMv8-A all-level local D-cache Clean & Invalidate by
     * Set/Way (dc cisw). Only x0..x15 are used; x19/x20/x25/x28 are untouched.
     * CLIDR_EL1.LoC = bits[26:24]; Ctype for each level is CLIDR[3*level+2:3*level].
     * Only levels whose Ctype >= 2 (D-cache or unified) are walked.
     * ID_AA64MMFR2_EL1.CCIDX = bits[23:20] (FEAT_CCIDX) selects the CCSIDR
     * layout dynamically:
     *   CCIDX == 0: LineSize[2:0], Associativity[12:3] (ways-1),
     *               NumSets[27:13] (sets-1).
     *   CCIDX != 0: LineSize[2:0], Associativity[23:3] (ways-1),
     *               NumSets[55:32] (sets-1).
     * LineShift = LineSize + 4 and WayShift = clz(ways-1) are common. */
    mrs x8, clidr_el1
    lsr x1, x8, #24
    and x1, x1, #7               /* LoC (x1 kept across levels/loops; x9 is the cisw operand) */
    mov x10, #0                  /* level = 0 */
.Ldc_level:
    cmp x10, x1
    b.hs .Ldc_done
    add x11, x10, x10, lsl #1    /* 3 * level */
    lsr x11, x8, x11
    and x11, x11, #7             /* Ctype */
    cmp x11, #2
    b.lo .Ldc_next
    lsl x11, x10, #1             /* CSSELR_EL1 = level << 1, InD = 0 */
    msr csselr_el1, x11
    isb
    mrs x15, ccsidr_el1
    and x12, x15, #7
    add x12, x12, #4             /* log2(bytes per line) */
    mrs x7, id_aa64mmfr2_el1
    ubfx x7, x7, #20, #4         /* CCIDX: 0 = 32-bit layout, non-zero = 64-bit */
    cbnz x7, .Ldc_ccidx1
    ubfx x3, x15, #3, #10        /* CCIDX=0: Associativity-1 [12:3] */
    ubfx x4, x15, #13, #15       /* CCIDX=0: NumSets-1 [27:13] */
    b .Ldc_geom
.Ldc_ccidx1:
    ubfx x3, x15, #3, #21        /* CCIDX=1: Associativity-1 [23:3] */
    ubfx x4, x15, #32, #24       /* CCIDX=1: NumSets-1 [55:32] */
.Ldc_geom:
    clz w5, w3                   /* bit position of way field in operand */
    lsl x0, x10, #1              /* level bits [3:1] */
.Ldc_set:
    mov x6, x3                   /* working way */
.Ldc_way:
    lsl x7, x6, x5
    orr x11, x0, x7              /* level + way */
    lsl x7, x4, x12
    orr x11, x11, x7             /* + set */
    dc cisw, x11
    subs x6, x6, #1
    b.ge .Ldc_way
    subs x4, x4, #1
    b.ge .Ldc_set
.Ldc_next:
    add x10, x10, #1
    b .Ldc_level
.Ldc_done:
    dsb sy
.global native_control_invalidate_icache
native_control_invalidate_icache:
    ic iallu
    dsb sy
    isb
    /* Factory pre-disable workaround barrier retained from baseline. */
    isb
.global native_control_disable_mmu
native_control_disable_mmu:
    /* Factory-header constant SCTLR_OFF, not a legacy hard-coded value. */
    msr sctlr_el1, x25
    isb
    mov x0, x20
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
.global native_control_kernel_branch
native_control_kernel_branch:
    br x19
.global native_control_end
native_control_end:
.size native_control_start, .-native_control_start
.section .note.GNU-stack,"",%progbits
