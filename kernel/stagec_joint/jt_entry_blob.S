/* SPDX-License-Identifier: GPL-2.0 */
/* Executable copy of the reviewed entry page embedded in module .text.
 *
 * The entry fixture writes the all-zero ENT_EMPTY_ROOT into TTBR0_EL1 and
 * then restores the real root.  Executing from a 4 KiB-aligned executable
 * module mapping keeps the code reachable across that switch.  The two
 * fault-pointer slots at +0x7f0/+0x7f8 are patched at run time; all other
 * bytes match the reviewed entry page. */
    .section .text.jt_entry,"ax"
    .balign 4096
    .global jt_entry_blob
    .type jt_entry_blob,%object
jt_entry_blob:
    .include "jt_entry_page.inc"
    .global jt_entry_blob_end
jt_entry_blob_end:
    .size jt_entry_blob, .-jt_entry_blob
    .section .note.GNU-stack,"",%progbits
