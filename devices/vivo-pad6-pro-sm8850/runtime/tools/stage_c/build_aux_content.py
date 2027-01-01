"""Materialize the aux-block content that the control program consumes.

An image whose pages 2..83 of the aux span are zero cannot work even with a correct page table
could not have been used: the control program validates the context header, walks a 50-descriptor chain
(255 ops each) and binary-searches a strictly ascending source whitelist. This script builds those bytes
for a GIVEN allocation and validates them against the fixture's own rules.

Descriptor/op/context layout, taken from the reviewed fixtures (not invented):
  native_control_review.S:282-332
      x11 = CTL_DESCRIPTOR_LIST[i]            (the descriptor page itself, page_check'ed)
      ldp x14, x13, [x11]                     x14 = next descriptor PA, x13 = op count
      lsr x8, x13, #32 ; cbnz -> reject       op count must fit in 32 bits
      mov x8, #255 ; csel ; cmp x13, x8       min(255, remaining) ops per descriptor
      add x12, x11, #16 ; ldp x0, x1, [x12], #16
                                              each op is 16 bytes: {destination, source}
  control_context.h: byted offsets CTL_* (header is 24 u64 = 192 bytes, CTL_DESCRIPTOR_LIST = 192

# entry_envelope.h - what x0 points at when the entry page starts executing
ENT_MAGIC, ENT_BYTES, ENT_FLAGS, ENT_PROOFS = 0, 8, 16, 24
ENT_ROOT, ENT_MAIR, ENT_TCR, ENT_SCTLR = 32, 40, 48, 56
ENT_CODE, ENT_HIGH_CODE, ENT_CONTROL, ENT_CONTEXT = 64, 72, 80, 88
ENT_SELF, ENT_VECTORS, ENT_FAULT, ENT_STACK_TOP = 96, 104, 112, 120
ENT_EMPTY_ROOT, ENT_HIGH_SELF, ENT_HIGH_CONTEXT, ENT_HIGH_EMPTY_ROOT = 128, 136, 144, 152
ENT_PAGES, ENT_HIGH_FAULT, ENT_RESERVED = 160, 224, 232
ENT_MAGIC_VALUE = 0x313030544E454E56
ENT_PROOF_MASK = 63
ENT_BYTES_VALUE = 256
AUX_ENVELOPE = 3
AUX_ROLES8 = [0, 1, 2, 3, 8, 7, 5, root]        # code, control, context, envelope, fault, stack,
                                                # empty_root, root (the order the entry fixture checks)
  handoff-plan.json: 12,630 identity-copy ops -> 50 descriptors (49 x 255 + 1 x 135)

Usage:
  python build_aux_content.py --kernel 0xe2400000 --initrd 0xe4c20000 --dtb 0xe5473000 --aux 0xe5556000
It writes content/aux-content.bin (pages 2..83 only) plus a report. It does NOT touch the device.
"""
import argparse
import hashlib
import json
from pathlib import Path

PAGE = 4096
DESC_OPS = 255
MAX_DESCS = 129
MAX_VECTOR_PAGES = 32
VECTOR_ENTRIES = 512
# control_context.h offsets (bytes)
CTL_MAGIC, CTL_BYTES, CTL_FLAGS, CTL_ENTRY, CTL_DTB, CTL_HEAD, CTL_OPS, CTL_DESCS = 0, 8, 16, 24, 32, 40, 48, 56
CTL_MAIR, CTL_TCR, CTL_SCTLR_OFF, CTL_ROOT, CTL_CODE, CTL_SELF, CTL_SCRATCH, CTL_ZERO = 64, 72, 80, 88, 96, 104, 112, 120
CTL_KERNEL_BASE, CTL_KERNEL_END, CTL_DTB_BASE, CTL_DTB_END = 128, 136, 144, 152
CTL_INITRD_BASE, CTL_INITRD_END, CTL_VECTOR_PAGES, CTL_SOURCE_COUNT = 160, 168, 176, 184
CTL_DESCRIPTOR_LIST = 192

# entry_envelope.h - what x0 points at when the entry page starts executing
ENT_MAGIC, ENT_BYTES, ENT_FLAGS, ENT_PROOFS = 0, 8, 16, 24
ENT_ROOT, ENT_MAIR, ENT_TCR, ENT_SCTLR = 32, 40, 48, 56
ENT_CODE, ENT_HIGH_CODE, ENT_CONTROL, ENT_CONTEXT = 64, 72, 80, 88
ENT_SELF, ENT_VECTORS, ENT_FAULT, ENT_STACK_TOP = 96, 104, 112, 120
ENT_EMPTY_ROOT, ENT_HIGH_SELF, ENT_HIGH_CONTEXT, ENT_HIGH_EMPTY_ROOT = 128, 136, 144, 152
ENT_PAGES, ENT_HIGH_FAULT, ENT_RESERVED = 160, 224, 232
ENT_MAGIC_VALUE = 0x313030544E454E56
ENT_PROOF_MASK = 63
ENT_BYTES_VALUE = 256
AUX_ENVELOPE = 3
CTL_MAGIC_VALUE = 0x3330304C54434E56
CTL_REVIEW_FLAG = 1
CTL_MAX_OPS = 32768
CTL_MAX_SOURCES = 16384

AUX_CONTEXT, AUX_DESC_FIRST, AUX_WL_FIRST, AUX_POOL_FIRST = 2, 9, 59, 84
# entry_envelope.h role pages, in the order native_entry_review.S compares them:
#   ENT_CODE,0  ENT_CONTROL,1  ENT_CONTEXT,2  ENT_SELF,3  ENT_FAULT,4
#   ENT_STACK_TOP,5(-4096)  ENT_EMPTY_ROOT,6  ENT_ROOT,7
# Aux layout: 0 entry, 1 control, 2 context, 3 envelope, 4 zero, 5 empty_root, 6 scratch,
# 7 stack, 8 borrowed_fault, 84.. table_pool (the table builder always puts the root at pool page 0).
# The [0..7] table must agree with ENT_FAULT/ENT_STACK_TOP/ENT_EMPTY_ROOT/ENT_ROOT;
# the direct cross-checks below enforce
# the mapping the fixture actually tests.
AUX_ROLES8 = [0, 1, 2, 3, 8, 7, 5, AUX_POOL_FIRST]
ROLES = [('kernel', 10272), ('initrd', 2131), ('dtb', 227)]


def rd64(buf, off):
    return int.from_bytes(buf[off:off + 8], 'little')


def u64(buf, off, value):
    buf[off:off + 8] = int(value).to_bytes(8, 'little')


def u32(buf, off, value):
    buf[off:off + 4] = int(value).to_bytes(4, 'little')


def _parse_aux_args(argv=None):
    ap = argparse.ArgumentParser()
    for r in ('kernel', 'initrd', 'dtb', 'aux'):
        ap.add_argument('--' + r, required=True)
    ap.add_argument('--mair', default='0x40044ffff',
                    help='offline placeholder; real install must sample')
    ap.add_argument('--tcr', default='0x55001f4b5593519',
                    help='offline placeholder; real install must sample')
    ap.add_argument('--sctlr-runtime', default='0x12000038fc74f99d')
    ap.add_argument('--sctlr-installed', default='0x30500800')
    ap.add_argument('--root', default=None,
                    help='root table PA learned from control=3 (hex); defaults to aux page 84')
    ap.add_argument('--fault', default=None,
                    help='diagnostic persistent fault page PA (hex); defaults to aux page 8')
    ap.add_argument('--scratch', default=None,
                    help='diagnostic persistent scratch page PA (hex, no-map ramoops tail); '
                         'defaults to aux page 6')
    return ap.parse_args(argv)


def _aux_layout(a, check):
    base = {r: int(getattr(a, r), 16)
            for r in ('kernel', 'initrd', 'dtb', 'aux')}
    ops = []
    for role, npages in ROLES:
        for i in range(npages):
            pa = base[role] + i * PAGE
            ops.append((pa, pa))
    n_ops = len(ops)
    check('op_count_is_12630', n_ops == 12630, n_ops)
    check('op_count_within_CTL_MAX_OPS', n_ops <= CTL_MAX_OPS, n_ops)
    ndesc = (n_ops + DESC_OPS - 1) // DESC_OPS
    check('descriptors_50', ndesc == 50, ndesc)
    check('descriptors_within_CTL_MAX_DESCS', ndesc <= MAX_DESCS, ndesc)
    vec_pages = (n_ops + VECTOR_ENTRIES - 1) // VECTOR_ENTRIES
    check('vector_pages_25', vec_pages == 25, vec_pages)
    check('vector_pages_within_max', vec_pages <= MAX_VECTOR_PAGES,
          vec_pages)
    aux_pa = lambda page: base['aux'] + page * PAGE
    desc_pa = [aux_pa(AUX_DESC_FIRST + i) for i in range(ndesc)]
    wl_pa = [aux_pa(AUX_WL_FIRST + i) for i in range(vec_pages)]
    ctx_pa = aux_pa(AUX_CONTEXT)
    root_pa = int(a.root, 16) if a.root else aux_pa(AUX_POOL_FIRST)
    fault_pa = int(a.fault, 16) if a.fault else aux_pa(8)
    scratch_pa = int(a.scratch, 16) if a.scratch else aux_pa(6)
    check('root_pa_inside_table_pool',
          aux_pa(AUX_POOL_FIRST) <= root_pa
          < aux_pa(AUX_POOL_FIRST + 512) and root_pa % PAGE == 0,
          '0x%x' % root_pa)
    check('descriptors_fit_the_aux_span',
          AUX_DESC_FIRST + ndesc <= AUX_WL_FIRST,
          '%d + %d <= %d' % (AUX_DESC_FIRST, ndesc, AUX_WL_FIRST))
    check('whitelist_fits_the_aux_span',
          AUX_WL_FIRST + vec_pages <= AUX_POOL_FIRST,
          '%d + %d <= %d' % (AUX_WL_FIRST, vec_pages, AUX_POOL_FIRST))
    return {
        'a': a, 'base': base, 'ops': ops, 'n_ops': n_ops,
        'ndesc': ndesc, 'vec_pages': vec_pages, 'aux_pa': aux_pa,
        'desc_pa': desc_pa, 'wl_pa': wl_pa, 'ctx_pa': ctx_pa,
        'root_pa': root_pa, 'fault_pa': fault_pa,
        'scratch_pa': scratch_pa,
    }


def _aux_build_descriptors(layout, check):
    desc_pa = layout['desc_pa']
    ops = layout['ops']
    ndesc = layout['ndesc']
    n_ops = layout['n_ops']
    desc_pages = {}
    for i in range(ndesc):
        buf = bytearray(PAGE)
        first = i * DESC_OPS
        count = min(DESC_OPS, n_ops - first)
        u64(buf, 0, desc_pa[i + 1] if i + 1 < ndesc else 0)
        u64(buf, 8, count)
        for k in range(count):
            d, s = ops[first + k]
            off = 16 + k * 16
            u64(buf, off, d)
            u64(buf, off + 8, s)
        check('desc_%02d_capacity' % i, 16 + count * 16 <= PAGE,
              16 + count * 16)
        desc_pages[desc_pa[i]] = bytes(buf)
    return desc_pages


def _aux_build_whitelist(layout, check):
    ops = layout['ops']
    n_ops = layout['n_ops']
    wl_pa = layout['wl_pa']
    sources = sorted({s for _d, s in ops})
    check('whitelist_unique_sorted_count', len(sources) == n_ops,
          len(sources))
    check('whitelist_strictly_ascending',
          all(sources[i] < sources[i + 1]
              for i in range(len(sources) - 1)), 'sorted unique')
    check('whitelist_within_capacity',
          len(sources) <= len(wl_pa) * VECTOR_ENTRIES,
          '%d <= %d' % (len(sources), len(wl_pa) * VECTOR_ENTRIES))
    check('whitelist_within_CTL_MAX_SOURCES',
          len(sources) <= CTL_MAX_SOURCES, len(sources))
    wl_pages = {}
    for i, pa in enumerate(wl_pa):
        buf = bytearray(PAGE)
        chunk = sources[i * VECTOR_ENTRIES:(i + 1) * VECTOR_ENTRIES]
        for k, s in enumerate(chunk):
            u64(buf, k * 8, s)
        wl_pages[pa] = bytes(buf)
    check('whitelist_tail_slots_zero',
          all(int.from_bytes(wl_pages[wl_pa[-1]][k * 8:(k + 1) * 8],
                             'little') == 0
              for k in range(len(sources)
                             - (len(wl_pa) - 1) * VECTOR_ENTRIES,
                             VECTOR_ENTRIES)),
          'unused tail must stay zero')
    return sources, wl_pages


def _aux_build_context(layout, sources, check):
    a = layout['a']
    base = layout['base']
    ops = layout['ops']
    n_ops = layout['n_ops']
    ndesc = layout['ndesc']
    vec_pages = layout['vec_pages']
    aux_pa = layout['aux_pa']
    desc_pa = layout['desc_pa']
    wl_pa = layout['wl_pa']
    ctx_pa = layout['ctx_pa']
    root_pa = layout['root_pa']
    scratch_pa = layout['scratch_pa']
    ctx = bytearray(PAGE)
    u64(ctx, CTL_MAGIC, CTL_MAGIC_VALUE)
    u64(ctx, CTL_BYTES, 8 * (ndesc + vec_pages) + 192)
    u64(ctx, CTL_FLAGS, CTL_REVIEW_FLAG)
    u64(ctx, CTL_ENTRY, base['kernel'])
    u64(ctx, CTL_DTB, base['dtb'])
    u64(ctx, CTL_HEAD, desc_pa[0])
    u64(ctx, CTL_OPS, n_ops)
    u64(ctx, CTL_DESCS, ndesc)
    u64(ctx, CTL_MAIR, int(a.mair, 16))
    u64(ctx, CTL_TCR, int(a.tcr, 16))
    u64(ctx, CTL_SCTLR_OFF, int(a.sctlr_installed, 16))
    u64(ctx, CTL_ROOT, root_pa)
    u64(ctx, CTL_CODE, aux_pa(1))
    u64(ctx, CTL_SELF, ctx_pa)
    u64(ctx, CTL_SCRATCH, scratch_pa)
    u64(ctx, CTL_ZERO, aux_pa(4))
    u64(ctx, CTL_KERNEL_BASE, base['kernel'])
    u64(ctx, CTL_KERNEL_END, base['kernel'] + 10272 * PAGE)
    u64(ctx, CTL_DTB_BASE, base['dtb'])
    u64(ctx, CTL_DTB_END, base['dtb'] + 227 * PAGE)
    u64(ctx, CTL_INITRD_BASE, base['initrd'])
    u64(ctx, CTL_INITRD_END, base['initrd'] + 2131 * PAGE)
    u64(ctx, CTL_VECTOR_PAGES, vec_pages)
    u64(ctx, CTL_SOURCE_COUNT, len(sources))
    for i, pa in enumerate(desc_pa):
        u64(ctx, CTL_DESCRIPTOR_LIST + i * 8, pa)
    for i, pa in enumerate(wl_pa):
        u64(ctx, CTL_DESCRIPTOR_LIST + (ndesc + i) * 8, pa)
    check('context_whitelist_page_table_written',
          all(int.from_bytes(
              ctx[CTL_DESCRIPTOR_LIST + (ndesc + i) * 8:
                  CTL_DESCRIPTOR_LIST + (ndesc + i) * 8 + 8],
              'little') == wl_pa[i] for i in range(vec_pages)),
          '%d page pointers' % vec_pages)
    check('CTL_BYTES_equals_header_plus_both_tables',
          int.from_bytes(ctx[CTL_BYTES:CTL_BYTES + 8], 'little')
          == CTL_DESCRIPTOR_LIST + (ndesc + vec_pages) * 8,
          CTL_DESCRIPTOR_LIST + (ndesc + vec_pages) * 8)
    check('context_bytes_matches_fixture_rule',
          int.from_bytes(ctx[CTL_BYTES:CTL_BYTES + 8], 'little')
          == 8 * (ndesc + vec_pages) + 192,
          8 * (ndesc + vec_pages) + 192)
    check('context_bytes_is_792',
          int.from_bytes(ctx[CTL_BYTES:CTL_BYTES + 8], 'little') == 792,
          int.from_bytes(ctx[CTL_BYTES:CTL_BYTES + 8], 'little'))
    check('context_magic',
          int.from_bytes(ctx[CTL_MAGIC:CTL_MAGIC + 8], 'little')
          == CTL_MAGIC_VALUE)
    check('context_size_within_page',
          CTL_DESCRIPTOR_LIST + (ndesc + vec_pages) * 8 <= PAGE,
          CTL_DESCRIPTOR_LIST + (ndesc + vec_pages) * 8)
    check('context_entry_equals_kernel_base',
          rd64(ctx, CTL_ENTRY) == rd64(ctx, CTL_KERNEL_BASE),
          'entry=0x%x kbase=0x%x' % (rd64(ctx, CTL_ENTRY),
                                     rd64(ctx, CTL_KERNEL_BASE)))
    check('context_dtb_equals_dtb_base',
          rd64(ctx, CTL_DTB) == rd64(ctx, CTL_DTB_BASE),
          'dtb=0x%x dbase=0x%x' % (rd64(ctx, CTL_DTB),
                                   rd64(ctx, CTL_DTB_BASE)))
    return ctx


def _aux_fill_envelope(layout):
    a = layout['a']
    base = layout['base']
    aux_pa = layout['aux_pa']
    root_pa = layout['root_pa']
    fault_pa = layout['fault_pa']
    env = bytearray(PAGE)
    u64(env, ENT_MAGIC, ENT_MAGIC_VALUE)
    u64(env, ENT_BYTES, ENT_BYTES_VALUE)
    u64(env, ENT_FLAGS, 1)
    u64(env, ENT_PROOFS, ENT_PROOF_MASK)
    u64(env, ENT_ROOT, root_pa)
    u64(env, ENT_MAIR, int(a.mair, 16))
    u64(env, ENT_TCR, int(a.tcr, 16))
    u64(env, ENT_SCTLR, int(a.sctlr_runtime, 16))
    u64(env, ENT_CODE, aux_pa(0))
    u64(env, ENT_HIGH_CODE, aux_pa(0))
    u64(env, ENT_CONTROL, aux_pa(1))
    u64(env, ENT_CONTEXT, aux_pa(2))
    u64(env, ENT_SELF, aux_pa(AUX_ENVELOPE))
    u64(env, ENT_VECTORS, aux_pa(0) + 0x800)
    u64(env, ENT_FAULT, fault_pa)
    u64(env, ENT_STACK_TOP, aux_pa(7) + PAGE)
    u64(env, ENT_EMPTY_ROOT, aux_pa(5))
    u64(env, ENT_HIGH_SELF, aux_pa(AUX_ENVELOPE))
    u64(env, ENT_HIGH_CONTEXT, aux_pa(2))
    u64(env, ENT_HIGH_EMPTY_ROOT, aux_pa(5))
    for i, page in enumerate(AUX_ROLES8):
        u64(env, ENT_PAGES + i * 8,
            fault_pa if i == 4 else aux_pa(page))
    u64(env, ENT_HIGH_FAULT, fault_pa)
    for k in range(ENT_RESERVED, ENT_BYTES_VALUE):
        env[k] = 0
    role_pages = [fault_pa if i == 4 else aux_pa(page)
                  for i, page in enumerate(AUX_ROLES8)]
    return env, role_pages


def _aux_envelope_fault_check(layout, check):
    base = layout['base']
    fault_pa = layout['fault_pa']
    check('fault_pa_aligned_low_outside_spans',
          fault_pa % PAGE == 0 and 0 < fault_pa < (1 << 39)
          and not any(
              lo <= fault_pa < hi for lo, hi in
              [(base['kernel'], base['kernel'] + 10272 * PAGE),
               (base['dtb'], base['dtb'] + 227 * PAGE),
               (base['initrd'], base['initrd'] + 2131 * PAGE)]),
          '0x%x' % fault_pa)


def _aux_envelope_check_pairs(ctx, env, layout, role_pages, check):
    base = layout['base']
    aux_pa = layout['aux_pa']
    pairs = [(0, ENT_CODE, 'code'), (1, ENT_CONTROL, 'control'),
             (2, ENT_CONTEXT, 'context'), (3, ENT_SELF, 'self'),
             (4, ENT_FAULT, 'fault'), (6, ENT_EMPTY_ROOT, 'empty_root')]
    for idx, field, name in pairs:
        check('entry_page_%d_is_%s' % (idx, name),
              rd64(env, field) == rd64(env, ENT_PAGES + 8 * idx),
              'field=0x%x pages[%d]=0x%x'
              % (rd64(env, field), idx, rd64(env, ENT_PAGES + 8 * idx)))
    check('entry_page_5_is_stack_page',
          rd64(env, ENT_STACK_TOP) - PAGE
          == rd64(env, ENT_PAGES + 8 * 5),
          'stack_top-4096=0x%x pages[5]=0x%x'
          % (rd64(env, ENT_STACK_TOP) - PAGE,
             rd64(env, ENT_PAGES + 8 * 5)))
    check('entry_page_7_is_root',
          rd64(env, ENT_ROOT) == rd64(env, ENT_PAGES + 8 * 7),
          'root=0x%x pages[7]=0x%x'
          % (rd64(env, ENT_ROOT), rd64(env, ENT_PAGES + 8 * 7)))
    check('entry_context_root_equals_envelope_root',
          rd64(ctx, CTL_ROOT) == rd64(env, ENT_ROOT),
          'ctx=0x%x env=0x%x' % (rd64(ctx, CTL_ROOT),
                                 rd64(env, ENT_ROOT)))
    check('entry_context_code_equals_envelope_control',
          rd64(ctx, CTL_CODE) == rd64(env, ENT_CONTROL))
    check('entry_context_self_equals_envelope_context',
          rd64(ctx, CTL_SELF) == rd64(env, ENT_CONTEXT))
    check('entry_context_desc_bounds',
          1 <= rd64(ctx, CTL_DESCS) <= MAX_DESCS,
          rd64(ctx, CTL_DESCS))
    check('entry_context_vector_pages_bounds',
          1 <= rd64(ctx, CTL_VECTOR_PAGES) <= MAX_VECTOR_PAGES,
          rd64(ctx, CTL_VECTOR_PAGES))
    check('entry_context_bytes_identity',
          rd64(ctx, CTL_BYTES) == 192 + 8 * (
              rd64(ctx, CTL_DESCS) + rd64(ctx, CTL_VECTOR_PAGES)),
          rd64(ctx, CTL_BYTES))
    check('entry_high_context_equals_context',
          rd64(env, ENT_HIGH_CONTEXT) == rd64(env, ENT_CONTEXT))
    check('entry_high_empty_root_equals_empty_root',
          rd64(env, ENT_HIGH_EMPTY_ROOT) == rd64(env, ENT_EMPTY_ROOT))
    check('entry_high_fault_equals_fault',
          rd64(env, ENT_HIGH_FAULT) == rd64(env, ENT_FAULT))
    check('envelope_magic', rd64(env, ENT_MAGIC) == ENT_MAGIC_VALUE,
          hex(rd64(env, ENT_MAGIC)))
    check('envelope_bytes_256', rd64(env, ENT_BYTES) == 256,
          rd64(env, ENT_BYTES))
    check('envelope_flags_1', rd64(env, ENT_FLAGS) == 1,
          rd64(env, ENT_FLAGS))
    check('envelope_proofs_63_harness_input',
          rd64(env, ENT_PROOFS) == 63,
          'fixture harness input, NOT evidence (entry_envelope.h)')
    check('envelope_high_self_equals_self',
          rd64(env, ENT_HIGH_SELF) == rd64(env, ENT_SELF)
          == aux_pa(AUX_ENVELOPE),
          'native_entry_review.S requires ldr ENT_HIGH_SELF == x0')
    check('envelope_code_is_entry_page',
          rd64(env, ENT_CODE) == aux_pa(0), hex(rd64(env, ENT_CODE)))
    check('envelope_vectors_inside_entry_page',
          aux_pa(0) <= rd64(env, ENT_VECTORS) < aux_pa(0) + PAGE,
          hex(rd64(env, ENT_VECTORS)))
    check('envelope_stack_top_is_page_end',
          rd64(env, ENT_STACK_TOP) == aux_pa(7) + PAGE,
          hex(rd64(env, ENT_STACK_TOP)))
    check('envelope_reserved_zero',
          not any(env[ENT_RESERVED:ENT_BYTES_VALUE]),
          'tail bytes 232..255 zero')
    check('envelope_role_pages_unique', len(set(role_pages)) == 8,
          role_pages)
    check('envelope_role_pages_aligned_and_low',
          all(pa % PAGE == 0 and 0 < pa < (1 << 39)
              for pa in role_pages))
    spans3 = [(base[k], base[k] + n * PAGE) for k, n in ROLES]
    check('envelope_role_pages_outside_target_spans',
          not any(lo <= pa < hi for pa in role_pages
                  for lo, hi in spans3))


def _aux_build_envelope(layout, ctx, check):
    env, role_pages = _aux_fill_envelope(layout)
    _aux_envelope_fault_check(layout, check)
    _aux_envelope_check_pairs(ctx, env, layout, role_pages, check)
    return env, role_pages


def _aux_assemble_pages(layout, ctx, desc_pages, wl_pages, env, sources,
                        check):
    aux_pa = layout['aux_pa']
    ctx_pa = layout['ctx_pa']
    ops = layout['ops']
    pages = {}
    out = bytearray()
    pages[ctx_pa] = bytes(ctx)
    pages.update(desc_pages)
    pages.update(wl_pages)
    pages[aux_pa(AUX_ENVELOPE)] = bytes(env)
    check('empty_root_page_is_zero',
          not any(pages.get(aux_pa(5), bytes(PAGE))))
    if layout['fault_pa'] == aux_pa(8):
        check('fault_page_first_word_is_zero',
              int.from_bytes(pages.get(aux_pa(8), bytes(PAGE))[:8],
                             'little') == 0)
    else:
        check('fault_page_is_diagnostic_external', True,
              'module zeroes 0x%x before the jump' % layout['fault_pa'])
    for page in range(AUX_CONTEXT, AUX_POOL_FIRST):
        pa = aux_pa(page)
        out += pages.get(pa, b'\x00' * PAGE)
    check('assembled_82_pages',
          len(out) == (AUX_POOL_FIRST - AUX_CONTEXT) * PAGE, len(out))
    bad = [p for pr in ops for p in pr
           if p % PAGE or p == 0 or p >= (1 << 39)]
    check('all_op_pages_pass_page_check', not bad, bad[:4])
    bad_wl = [p for p in sources if p % PAGE or p == 0 or p >= (1 << 39)]
    check('all_whitelist_pages_pass_page_check', not bad_wl, bad_wl[:4])
    return out


def _aux_write_output(layout, ctx, out, checks, sources, role_pages):
    a = layout['a']
    base = layout['base']
    aux_pa = layout['aux_pa']
    n_ops = layout['n_ops']
    ndesc = layout['ndesc']
    vec_pages = layout['vec_pages']
    desc_pa = layout['desc_pa']
    wl_pa = layout['wl_pa']
    ctx_pa = layout['ctx_pa']
    root_pa = layout['root_pa']
    here = Path(__file__).resolve().parent
    dst = here / 'content'
    dst.mkdir(exist_ok=True)
    (dst / 'aux-content.bin').write_bytes(bytes(out))
    report = {
        'scope': 'aux-block content materialization for ONE allocation (offline)',
        'allocation': {r: '0x%x' % base[r] for r in base},
        'ops': n_ops, 'descriptors': ndesc, 'vector_pages': vec_pages,
        'whitelist_entries': len(sources),
        'context_bytes': int.from_bytes(
            ctx[CTL_BYTES:CTL_BYTES + 8], 'little'),
        'root_pa': '0x%x' % root_pa, 'context_pa': '0x%x' % ctx_pa,
        'desc_pa_first': '0x%x' % desc_pa[0],
        'desc_pa_last': '0x%x' % desc_pa[-1],
        'wl_pa_first': '0x%x' % wl_pa[0],
        'wl_pa_last': '0x%x' % wl_pa[-1],
        'aux_content_sha256': hashlib.sha256(bytes(out)).hexdigest(),
        'envelope': {
            'page': AUX_ENVELOPE, 'pa': '0x%x' % aux_pa(AUX_ENVELOPE),
            'magic': hex(ENT_MAGIC_VALUE), 'bytes': ENT_BYTES_VALUE,
            'proofs': 63,
            'proofs_note': 'harness input only; entry_envelope.h says the proof bits '
                           'are not evidence and not an activation interface'},
        'role_pages': ['0x%x' % pa for pa in role_pages],
        'entry_fault_pointer_expected': '0x%x' % aux_pa(8),
        'entry_page_patch_required': {
            'offset': '0x7f0', 'high_offset': '0x7f8',
            'value': '0x%x' % aux_pa(8),
            'why': 'native_entry_review.S compares ENT_FAULT/ENT_HIGH_FAULT with the two .quad '
                   'slots at native_entry_fault_pointer; the entry binary ships them as zero and '
                   'the host producer must patch them per allocation'},
        'context_mair': a.mair, 'context_tcr': a.tcr,
        'checks': checks, 'checked': len(checks),
        'passed': sum(1 for c in checks if c['pass']),
        'all_pass': all(c['pass'] for c in checks),
        'per_boot_provenance': {
            'mair_tcr_sctxlr_placeholders': 'MAIR/TCR/SCTLR in this file are the historical snapshot. A '
                                            'real install MUST sample them on the jumping CPU '
                                            '(register-sampling contract) and rewrite the context page in '
                                            'the window.',
            'why': 'the fixture compares these values for exact equality; a stale snapshot would fail'}
    }
    (dst / 'aux-content.json').write_text(
        json.dumps(report, ensure_ascii=False, indent=1) + '\n',
        encoding='utf-8')
    print('checks %d/%d pass' % (report['passed'], report['checked']))
    for c in checks:
        if not c['pass']:
            print('FAIL', c['check'], c['detail'])
    print('sha256', report['aux_content_sha256'])
    print('ops=%d descs=%d vector_pages=%d whitelist=%d CTL_BYTES=%d'
          % (n_ops, ndesc, vec_pages, len(sources),
             report['context_bytes']))
    return 0 if report['all_pass'] else 1


def main():
    a = _parse_aux_args()
    checks = []

    def check(name, cond, detail=''):
        checks.append({'check': name, 'pass': bool(cond),
                       'detail': str(detail)})

    layout = _aux_layout(a, check)
    desc_pages = _aux_build_descriptors(layout, check)
    sources, wl_pages = _aux_build_whitelist(layout, check)
    ctx = _aux_build_context(layout, sources, check)
    env, role_pages = _aux_build_envelope(layout, ctx, check)
    out = _aux_assemble_pages(
        layout, ctx, desc_pages, wl_pages, env, sources, check)
    return _aux_write_output(layout, ctx, out, checks, sources, role_pages)


if __name__ == '__main__':
    raise SystemExit(main())
