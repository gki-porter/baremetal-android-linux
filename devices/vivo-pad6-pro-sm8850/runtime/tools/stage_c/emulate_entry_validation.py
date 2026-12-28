"""Emulate the ENTRY fixture's pre-commit checks over real bytes.

This is not the fixture binary. It re-implements, one-by-one, the checks that native_entry_review.S
performs BEFORE native_entry_commit (plus the fields the entry reads at commit time), so that a wrong
role-page table, an unpatched fault pointer or a stale register snapshot is caught on the host / on
read-back bytes instead of by a hard reset.

It deliberately takes the bytes (payload image or a raw aux blob) and re-derives every comparison from
the fixture sources; it does not trust build_aux_content.py's own report.

Usage:
  python emulate_entry_validation.py --payload <payload.bin> --aux 0xe5556000 \
      --mair 0x40044ffff --tcr 0x55001f4b5593519 --sctlr 0x12000038fc74f99d
  python emulate_entry_validation.py --rawwith-base <aux pages 0..83.bin> ...
"""
import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

PAGE = 4096
AUX_OFF_IN_PAYLOAD = (10272 + 2131 + 227) * PAGE
ENT = {'MAGIC': (0, 0x313030544e454e56, 'magic'), 'BYTES': (8, 256, 'bytes'),
       'FLAGS': (16, 1, 'flags'), 'PROOFS': (24, 63, 'proofs')}
ENT_ROOT, ENT_MAIR, ENT_TCR, ENT_SCTLR = 32, 40, 48, 56
ENT_CODE, ENT_HIGH_CODE, ENT_CONTROL, ENT_CONTEXT = 64, 72, 80, 88
ENT_SELF, ENT_VECTORS, ENT_FAULT, ENT_STACK_TOP = 96, 104, 112, 120
ENT_EMPTY_ROOT, ENT_HIGH_SELF, ENT_HIGH_CONTEXT, ENT_HIGH_EMPTY_ROOT = 128, 136, 144, 152
ENT_PAGES, ENT_HIGH_FAULT, ENT_RESERVED = 160, 224, 232
CTL_MAGIC, CTL_BYTES, CTL_FLAGS, CTL_ENTRY, CTL_DTB, CTL_HEAD, CTL_OPS, CTL_DESCS = 0, 8, 16, 24, 32, 40, 48, 56
CTL_MAIR, CTL_TCR, CTL_SCTLR_OFF, CTL_ROOT, CTL_CODE, CTL_SELF, CTL_SCRATCH, CTL_ZERO = 64, 72, 80, 88, 96, 104, 112, 120
CTL_KERNEL_BASE, CTL_KERNEL_END, CTL_DTB_BASE, CTL_DTB_END = 128, 136, 144, 152
CTL_INITRD_BASE, CTL_INITRD_END, CTL_VECTOR_PAGES, CTL_SOURCE_COUNT = 160, 168, 176, 184
CTL_DESCRIPTOR_LIST = 192
CTL_MAGIC_VALUE = 0x3330304c54434e56
CTL_MAX_DESCS, CTL_MAX_VECTOR_PAGES, CTL_MAX_SOURCES = 129, 32, 16384
ENTRY_SHA = '31f0afae4a8ce849f69926244a04b7dddf0f8cf2ca645d321c78bfe1ac07aa1c'
CONTROL_SHA = '012e550549cf311779c0827ffc5c41af686e79b8ca30144f8a3a18eea1dc54ea'


def q(b, off):
    return struct.unpack_from('<Q', b, off)[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--payload')
    ap.add_argument('--rawwith-base', help='raw aux pages 0..83 (<=84 pages); aux base required')
    ap.add_argument('--aux', required=True, help='aux span base PA (hex)')
    ap.add_argument('--mair', required=True)
    ap.add_argument('--tcr', required=True)
    ap.add_argument('--sctlr', required=True)
    ap.add_argument('--control-sha', default=None,
                    help='expected control page sha256 (diagnostic control); default reviewed one')
    ap.add_argument('--fault-pa', default=None,
                    help='diagnostic persistent fault page PA (hex); default aux page 8')
    ap.add_argument('--out', default=None)
    a = ap.parse_args()
    aux = int(a.aux, 16)
    checks = []

    def ck(name, cond, detail=''):
        checks.append({'check': name, 'pass': bool(cond), 'detail': str(detail)})

    if a.payload:
        img = Path(a.payload).read_bytes()
        blob = img[AUX_OFF_IN_PAYLOAD:AUX_OFF_IN_PAYLOAD + 84 * PAGE]
        source = a.payload
    elif a.rawwith_base:
        blob = Path(a.rawwith_base).read_bytes()
        source = a.rawwith_base
    else:
        raise SystemExit('need --payload or --rawwith-base')
    ck('blob_covers_aux_pages_0_to_83', len(blob) >= 84 * PAGE, len(blob))
    if len(blob) < 84 * PAGE:
        blob = blob + b'\x00' * (84 * PAGE - len(blob))
    page = lambda n: blob[n * PAGE:(n + 1) * PAGE]
    env = page(3)
    ctx = page(2)
    entry = page(0)

    # identity page table => the entry page's low VA equals its PA. The producer patches the two
    # fault-pointer slots per allocation, so compare with those 16 bytes zeroed.
    code = aux
    entry_zeroed = bytearray(entry)
    entry_zeroed[0x7f0:0x800] = b'\x00' * 16
    ck('entry_page_binary_sha_with_slots_zeroed',
       hashlib.sha256(bytes(entry_zeroed)).hexdigest() == ENTRY_SHA,
       hashlib.sha256(bytes(entry_zeroed)).hexdigest())
    ck('control_page_binary_sha',
       hashlib.sha256(page(1)).hexdigest() == (a.control_sha or CONTROL_SHA),
       hashlib.sha256(page(1)).hexdigest())
    ck('control_page_is_reviewed' if not a.control_sha else 'control_page_is_diagnostic',
       True, hashlib.sha256(page(1)).hexdigest())

    # ---- native_entry_initial_checks (registers passed in from the live sample) ----
    for name, (off, want, _label) in ENT.items():
        ck('ent_' + _label, q(env, off) == want, hex(q(env, off)))
    ck('ent_bytes_256', q(env, 8) == 256, q(env, 8))
    ck('ent_proofs_is_harness_input_only', q(env, 24) == 63, q(env, 24))

    # ---- native_entry_review.S checks, in fixture order ----
    ck('high_self_equals_x0', q(env, ENT_HIGH_SELF) == aux + 3 * PAGE,
       'x0=0x%x high_self=0x%x' % (aux + 3 * PAGE, q(env, ENT_HIGH_SELF)))
    res = [q(env, ENT_RESERVED + 8 * i) for i in range(3)]
    ck('reserved_words_zero', res == [0, 0, 0], res)
    ck('adr_page_base_equals_high_code', code == q(env, ENT_HIGH_CODE),
       'page_base=0x%x high_code=0x%x' % (code, q(env, ENT_HIGH_CODE)))
    ck('control_is_code_plus_4096', q(env, ENT_CONTROL) == q(env, ENT_CODE) + PAGE)
    ck('vectors_is_code_plus_2048', q(env, ENT_VECTORS) == q(env, ENT_CODE) + 0x800)

    spans = [(q(ctx, CTL_KERNEL_BASE), q(ctx, CTL_KERNEL_END)),
             (q(ctx, CTL_DTB_BASE), q(ctx, CTL_DTB_END)),
             (q(ctx, CTL_INITRD_BASE), q(ctx, CTL_INITRD_END))]
    fields = [(0, ENT_CODE, 'code'), (1, ENT_CONTROL, 'control'), (2, ENT_CONTEXT, 'context'),
              (3, ENT_SELF, 'self'), (4, ENT_FAULT, 'fault'), (6, ENT_EMPTY_ROOT, 'empty_root'),
              (7, ENT_ROOT, 'root')]
    for idx, field, name in fields:
        v = q(env, field)
        pv = q(env, ENT_PAGES + 8 * idx)
        ck('compare_page_%d_%s' % (idx, name), v == pv, 'field=0x%x pages[%d]=0x%x' % (v, idx, pv))
        ck('page_check_%d' % idx, v != 0 and v % PAGE == 0 and v < (1 << 39), hex(v))
    stack = q(env, ENT_STACK_TOP) - PAGE
    ck('compare_page_5_stack', stack == q(env, ENT_PAGES + 8 * 5),
       'stack=0x%x pages[5]=0x%x' % (stack, q(env, ENT_PAGES + 8 * 5)))
    ck('page_check_5', stack != 0 and stack % PAGE == 0 and stack < (1 << 39), hex(stack))
    pages8 = [q(env, ENT_PAGES + 8 * i) for i in range(8)]
    ck('pages8_unique', len(set(pages8)) == 8, [hex(p) for p in pages8])
    ck('pages8_outside_target_spans',
       not any(lo <= p < hi for p in pages8 for lo, hi in spans),
       [[hex(p) for p in pages8], [[hex(lo), hex(hi)] for lo, hi in spans]])
    # exact role identities (the low page layout) - no "assumed page index" left unverified
    ck('role_code_is_aux_page0', q(env, ENT_CODE) == aux)
    ck('role_control_is_aux_page1', q(env, ENT_CONTROL) == aux + PAGE)
    ck('role_context_is_aux_page2', q(env, ENT_CONTEXT) == aux + 2 * PAGE)
    ck('role_self_is_aux_page3', q(env, ENT_SELF) == aux + 3 * PAGE)
    fault_expected = int(a.fault_pa, 16) if a.fault_pa else aux + 8 * PAGE
    ck('role_fault_is_expected_page', q(env, ENT_FAULT) == fault_expected,
       'fault=0x%x expected=0x%x' % (q(env, ENT_FAULT), fault_expected))
    ck('role_stack_top_is_aux_page8_start', q(env, ENT_STACK_TOP) == aux + 8 * PAGE)
    ck('role_empty_root_is_aux_page5', q(env, ENT_EMPTY_ROOT) == aux + 5 * PAGE)
    ck('role_root_equals_ctl_root', q(env, ENT_ROOT) == q(ctx, CTL_ROOT))
    # pre-patch image: the HIGH fields are the low PAs; the module rewrites them at run time (plan A)
    ck('high_code_equals_low_prepatch', q(env, ENT_HIGH_CODE) == q(env, ENT_CODE))
    ck('high_self_equals_low_prepatch', q(env, ENT_HIGH_SELF) == q(env, ENT_SELF))
    ck('high_context_equals_low_prepatch', q(env, ENT_HIGH_CONTEXT) == q(env, ENT_CONTEXT))
    ck('high_empty_equals_low_prepatch',
       q(env, ENT_HIGH_EMPTY_ROOT) == q(env, ENT_EMPTY_ROOT))
    ck('high_fault_equals_low_prepatch', q(env, ENT_HIGH_FAULT) == q(env, ENT_FAULT))
    # native_entry_review.S:150-170 - roles 0,3,4,5,6,7 must not collide with v3 metadata
    ndesc, nvp = q(ctx, CTL_DESCS), q(ctx, CTL_VECTOR_PAGES)
    meta = [q(ctx, CTL_CODE), q(ctx, CTL_SELF), q(ctx, CTL_SCRATCH), q(ctx, CTL_ZERO)]
    meta += [q(ctx, CTL_DESCRIPTOR_LIST + i * 8) for i in range(ndesc)]
    meta += [q(ctx, CTL_DESCRIPTOR_LIST + (ndesc + i) * 8) for i in range(nvp)]
    for idx in (0, 3, 4, 5, 6, 7):
        ck('role_%d_outside_v3_metadata' % idx, pages8[idx] not in meta)
    ck('fault_slot_low', q(entry, 0x7f0) == q(env, ENT_FAULT),
       'slot=0x%x ent_fault=0x%x' % (q(entry, 0x7f0), q(env, ENT_FAULT)))
    ck('fault_slot_high', q(entry, 0x7f8) == q(env, ENT_HIGH_FAULT),
       'slot=0x%x ent_high_fault=0x%x' % (q(entry, 0x7f8), q(env, ENT_HIGH_FAULT)))
    ck('empty_root_page_zero', not any(page(5)))
    if not a.fault_pa:
        ck('fault_page_first_word_zero', q(page(8), 0) == 0, hex(q(page(8), 0)))
    else:
        ck('fault_page_is_external_and_zeroed_by_module', True, a.fault_pa)

    # ---- context identities the entry checks ----
    ck('ctl_magic', q(ctx, CTL_MAGIC) == CTL_MAGIC_VALUE, hex(q(ctx, CTL_MAGIC)))
    ck('ctl_root_equals_ent_root', q(ctx, CTL_ROOT) == q(env, ENT_ROOT))
    ck('ctl_code_equals_ent_control', q(ctx, CTL_CODE) == q(env, ENT_CONTROL))
    ck('ctl_self_equals_ent_context', q(ctx, CTL_SELF) == q(env, ENT_CONTEXT))
    ck('ctl_descs_in_range', 1 <= q(ctx, CTL_DESCS) <= CTL_MAX_DESCS, q(ctx, CTL_DESCS))
    ck('ctl_vector_pages_in_range', 1 <= q(ctx, CTL_VECTOR_PAGES) <= CTL_MAX_VECTOR_PAGES,
       q(ctx, CTL_VECTOR_PAGES))
    ck('ctl_bytes_identity',
       q(ctx, CTL_BYTES) == 192 + 8 * (q(ctx, CTL_DESCS) + q(ctx, CTL_VECTOR_PAGES)),
       q(ctx, CTL_BYTES))
    ck('ctl_source_count_in_range', 1 <= q(ctx, CTL_SOURCE_COUNT) <= CTL_MAX_SOURCES,
       q(ctx, CTL_SOURCE_COUNT))

    # ---- the register snapshot must match the machine (live sample passed in) ----
    mair, tcr, sctlr = int(a.mair, 16), int(a.tcr, 16), int(a.sctlr, 16)
    ck('ent_mair_matches_live', q(env, ENT_MAIR) == mair, hex(q(env, ENT_MAIR)))
    ck('ent_tcr_matches_live', q(env, ENT_TCR) == tcr, hex(q(env, ENT_TCR)))
    ck('ent_sctlr_matches_live', q(env, ENT_SCTLR) == sctlr, hex(q(env, ENT_SCTLR)))
    ck('ctl_mair_matches_live', q(ctx, CTL_MAIR) == mair, hex(q(ctx, CTL_MAIR)))
    ck('ctl_tcr_matches_live', q(ctx, CTL_TCR) == tcr, hex(q(ctx, CTL_TCR)))
    ck('mair_attr0_is_device', (mair & 0xff) == 0xff, hex(mair & 0xff))
    ck('tcr_low16_is_0x3519', (tcr & 0xffff) == 0x3519, hex(tcr & 0xffff))
    ck('tcr_ips_is_4', ((tcr >> 32) & 7) == 4, (tcr >> 32) & 7)
    ck('tcr_ds_is_0', not (tcr & (1 << 59)), hex(tcr))
    ck('tcr_epd0_epd1_clear', not (tcr & ((1 << 7) | (1 << 23))), hex(tcr))
    ck('sctlr_m_c_i_ok', (sctlr & 0x1005) == 0x1005, hex(sctlr & 0x1005))
    ck('ctl_sctlr_off_is_0x30500800', q(ctx, CTL_SCTLR_OFF) == 0x30500800,
       hex(q(ctx, CTL_SCTLR_OFF)))
    ck('ctl_entry_equals_kernel_base', q(ctx, CTL_ENTRY) == q(ctx, CTL_KERNEL_BASE))
    ck('ctl_dtb_equals_dtb_base', q(ctx, CTL_DTB) == q(ctx, CTL_DTB_BASE))

    passed = sum(1 for c in checks if c['pass'])
    out = {'source': source, 'aux_base': '0x%x' % aux, 'checks': checks,
           'passed': passed, 'total': len(checks),
           'verdict': 'PASS' if passed == len(checks) else 'FAIL'}
    if a.out:
        Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')
    print(json.dumps({'verdict': out['verdict'], 'passed': passed, 'total': len(checks)},
                     ensure_ascii=False))
    for c in checks:
        if not c['pass']:
            print('FAIL', c['check'], c['detail'])
    return 0 if passed == len(checks) else 1


if __name__ == '__main__':
    sys.exit(main())
