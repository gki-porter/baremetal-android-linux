# SPDX-License-Identifier: GPL-2.0
"""reviewed design: splice freshly generated aux content into the staged payload image.

The aux content (context + descriptor chain + whitelist) embeds the PAs of ONE allocation, so it must be
generated after the custody window reports its real PAs and then written into the aux span. This script
takes the base payload image and the content produced by build_aux_content.py and produces a new image
where aux pages 2..83 are replaced. Everything else must stay byte-identical, with ONE deliberate
exception added in reviewed design:

  native_entry_review.S compares ENT_FAULT / ENT_HIGH_FAULT against the two .quad slots at
  native_entry_fault_pointer (+0x7f0 / +0x7f8 inside the entry page). The reviewed entry binary ships
  those slots as zero ("patched and sealed by the host-only fixture producer"), so the producer - this
  script - must patch them with THIS allocation's borrowed-fault page address. Without the patch the
  entry fixture rejects on its very first fault-pointer comparison.

Pass --aux <base PA> to enable the per-allocation patch. Without --aux the script keeps its historical
reviewed design behaviour (content splice only), and says so in the report.
"""
import argparse
import hashlib
import json
from pathlib import Path

from initrd_format import decode_initrd_blob

PAGE = 4096
ROLES = [('kernel', 10272), ('initrd', 2131), ('dtb', 227)]
AUX_FIRST, AUX_COUNT = 2, 82          # aux pages 2..83 (context, descriptors, whitelist)
ENTRY_PAGE_SHA = '31f0afae4a8ce849f69926244a04b7dddf0f8cf2ca645d321c78bfe1ac07aa1c'
CONTROL_PAGE_SHA = '012e550549cf311779c0827ffc5c41af686e79b8ca30144f8a3a18eea1dc54ea'
FAULT_SLOT = 0x7f0                     # native_entry_fault_pointer
FAULT_SLOT_HIGH = 0x7f8                # high fault-buffer alias
ENT_FAULT_OFF = (3 - AUX_FIRST) * PAGE + 112   # envelope page, ENT_FAULT field


def sha(b):
    return hashlib.sha256(b).hexdigest()


def _parse_splice_args():
    ap = argparse.ArgumentParser()
    ap.add_argument('--payload', required=True)
    ap.add_argument('--content', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--aux', default=None,
                    help='aux span base PA (hex). Enables the per-allocation entry-page fault patch')
    ap.add_argument('--control', default=None,
                    help='optional 4096-byte DIAGNOSTIC control page that replaces aux page 1')
    ap.add_argument('--fault', default=None,
                    help='diagnostic fault page PA for the entry slots (hex); defaults to aux page 8')
    ap.add_argument('--dtb', default=None,
                    help='optional replacement staged DTB (fits the 227-page span at 0xe5473000)')
    ap.add_argument('--initrd', default=None,
                    help='optional replacement staged initrd cpio (fits the 2131-page span at 0xe4c20000)')
    ap.add_argument('--kernel-prefix', default=None,
                    help='optional diagnostic stub placed at the kernel base 0xe2400000 (first page)')
    ap.add_argument('--expected-entry-sha256', default=ENTRY_PAGE_SHA,
                    help='expected SHA-256 of aux page 0 entry page (defaults to reviewed pin)')
    ap.add_argument('--expected-control-sha256', default=CONTROL_PAGE_SHA,
                    help='expected SHA-256 of aux page 1 control page (defaults to reviewed pin)')
    return ap.parse_args()


def _check_helper(checks):
    def check(name, cond, detail=''):
        checks.append({'check': name, 'pass': bool(cond),
                       'detail': str(detail)})
    return check


def _prepare_splice_state(payload, content, checks, check):
    aux_off = sum(n for _r, n in ROLES) * PAGE
    check('payload_size', len(payload) == 13226 * PAGE, len(payload))
    check('content_size', len(content) == AUX_COUNT * PAGE, len(content))
    check('aux_offset', aux_off == 12630 * PAGE, aux_off)
    start = aux_off + AUX_FIRST * PAGE
    end = start + len(content)
    new = bytearray(payload)
    before_seg = bytes(payload[start:end])
    new[start:end] = content
    return {
        'aux_off': aux_off, 'start': start, 'end': end, 'new': new,
        'before_seg': before_seg,
    }


def _apply_control_page(a, state, payload, checks, check):
    if not a.control:
        return False
    new = state['new']
    aux_off = state['aux_off']
    cpage = Path(a.control).read_bytes()
    ctl_off = aux_off + PAGE
    check('control_page_size', len(cpage) == PAGE, len(cpage))
    check('control_page_starts_bti_c',
          int.from_bytes(cpage[:4], 'little') == 0xd503245f,
          cpage[:4].hex())
    check('control_page_before_is_reviewed',
          sha(payload[ctl_off:ctl_off + PAGE]) == a.expected_control_sha256,
          sha(payload[ctl_off:ctl_off + PAGE]))
    new[ctl_off:ctl_off + PAGE] = cpage
    return True


def _apply_fault_patch(a, state, payload, content, checks, check):
    if not a.aux:
        return False, None
    new = state['new']
    aux_off = state['aux_off']
    aux_pa = int(a.aux, 16)
    fault_pa = int(a.fault, 16) if a.fault else aux_pa + 8 * PAGE
    entry_before = bytes(payload[aux_off:aux_off + PAGE])
    check('entry_page_matches_reviewed_binary',
          sha(entry_before) == a.expected_entry_sha256,
          sha(entry_before))
    check('control_page_matches_reviewed_binary',
          sha(payload[aux_off + PAGE:aux_off + 2 * PAGE]) == a.expected_control_sha256)
    check('fault_slots_start_zero',
          payload[aux_off + FAULT_SLOT:aux_off + FAULT_SLOT_HIGH + 8]
          == b'\x00' * 16,
          'both .quad slots must be zero before the producer patches them')
    check('envelope_ent_fault_matches_patch',
          int.from_bytes(content[ENT_FAULT_OFF:ENT_FAULT_OFF + 8],
                         'little') == fault_pa,
          'content ENT_FAULT=0x%x patch=0x%x'
          % (int.from_bytes(content[ENT_FAULT_OFF:ENT_FAULT_OFF + 8],
                            'little'), fault_pa))
    new[aux_off + FAULT_SLOT:aux_off + FAULT_SLOT + 8] = \
        fault_pa.to_bytes(8, 'little')
    new[aux_off + FAULT_SLOT_HIGH:aux_off + FAULT_SLOT_HIGH + 8] = \
        fault_pa.to_bytes(8, 'little')
    entry_after = bytes(new[aux_off:aux_off + PAGE])
    diff_off = [i for i in range(PAGE) if entry_before[i] != entry_after[i]]
    slot_range = set(range(FAULT_SLOT, FAULT_SLOT + 8)) | \
        set(range(FAULT_SLOT_HIGH, FAULT_SLOT_HIGH + 8))
    check('entry_page_patch_confined_to_the_two_slots',
          all(i in slot_range for i in diff_off),
          ['0x%x' % i for i in diff_off if i not in slot_range][:8])
    check('entry_page_slots_hold_fault_pa',
          int.from_bytes(entry_after[FAULT_SLOT:FAULT_SLOT + 8],
                         'little') == fault_pa
          and int.from_bytes(
              entry_after[FAULT_SLOT_HIGH:FAULT_SLOT_HIGH + 8],
              'little') == fault_pa)
    return True, fault_pa


def _apply_dtb_patch(a, state, payload, checks, check):
    dtb_off = 0xe5473000 - 0xe2400000
    dtb_span = 227 * PAGE
    if not a.dtb:
        return False, dtb_off, dtb_span
    new = state['new']
    db = Path(a.dtb).read_bytes()
    check('dtb_size_fits_span', len(db) <= dtb_span, len(db))
    check('dtb_magic', db[:4] == b'\xd0\x0d\xfe\xed', db[:4].hex())
    check('original_dtb_there',
          payload[dtb_off:dtb_off + 4] == b'\xd0\x0d\xfe\xed',
          payload[dtb_off:dtb_off + 4].hex())
    new[dtb_off:dtb_off + dtb_span] = db + b'\x00' * (dtb_span - len(db))
    return True, dtb_off, dtb_span


def _apply_initrd_patch(a, state, payload, checks, check):
    initrd_off = 0xe4c20000 - 0xe2400000
    initrd_span = 0xe5473000 - 0xe4c20000
    if not a.initrd:
        return False, None, initrd_off, initrd_span
    new = state['new']
    ib = Path(a.initrd).read_bytes()
    check('initrd_size_fits_span', len(ib) <= initrd_span, len(ib))
    check('initrd_magic', ib[:6] == b'070701' or ib[:2] == b'\x1f\x8b',
          ib[:6].hex())
    try:
        _, initrd_format = decode_initrd_blob(ib)
        initrd_valid = True
    except ValueError as error:
        initrd_format = {'error': str(error)}
        initrd_valid = False
    check('initrd_format_integrity', initrd_valid, initrd_format)
    check('original_initrd_there',
          payload[initrd_off:initrd_off + 6] == b'070701',
          payload[initrd_off:initrd_off + 6].hex())
    patched = False
    if initrd_valid and len(ib) <= initrd_span:
        new[initrd_off:initrd_off + initrd_span] = \
            ib + b'\x00' * (initrd_span - len(ib))
        patched = True
    return patched, initrd_format, initrd_off, initrd_span


def _apply_kernel_prefix(a, state, checks, check):
    if not a.kernel_prefix:
        return False, None
    new = state['new']
    kb = Path(a.kernel_prefix).read_bytes()
    check('kernel_prefix_fits_first_page', len(kb) <= PAGE, len(kb))
    check('kernel_prefix_nonempty', len(kb) > 0, len(kb))
    new[0:len(kb)] = kb
    return True, kb


def _verify_splice_diffs(state, payload, content, checks, check, flags):
    new = state['new']
    aux_off = state['aux_off']
    diffs = [i for i in range(0, len(payload), PAGE)
             if payload[i:i + PAGE] != bytes(new[i:i + PAGE])]
    window_first = aux_off + AUX_FIRST * PAGE
    window_last = aux_off + (AUX_FIRST + AUX_COUNT - 1) * PAGE
    patched = flags['patched']
    control_patched = flags['control_patched']
    dtb_patched = flags['dtb_patched']
    initrd_patched = flags['initrd_patched']
    kernel_patched = flags['kernel_patched']
    dtb_span = flags['dtb_span']
    initrd_span = flags['initrd_span']
    dtb_off = flags['dtb_off']
    initrd_off = flags['initrd_off']
    check('changed_pages_within_window',
          len(diffs) <= AUX_COUNT + (1 if patched else 0)
          + (1 if control_patched else 0)
          + (dtb_span // PAGE if dtb_patched else 0)
          + (initrd_span // PAGE if initrd_patched else 0)
          + (1 if kernel_patched else 0), len(diffs))
    check('spliced_bytes_equal_content',
          bytes(new[state['start']:state['end']]) == content)
    zero_content_pages = sum(1 for i in range(AUX_COUNT)
                             if not any(content[i * PAGE:(i + 1) * PAGE]))
    unchanged_in_window = AUX_COUNT - len(
        [d for d in diffs if window_first <= d <= window_last])
    check('unchanged_pages_are_the_zero_content_pages',
          unchanged_in_window == zero_content_pages,
          'unchanged_in_window=%d zero_content_pages=%d'
          % (unchanged_in_window, zero_content_pages))
    allowed = set(range(window_first, window_last + 1, PAGE))
    if patched:
        allowed.add(aux_off)
    if control_patched:
        allowed.add(aux_off + PAGE)
    if dtb_patched:
        allowed.update(range(dtb_off, dtb_off + dtb_span, PAGE))
    if initrd_patched:
        allowed.update(range(initrd_off, initrd_off + initrd_span, PAGE))
    if kernel_patched:
        allowed.add(0)
    check('no_change_outside_the_allowed_pages',
          all(d in allowed for d in diffs),
          ['0x%x' % d for d in diffs if d not in allowed][:4])
    if not control_patched:
        check('control_page_unchanged',
              new[aux_off + PAGE:aux_off + 2 * PAGE]
              == payload[aux_off + PAGE:aux_off + 2 * PAGE])
    check('content_actually_differs_from_zero',
          state['before_seg'] != content,
          'previous aux 2..83 sha %s' % sha(state['before_seg'])[:16])
    return diffs


def _write_splice_report(a, state, payload, content, checks, diffs,
                         flags):
    new = state['new']
    aux_off = state['aux_off']
    out = {
        'scope': 'splice generated aux content into the staged payload image',
        'payload_in': a.payload, 'payload_out': a.out,
        'payload_in_sha256': sha(payload),
        'payload_out_sha256': sha(bytes(new)),
        'content_sha256': sha(content), 'content_pages': AUX_COUNT,
        'entry_page_patched': flags['patched'],
        'entry_page_fault_pa': (('0x%x' % flags['fault_pa'])
                                if flags['patched'] else None),
        'entry_page_sha256_after_patch':
            sha(bytes(new[aux_off:aux_off + PAGE])),
        'control_page_patched': flags['control_patched'],
        'control_page_sha256':
            sha(bytes(new[aux_off + PAGE:aux_off + 2 * PAGE])),
        'dtb_patched': flags['dtb_patched'],
        'dtb_sha256': (sha(bytes(
            new[flags['dtb_off']:flags['dtb_off'] + flags['dtb_span']]))
            if flags['dtb_patched'] else None),
        'initrd_patched': flags['initrd_patched'],
        'initrd_format': flags['initrd_format'],
        'initrd_sha256': (sha(bytes(
            new[flags['initrd_off']:
                flags['initrd_off'] + flags['initrd_span']]))
            if flags['initrd_patched'] else None),
        'kernel_patched': flags['kernel_patched'],
        'kernel_prefix_sha256': (sha(bytes(new[0:len(flags['kb'])]))
                                 if flags['kernel_patched'] else None),
        'changed_page_count': len(diffs),
        'changed_window': '0x%x..0x%x' % (min(diffs), max(diffs) + PAGE),
        'checks': checks, 'checked': len(checks),
        'passed': sum(1 for c in checks if c['pass']),
        'all_pass': all(c['pass'] for c in checks),
    }
    Path(a.out).write_bytes(bytes(new))
    Path(a.out + '.json').write_text(
        json.dumps(out, ensure_ascii=False, indent=1) + '\n',
        encoding='utf-8')
    print('checks %d/%d pass' % (out['passed'], out['checked']))
    print('in  ', out['payload_in_sha256'])
    print('out ', out['payload_out_sha256'])
    for c in checks:
        if not c['pass']:
            print('FAIL', c['check'], c['detail'])
    return 0 if out['all_pass'] else 1


def main():
    a = _parse_splice_args()
    payload = Path(a.payload).read_bytes()
    content = Path(a.content).read_bytes()
    checks = []
    check = _check_helper(checks)
    state = _prepare_splice_state(payload, content, checks, check)
    control_patched = _apply_control_page(
        a, state, payload, checks, check)
    patched, fault_pa = _apply_fault_patch(
        a, state, payload, content, checks, check)
    dtb_patched, dtb_off, dtb_span = _apply_dtb_patch(
        a, state, payload, checks, check)
    (initrd_patched, initrd_format, initrd_off,
     initrd_span) = _apply_initrd_patch(a, state, payload, checks, check)
    kernel_patched, kb = _apply_kernel_prefix(a, state, checks, check)
    flags = {
        'patched': patched, 'fault_pa': fault_pa,
        'control_patched': control_patched,
        'dtb_patched': dtb_patched, 'dtb_off': dtb_off,
        'dtb_span': dtb_span,
        'initrd_patched': initrd_patched, 'initrd_off': initrd_off,
        'initrd_span': initrd_span, 'initrd_format': initrd_format,
        'kernel_patched': kernel_patched, 'kb': kb,
    }
    diffs = _verify_splice_diffs(
        state, payload, content, checks, check, flags)
    return _write_splice_report(
        a, state, payload, content, checks, diffs, flags)


if __name__ == '__main__':
    raise SystemExit(main())
