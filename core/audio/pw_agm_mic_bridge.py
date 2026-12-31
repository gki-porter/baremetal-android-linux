#!/usr/bin/env python3
"""On-demand PipeWire microphone bridge for vivo Pad6 Pro (D2 WCD939x double-mic).

Registers a non-virtual PipeWire source `vivo_pad_mic` (48 kHz / 2ch / S16LE)
backed by a FIFO.  While no application records from it, no capture process
runs and no capture mixer control is modified (no ADSP wakeup).  When a
source-output attaches to the source, the bridge spawns `agm_mic_stream`
(which applies the 18 Stock double-mic WCD939x capture controls, streams raw
PCM into the FIFO and restores the controls on exit).  Three seconds after
the last consumer disappears -- or immediately when /tmp/vivo-s2idle.lock is
present -- capture stops cleanly and the bridge verifies the 18 controls and
the read-only speaker guard against the idle baseline.

Never writes TX_SWR_DMIC Enable, TFA/RX/SmartPA/stereo controls, speaker
routing, or any boot/frozen input.
"""
from __future__ import annotations

import argparse
try:
    import fcntl
except ImportError:  # HOST_ONLY Windows import for pure tests; Linux has fcntl.
    fcntl = None
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

STOP = False

# FIX738-G: only complete Pulse/PipeWire subscribe event types may wake the
# expensive consumer query.  LC_ALL=C is enforced by pulse_env().
EVENT_RE = re.compile(r"\bon (source-output|source|server)(?:\s|$)")
SUBSCRIBER_BACKOFF = (1.0, 2.0, 5.0, 10.0)


def subscriber_event_hit(text):
    return EVENT_RE.search(text or '') is not None

DOUBLE_MIC_CONTROLS = [
    ('TX_AIF1_CAP Mixer DEC1', 'on'),
    ('TX_AIF1_CAP Mixer DEC2', 'on'),
    ('TX DEC1 MUX', 'SWR_MIC'),
    ('TX DEC2 MUX', 'SWR_MIC'),
    ('TX SMIC MUX1', 'SWR_MIC4'),
    ('TX SMIC MUX2', 'SWR_MIC9'),
    ('ADC1 MUX', 'CH1_AMIC1'),
    ('ADC4 MUX', 'CH4_AMIC5'),
    ('TX3 MODE', 'ADC_LP'),
    ('TX0 MODE', 'ADC_LP'),
    ('ADC4 ChMap', 'SWRM_TX3_CH2'),
    ('ADC1 ChMap', 'SWRM_TX2_CH1'),
    ('ADC4_MIXER Switch', 'on'),
    ('ADC1_MIXER Switch', 'on'),
    ('AMIC5_MIXER Switch', 'on'),
    ('AMIC1_MIXER Switch', 'on'),
    ('ADC1 Volume', '8'),
    ('ADC4 Volume', '8'),
]

SPEAKER_GUARD_CONTROLS = [
    'TFA_CHIP_SELECTOR', 'stereo Profile', 'SmartPA Switch', 'stereo Stop',
]

READONLY_MONITOR_CONTROLS = [
    'TX_SWR_DMIC Enable', 'TX_DEC1 Volume', 'TX_DEC2 Volume',
]

# FIX741: KDE Plasma's org.kde.plasma.volume applet instantiates a
# PulseAudioQt::VolumeMonitor for every visible VolumeSlider.  For a Source
# (vivo_pad_mic is made the default source below), VolumeMonitor opens a
# PA_STREAM_PEAK_DETECT record stream named "PlasmaPA-VolumeMeter" on that
# source.  Treating that UI meter as a real recorder starts agm_mic_stream;
# closing it invokes spf_core_apm_close_all and tears down the active agmplay
# playback graph.  Ignore these peak-detect/monitor streams when deciding
# whether a real capture consumer is recording.
PEAK_MONITOR_MEDIA_NAMES = (
    'plasmapa-volumemeter',
    'plasma-pa-volumemeter',
    'plasmapa_volumemeter',
    'volumemonitor',
    'peak detect',
    'peak-detect',
    'peak_detect',
)
PEAK_MONITOR_CLIENTS = (
    'plasmashell',
    'org.kde.plasmashell',
    'org.kde.plasma.volume',
    'plasma-pa',
    'plasmapa',
    'pavucontrol',
)
PEAK_MONITOR_NAME_MARKERS = ('volumemeter', 'peak')
PEAK_MONITOR_1CH_MAX_RATE_HZ = 50.0
PEAK_MONITOR_CLIENT_MAX_RATE_HZ = 100.0

AGM_SHIMS = [
    'libar_osal_shmem_db.so', 'libatsdlsguard.so', 'libagminittrace.so',
    'libagmcalllog.so', 'libgslsendprobe.so', 'libagmgate.so',
    'libmixeropen_plugin.so', 'libpcmopen_plugin.so',
]

_UUID_RE = re.compile(r'(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b')


def on_term(*_):
    global STOP
    STOP = True


def sanitize(text, limit=320):
    s = _UUID_RE.sub('[redacted]', str(text))
    return s.replace('\r', ' ').replace('\n', ' ')[:limit]


def write_json(path, obj):
    try:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + '.tmp')
        tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + '\n',
                       encoding='utf-8')
        os.replace(tmp, p)
    except OSError:
        pass


def pulse_env(base=None):
    env = dict(os.environ if base is None else base)
    env['XDG_RUNTIME_DIR'] = '/tmp/xdg'
    env['PULSE_SERVER'] = 'unix:/tmp/xdg/pulse/native'
    # FIX738-G1: stable event text regardless of the inherited locale.
    env['LC_ALL'] = 'C'
    env['LANG'] = 'C'
    return env


def run_cmd(argv, env=None, timeout=5):
    try:
        proc = subprocess.run(argv, env=env, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, (proc.stdout or '') + (proc.stderr or '')
    except Exception as exc:
        return 125, '%s: %s' % (type(exc).__name__, exc)


# --------------------------------------------------------------------------
# amixer helpers (baseline snapshot + post-capture restore guard)
# --------------------------------------------------------------------------
def parse_amixer_cget(text):
    ctype = None
    raw = None
    items = {}
    for line in (text or '').splitlines():
        s = line.strip()
        m = re.match(r';\s*type=([A-Za-z0-9_]+)', s)
        if m:
            ctype = m.group(1).upper()
        m = re.match(r";\s*Item #(\d+)\s+'([^']*)'", s)
        if m:
            items[int(m.group(1))] = m.group(2)
        m = re.search(r':\s*values=(.+)$', s)
        if m:
            raw = m.group(1).strip()
    if raw is None:
        return None
    return {'type': ctype, 'raw': raw, 'tokens': raw.split(),
            'items': items}


def amixer_cget(name, card='0', amixer='amixer'):
    rc, out = run_cmd([amixer, '-c', str(card), 'cget', 'name=' + name],
                      timeout=5)
    if rc != 0:
        return None
    return parse_amixer_cget(out)


def amixer_cset(name, value, card='0', amixer='amixer'):
    rc, out = run_cmd([amixer, '-c', str(card), 'cset', 'name=' + name,
                       str(value)], timeout=5)
    return rc == 0, out


def restore_token(info):
    if not info or not info.get('tokens'):
        return ''
    tok = info['tokens'][0]
    if info.get('type') == 'ENUMERATED' and tok.lstrip('-').isdigit():
        idx = int(tok)
        if idx in info.get('items', {}):
            return info['items'][idx]
    return tok


def same_token(a, b):
    if a is None or b is None:
        return a is b
    ta = a['tokens'][0] if a.get('tokens') else ''
    tb = b['tokens'][0] if b.get('tokens') else ''
    return ta == tb


# --------------------------------------------------------------------------
# Pure parsers
# --------------------------------------------------------------------------
def parse_sources_short(text):
    out = []
    for line in (text or '').splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0].isdigit():
            out.append({'index': fields[0], 'name': fields[1],
                        'state': fields[-1] if len(fields) >= 3 else ''})
    return out


def find_source_index(text, source_name):
    for src in parse_sources_short(text):
        if src['name'] == source_name:
            return src['index']
    return None


def parse_source_outputs_short(text):
    """Parse `pactl list short source-outputs` lines.

    PipeWire format: <output index> <source index> <client index> <driver> ...
    """
    out = []
    for line in (text or '').splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0].isdigit() and fields[1].isdigit():
            out.append({'output': fields[0], 'source': fields[1],
                        'rest': ' '.join(fields[2:])})
    return out


def source_output_active(text, source_index):
    if source_index is None:
        return False
    want = str(source_index)
    for item in parse_source_outputs_short(text):
        if item['source'] == want:
            return True
    return False


def _clean_property(value):
    return str(value or '').strip().strip('"\'').strip().lower()


def parse_source_outputs_full(text):
    """Parse full `pactl list source-outputs` blocks (PulseAudio/PipeWire)."""
    blocks = []
    current = None
    in_properties = False
    for raw in (text or '').splitlines():
        stripped = raw.strip()
        header = re.match(r'^Source Output #(\d+)$', stripped)
        if header:
            if current is not None:
                blocks.append(current)
            current = {'id': header.group(1), 'source': None,
                       'source_text': '', 'sample_spec': '',
                       'properties': {}}
            in_properties = False
            continue
        if current is None or not stripped:
            continue
        if stripped == 'Properties:':
            in_properties = True
            continue
        if not in_properties:
            if stripped.lower().startswith('source:'):
                value = stripped.split(':', 1)[1].strip().strip('"\'')
                current['source_text'] = value
                digits = re.match(r'^(\d+)\b', value)
                if digits:
                    current['source'] = digits.group(1)
            elif stripped.lower().startswith('sample specification:'):
                current['sample_spec'] = stripped.split(':', 1)[1].strip()
            continue
        if '=' in stripped:
            key, value = stripped.split('=', 1)
            key = key.strip().lower()
            if key:
                current['properties'][key] = value.strip()
    if current is not None:
        blocks.append(current)
    return blocks


def _peak_monitor_sample_spec(sample_spec, properties=None):
    """Extract (rate_hz, channels) from a Pulse/PipeWire sample spec."""
    text = str(sample_spec or '')
    rate = None
    channels = None
    rate_match = re.search(r'(\d+(?:\.\d+)?)\s*hz\b', text, re.I)
    if rate_match:
        rate = float(rate_match.group(1))
    chan_match = re.search(r'(\d+)\s*ch(?:annels?)?\b', text, re.I)
    if chan_match:
        channels = int(chan_match.group(1))
    if isinstance(properties, dict):
        if rate is None:
            raw_rate = _clean_property(properties.get('format.rate'))
            try:
                if raw_rate:
                    parsed_rate = float(raw_rate)
                    if parsed_rate > 0:
                        rate = parsed_rate
            except ValueError:
                pass
        if channels is None:
            raw_channels = _clean_property(properties.get('format.channels'))
            try:
                if raw_channels:
                    channels = int(raw_channels)
            except ValueError:
                pass
    return rate, channels


def is_peak_monitor_stream(properties, sample_spec=None):
    """True only for explicit PlasmaPA-VolumeMeter / peak-detect streams."""
    properties = properties if isinstance(properties, dict) else {}
    media_name = _clean_property(properties.get('media.name'))
    if media_name in PEAK_MONITOR_MEDIA_NAMES:
        return True
    rate_hz, channels = _peak_monitor_sample_spec(sample_spec, properties)
    if (channels == 1 and rate_hz is not None
            and 0 < rate_hz <= PEAK_MONITOR_1CH_MAX_RATE_HZ):
        return True
    plasma_client = False
    for key in ('application.process.binary', 'application.name',
                'application.id'):
        if _clean_property(properties.get(key)) in PEAK_MONITOR_CLIENTS:
            plasma_client = True
            break
    if not plasma_client:
        return False
    if _clean_property(properties.get('media.role')) == 'event':
        return True
    if (rate_hz is not None
            and 0 < rate_hz <= PEAK_MONITOR_CLIENT_MAX_RATE_HZ):
        return True
    for key in ('media.name', 'node.name', 'stream.name', 'client.name'):
        value = _clean_property(properties.get(key))
        if value and any(marker in value
                         for marker in PEAK_MONITOR_NAME_MARKERS):
            return True
    return False


def source_output_activity(text, source_index, source_name=None):
    """Return (has_real_consumer, ignored_peak_monitor_streams).

    Full details are required to distinguish Plasma's temporary
    PlasmaPA-VolumeMeter record stream from a real recording application.
    Short listings cannot carry stream properties, so they fall back to the
    historical behavior.
    """
    blocks = parse_source_outputs_full(text)
    if not blocks:
        return source_output_active(text, source_index), 0
    if source_index is None:
        return False, 0
    want = str(source_index)
    want_name = str(source_name) if source_name else None
    active = False
    ignored = 0
    for item in blocks:
        index_match = item.get('source') == want
        name_match = (want_name is not None
                      and item.get('source_text') == want_name)
        if not (index_match or name_match):
            continue
        if is_peak_monitor_stream(item.get('properties', {}),
                                  item.get('sample_spec')):
            ignored += 1
        else:
            active = True
    return active, ignored


# --------------------------------------------------------------------------
# Bridge
# --------------------------------------------------------------------------
class MicBridge:
    def __init__(self, a):
        self.a = a
        self.run_dir = Path(a.run_dir)
        self.fifo = Path(a.fifo)
        self.log_path = Path(a.log) if a.log else self.run_dir / 'bridge.log'
        self.status_path = (Path(a.status) if a.status
                            else self.run_dir / 'bridge-status.json')
        self.baseline_path = self.run_dir / 'controls-baseline.json'
        self.child = None
        self.child_log = None
        self.source_index = None
        self.capturing = False
        self.idle_since = None
        self.retry_after = 0.0
        self.agm_starts = 0
        self.last_rc = None
        self.last_reason = None
        self.last_consumer = None
        self.subscriber = None
        self.sub_buf = b''
        self.sub_reconnect_step = 0
        self.next_subscriber_retry = 0.0
        self.source_query_status = 'unknown'
        self.source_valid = False
        self.last_source_created = False
        self.last_index_change = False
        self.next_source_check = 0.0
        self.next_consumer_check = 0.0
        self.sleep_deferred_logged = False
        self.keepalive_fd = None
        self.module_id = None
        self.lock_fd = None
        self.baseline = {}
        self.guard_baseline = {}
        self.monitor_baseline = {}
        self.last_status_write = 0.0
        self.last_source_check = 0.0
        self.peak_monitor_ignored = False

    # ---- logging / status -------------------------------------------------
    def log(self, msg):
        try:
            self.run_dir.mkdir(parents=True, exist_ok=True)
            with self.log_path.open('a', encoding='utf-8') as fh:
                fh.write('%s %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%S'),
                                      sanitize(msg, 512)))
        except OSError:
            pass

    def base_status(self):
        return {
            'schema': 1,
            'source_name': self.a.source_name,
            'source_desc': self.a.source_desc,
            'source_index': self.source_index,
            'rate': self.a.rate,
            'channels': self.a.channels,
            'fifo': str(self.fifo),
            'route': 'double-mic',
            'capturing': self.capturing,
            'agm_starts': self.agm_starts,
            'last_rc': self.last_rc,
            'last_reason': self.last_reason,
            'producer_pid': getattr(self.child, 'pid', None),
            'controls_mode': 'producer_apply_restore_with_bridge_verify',
            'idle_stop_s': self.a.idle_stop,
            'sleep_locks': self.a.sleep_lock,
        }

    def set_status(self, state, force=True, **extra):
        now = time.monotonic()
        if not force and now - self.last_status_write < 2.0:
            return
        obj = self.base_status()
        obj['state'] = state
        obj['updated'] = round(time.time(), 3)
        obj.update(extra)
        write_json(str(self.status_path), obj)
        self.last_status_write = now

    # ---- PipeWire source management --------------------------------------
    def pulse(self, args, timeout=5):
        return run_cmd(['pactl'] + args, env=pulse_env(), timeout=timeout)

    def refresh_source_index(self):
        """Three-state check: present / absent / query_failed.

        FIX738-G boundary 2: a failed query never leaves a stale index marked
        valid, and only a proven absent source authorizes a module load.
        """
        rc, out = self.pulse(['list', 'short', 'sources'])
        if rc != 0:
            self.source_query_status = 'query_failed'
            self.source_valid = False
            self.source_index = None
            return None
        idx = find_source_index(out, self.a.source_name)
        if idx is None:
            self.source_query_status = 'absent'
            self.source_valid = False
            self.source_index = None
            return None
        changed = (self.source_valid and self.source_index is not None
                   and self.source_index != idx)
        self.source_query_status = 'present'
        self.source_valid = True
        self.source_index = idx
        if changed:
            self.last_index_change = True
        return idx

    def ensure_source(self, force_log=False):
        self.last_source_created = False
        idx = self.refresh_source_index()
        if idx is not None:
            if force_log:
                self.log('MIC_SOURCE_PRESENT name=%s idx=%s'
                         % (self.a.source_name, idx))
            return idx
        if self.source_query_status == 'query_failed':
            # Never spam load-module when the PipeWire query itself failed.
            self.log('MIC_SOURCE_QUERY_FAILED no_module_load')
            return None
        cmd = [
            'load-module', 'module-pipe-source',
            'file=%s' % str(self.fifo),
            'source_name=%s' % self.a.source_name,
            'format=s16le', 'rate=%d' % self.a.rate,
            'channels=%d' % self.a.channels,
            'channel_map=front-left,front-right',
            "source_properties='device.description=\"%s\" node.virtual=false'"
            % self.a.source_desc,
        ]
        rc, out = self.pulse(cmd)
        self.log('MIC_SOURCE_LOAD rc=%s out=%s' % (rc, sanitize(out, 120)))
        if rc == 0:
            mid = out.strip().splitlines()[-1].strip() if out.strip() else ''
            self.module_id = mid
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            idx = self.refresh_source_index()
            if idx is not None:
                self.last_source_created = True
                self.log('MIC_SOURCE_READY name=%s idx=%s'
                         % (self.a.source_name, idx))
                return idx
            time.sleep(0.1)
        # Fallback: native pw-cli pipe-tunnel source (same proven module).
        pw_cli = shutil.which('pw-cli')
        if pw_cli:
            args = (
                '{ tunnel.mode = source pipe.filename = "%s" '
                'audio.format = S16LE audio.rate = %d audio.channels = 2 '
                'audio.position = [ FL FR ] tunnel.may-pause = false '
                'node.name = "%s" node.description = "%s" }'
                % (self.fifo, self.a.rate, self.a.source_name,
                   self.a.source_desc))
            rc, out = run_cmd([pw_cli, 'load-module',
                               'libpipewire-module-pipe-tunnel', args],
                              env=pulse_env(), timeout=5)
            self.log('MIC_SOURCE_LOAD_PWCLI rc=%s out=%s'
                     % (rc, sanitize(out, 120)))
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                idx = self.refresh_source_index()
                if idx is not None:
                    self.last_source_created = True
                    self.log('MIC_SOURCE_READY_PWCLI name=%s idx=%s'
                             % (self.a.source_name, idx))
                    return idx
                time.sleep(0.1)
        return None

    def maybe_set_default_source(self):
        rc, out = self.pulse(['set-default-source', self.a.source_name])
        self.log('MIC_SET_DEFAULT_SOURCE rc=%s' % rc)
        self.pulse(['set-source-mute', self.a.source_name, '0'])

    # ---- baseline / restore verification ---------------------------------
    def capture_baselines(self):
        for name, _ in DOUBLE_MIC_CONTROLS:
            info = amixer_cget(name)
            if info:
                self.baseline[name] = info
        for name in SPEAKER_GUARD_CONTROLS:
            info = amixer_cget(name)
            if info:
                self.guard_baseline[name] = info
        for name in READONLY_MONITOR_CONTROLS:
            info = amixer_cget(name)
            if info:
                self.monitor_baseline[name] = info
        write_json(str(self.baseline_path), {
            'double_mic': self.baseline,
            'speaker_guard': self.guard_baseline,
            'readonly_monitor': self.monitor_baseline,
        })
        self.log('MIC_BASELINE controls=%d guard=%d monitor=%d'
                 % (len(self.baseline), len(self.guard_baseline),
                    len(self.monitor_baseline)))

    def verify_and_restore(self, reason):
        """Verify 18 capture controls vs idle baseline; fallback restore if
        any differ.  Speaker guard/monitor are read-only checks only."""
        if not self.baseline:
            return {'checked': 0, 'mismatches': [], 'restored': [],
                    'restore_errors': [], 'guard_mismatches': [],
                    'monitor_mismatches': []}
        mismatches = []
        restored = []
        restore_errors = []
        for name, _ in DOUBLE_MIC_CONTROLS:
            base = self.baseline.get(name)
            if not base:
                continue
            cur = amixer_cget(name)
            if not same_token(cur, base):
                mismatches.append(name)
                val = restore_token(base)
                if val:
                    ok, _ = amixer_cset(name, val)
                    chk = amixer_cget(name)
                    if ok and same_token(chk, base):
                        restored.append(name)
                    else:
                        restore_errors.append(name)
                else:
                    restore_errors.append(name)
        guard_mismatches = []
        for name in SPEAKER_GUARD_CONTROLS:
            base = self.guard_baseline.get(name)
            if base and not same_token(amixer_cget(name), base):
                guard_mismatches.append(name)
        monitor_mismatches = []
        for name in READONLY_MONITOR_CONTROLS:
            base = self.monitor_baseline.get(name)
            if base and not same_token(amixer_cget(name), base):
                monitor_mismatches.append(name)
        if mismatches or guard_mismatches or monitor_mismatches:
            self.log('MIC_CONTROLS_VERIFY reason=%s mismatches=%s restored=%s '
                     'restore_errors=%s guard_mismatches=%s monitor_mismatches=%s'
                     % (reason, json.dumps(mismatches),
                        json.dumps(restored),
                        json.dumps(restore_errors),
                        json.dumps(guard_mismatches),
                        json.dumps(monitor_mismatches)))
        return {
            'checked': len(self.baseline),
            'mismatches': mismatches,
            'restored': restored,
            'restore_errors': restore_errors,
            'guard_mismatches': guard_mismatches,
            'monitor_mismatches': monitor_mismatches,
        }

    # ---- sleep lock -------------------------------------------------------
    def sleep_lock_present(self):
        for p in self.a.sleep_lock:
            try:
                if os.path.lexists(p):
                    return True
            except OSError:
                pass
        return False

    # ---- lock / fifo ------------------------------------------------------
    def acquire_bridge_lock(self):
        try:
            self.run_dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self.run_dir / 'mic-bridge.lock'),
                         os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                self.log('MIC_BRIDGE_LOCK_BUSY')
                return False
            self.lock_fd = fd
            return True
        except OSError:
            return True

    def ensure_fifo(self):
        self.fifo.parent.mkdir(parents=True, exist_ok=True)
        if self.fifo.exists() or self.fifo.is_symlink():
            st = os.lstat(str(self.fifo))
            if not stat.S_ISFIFO(st.st_mode):
                raise RuntimeError('fifo_not_fifo:%s' % self.fifo)
            return
        os.mkfifo(str(self.fifo), 0o600)

    def open_keepalive(self):
        # Linux O_RDWR on a FIFO never blocks and supplies a permanent writer
        # so module-pipe-source does not see EOF while idle; it also never
        # consumes bytes from the pipe unless drain_fifo() is explicitly used.
        if self.keepalive_fd is None:
            self.keepalive_fd = os.open(str(self.fifo),
                                        os.O_RDWR | os.O_NONBLOCK)
            self.log('MIC_FIFO_KEEPALIVE fd=%s' % self.keepalive_fd)

    def drain_fifo(self):
        """Discard stale PCM bytes from the FIFO while no producer is active.

        Only called when not capturing (or after the producer has exited), so
        it never steals live capture audio from PipeWire.  This prevents
        pre-capture leftovers from being delivered to the next consumer (for
        example while a sleep lock defers capture).
        """
        if self.keepalive_fd is None or self.capturing:
            return 0
        total = 0
        while True:
            try:
                data = os.read(self.keepalive_fd, 65536)
            except BlockingIOError:
                break
            except InterruptedError:
                continue
            except OSError:
                break
            if not data:
                break
            total += len(data)
        if total:
            self.log('MIC_FIFO_DRAINED bytes=%d' % total)
        return total

    # ---- producer env / argv ---------------------------------------------
    def producer_argv(self):
        a = self.a
        return [
            str(a.producer),
            '--fifo', str(self.fifo),
            '--controls',
            '--duration', '0',
            '--card', str(a.card),
            '--device', str(a.device),
            '--rate', str(a.rate),
            '--channels', str(a.channels),
            '--bits', '16',
            '--period-size', '1024',
            '--period-count', '4',
            '--intf', a.intf,
            '--dkv', a.dkv,
            '--skv', a.skv,
            '--ikv', '1',
            '--dppkv', '0',
            '--amixer-card', str(a.control_card),
            '--backend-conf', a.backend_conf,
            '--fifo-wait', str(a.fifo_wait),
        ]

    def producer_env(self):
        env = dict(os.environ)
        env['LD_LIBRARY_PATH'] = self.a.agm_lib + (
            ':' + env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
        preload = []
        for s in AGM_SHIMS:
            if s == 'libpcmopen_plugin.so' and self.a.pcm_shim:
                preload.append(str(self.a.pcm_shim))
            else:
                preload.append(os.path.join(self.a.agm_lib, s))
        if self.a.be_shim:
            preload.append(str(self.a.be_shim))
        if env.get('LD_PRELOAD'):
            preload.append(env['LD_PRELOAD'])
        env['LD_PRELOAD'] = ':'.join(preload)
        env.setdefault('XDG_RUNTIME_DIR', '/tmp/xdg')
        return env

    # ---- consumer detection ----------------------------------------------
    def consumer_active(self):
        if self.source_index is None or not self.source_valid:
            self.refresh_source_index()
        if self.source_index is None:
            if self.source_query_status == 'absent':
                return False
            return None
        rc, out = self.pulse(['list', 'source-outputs'])
        if rc != 0:
            return None
        active, ignored_peak = source_output_activity(
            out, self.source_index, self.a.source_name)
        if ignored_peak and not active:
            if not self.peak_monitor_ignored:
                self.log('MIC_IGNORE_PEAK_MONITOR count=%d' % ignored_peak)
            self.peak_monitor_ignored = True
        else:
            self.peak_monitor_ignored = False
        return active

    # ---- producer lifecycle ----------------------------------------------
    def start_capture(self):
        if self.capturing:
            return
        if self.sleep_lock_present():
            if not self.sleep_deferred_logged:
                self.log('MIC_DEFER_SLEEP_LOCK')
                self.sleep_deferred_logged = True
            return
        self.sleep_deferred_logged = False
        if not self.capturing:
            self.drain_fifo()
        argv = self.producer_argv()
        if not os.path.isfile(argv[0]) or not os.access(argv[0], os.X_OK):
            self.log('MIC_PRODUCER_MISSING path=%s' % argv[0])
            self.retry_after = time.monotonic() + 5.0
            return
        # FIX738-G boundary 3: recheck the sleep lock immediately before spawn.
        if self.sleep_lock_present():
            if not self.sleep_deferred_logged:
                self.log('MIC_DEFER_SLEEP_LOCK')
                self.sleep_deferred_logged = True
            return
        try:
            self.child_log = (self.run_dir / 'producer.log').open('ab', buffering=0)
            self.child = subprocess.Popen(
                argv, env=self.producer_env(), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=self.child_log,
                start_new_session=True, close_fds=True)
        except Exception as exc:
            if self.child_log is not None:
                try:
                    self.child_log.close()
                except OSError:
                    pass
                self.child_log = None
            self.log('MIC_PRODUCER_SPAWN_FAILED %s' % type(exc).__name__)
            self.retry_after = time.monotonic() + 2.0
            return
        self.capturing = True
        self.idle_since = None
        self.agm_starts += 1
        self.log('MIC_START starts=%d pid=%s route=double-mic argv=%s'
                 % (self.agm_starts, self.child.pid, sanitize(' '.join(argv), 240)))
        self.set_status('capturing', force=True)

    def _close_child_log(self):
        if self.child_log is not None:
            try:
                self.child_log.close()
            except OSError:
                pass
            self.child_log = None

    def stop_capture(self, reason):
        if not self.capturing and self.child is None:
            return
        if self.child is not None:
            if self.child.poll() is None:
                try:
                    self.child.send_signal(signal.SIGTERM)
                    self.child.wait(timeout=2.5)
                except subprocess.TimeoutExpired:
                    try:
                        self.child.send_signal(signal.SIGINT)
                        self.child.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        try:
                            self.child.kill()
                            self.child.wait(timeout=1.0)
                        except Exception:
                            pass
                except OSError:
                    pass
            self.last_rc = self.child.returncode
            self.child = None
        self._close_child_log()
        verify = self.verify_and_restore(reason)
        self.capturing = False
        self.drain_fifo()
        self.idle_since = None
        self.last_reason = reason
        self.log('MIC_STOP reason=%s rc=%s verify=%s'
                 % (reason, self.last_rc, sanitize(json.dumps(verify), 300)))
        self.set_status('idle', force=True)

    # ---- subscriber / event loop -----------------------------------------
    def _schedule_subscriber_retry(self):
        idx = min(self.sub_reconnect_step, len(SUBSCRIBER_BACKOFF) - 1)
        delay = SUBSCRIBER_BACKOFF[idx]
        if self.sub_reconnect_step < len(SUBSCRIBER_BACKOFF) - 1:
            self.sub_reconnect_step += 1
        self.next_subscriber_retry = time.monotonic() + delay
        return delay

    def _stop_subscriber_process(self):
        sub = self.subscriber
        self.subscriber = None
        self.sub_buf = b''
        if sub is None:
            return
        try:
            if sub.poll() is None:
                sub.terminate()
                try:
                    sub.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    sub.kill()
                    sub.wait(timeout=1.0)
        except Exception:
            try:
                sub.kill()
            except Exception:
                pass
        try:
            if sub.stdout is not None:
                sub.stdout.close()
        except Exception:
            pass

    def start_subscriber(self):
        self._stop_subscriber_process()
        try:
            self.subscriber = subprocess.Popen(
                ['pactl', 'subscribe'], env=pulse_env(),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, bufsize=0)
            self.sub_buf = b''
            self.next_subscriber_retry = 0.0
            self.log('MIC_SUBSCRIBE started pid=%s' % self.subscriber.pid)
            return True
        except Exception as exc:
            self.subscriber = None
            delay = self._schedule_subscriber_retry()
            self.log('MIC_SUBSCRIBE_UNAVAILABLE %s retry=%.1f'
                     % (type(exc).__name__, delay))
            return False

    def _subscriber_eof(self):
        self.log('MIC_SUBSCRIBE_EOF fallback=reconnect')
        self._stop_subscriber_process()
        # FIX738-G boundary 1: invalidate both source index and module identity.
        self.source_index = None
        self.source_valid = False
        self.source_query_status = 'unknown'
        self.module_id = None
        delay = self._schedule_subscriber_retry()
        self.log('MIC_SUBSCRIBE_RETRY_IN delay=%.1f' % delay)

    def _read_subscriber_events(self, timeout):
        if self.subscriber is None or self.subscriber.stdout is None:
            if timeout > 0:
                time.sleep(min(float(timeout), 0.2))
            return False
        try:
            fd = self.subscriber.stdout.fileno()
            r, _, _ = select.select([fd], [], [], max(0.0, float(timeout)))
        except Exception:
            self._subscriber_eof()
            return False
        if not r:
            return False
        chunks = []
        total = 0
        try:
            while total < 262144:
                chunk = os.read(fd, 65536)
                if not chunk:
                    self._subscriber_eof()
                    if not total:
                        return False
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total >= 262144:
                    break
                try:
                    again, _, _ = select.select([fd], [], [], 0.0)
                except Exception:
                    self._subscriber_eof()
                    break
                if not again:
                    break
        except OSError:
            self._subscriber_eof()
            if not total:
                return False
        chunk = b''.join(chunks)
        if chunk:
            self.sub_reconnect_step = 0
        self.sub_buf += chunk
        lines = self.sub_buf.split(b'\n')
        self.sub_buf = lines[-1][-4096:]
        hit = False
        for raw in lines[:-1]:
            text = raw.decode('utf-8', 'replace')
            if subscriber_event_hit(text):
                hit = True
        return hit

    def cleanup(self):
        self.stop_capture('shutdown')
        if self.subscriber is not None:
            self._stop_subscriber_process()
        if self.keepalive_fd is not None:
            try:
                os.close(self.keepalive_fd)
            except OSError:
                pass
            self.keepalive_fd = None
        if self.lock_fd is not None:
            try:
                os.close(self.lock_fd)
            except OSError:
                pass
            self.lock_fd = None

    def run(self):
        self.run_dir.mkdir(parents=True, exist_ok=True)
        if not self.acquire_bridge_lock():
            return 2
        try:
            self.ensure_fifo()
        except Exception as exc:
            self.log('MIC_FIFO_ERROR %s' % exc)
            print(json.dumps({'error': 'fifo_error', 'detail': str(exc)}))
            return 2
        try:
            self.open_keepalive()
        except OSError as exc:
            self.log('MIC_FIFO_KEEPALIVE_FAIL %s' % exc)
            return 2
        self.log('MIC_BRIDGE_START source=%s desc=%s fifo=%s idle_stop=%.1f '
                 'controls=double-mic(18) rate=%d ch=%d'
                 % (self.a.source_name, self.a.source_desc, self.fifo,
                    self.a.idle_stop, self.a.rate, self.a.channels))
        idx = None
        for _ in range(10):
            idx = self.ensure_source(force_log=True)
            if idx is not None:
                break
            time.sleep(0.5)
        if idx is None:
            self.log('MIC_SOURCE_UNAVAILABLE name=%s' % self.a.source_name)
            self.set_status('error', force=True, error='source_unavailable')
            self.cleanup()
            return 2
        initial_created = self.last_source_created
        if initial_created:
            self.maybe_set_default_source()
        self.capture_baselines()
        self.start_subscriber()
        self.set_status('idle', force=True)
        query_failed_since = None
        now = time.monotonic()
        self.next_source_check = now
        self.next_consumer_check = now
        try:
            while not STOP:
                now = time.monotonic()
                # 0) FIX738-G boundary 1: bounded subscriber reconnect.
                if self.subscriber is None and now >= self.next_subscriber_retry:
                    if self.start_subscriber():
                        now = time.monotonic()
                        self.next_source_check = now
                        self.next_consumer_check = now
                        self.log('MIC_SUBSCRIBE_RECOVERED immediate_refresh=1')
                now = time.monotonic()
                # 1) sleep lock: never capture while present.
                if self.sleep_lock_present():
                    if self.capturing:
                        self.stop_capture('sleep_lock')
                    elif not self.sleep_deferred_logged:
                        self.log('MIC_DEFER_SLEEP_LOCK')
                        self.sleep_deferred_logged = True
                else:
                    self.sleep_deferred_logged = False
                # 2) wait for an event or the nearest bounded deadline.
                now = time.monotonic()
                deadlines = [self.next_consumer_check,
                             self.next_source_check, now + 0.2]
                if self.subscriber is None:
                    deadlines.append(self.next_subscriber_retry)
                if self.capturing and self.idle_since is not None:
                    deadlines.append(self.idle_since + self.a.idle_stop)
                timeout = max(0.0, min(deadlines) - now)
                timeout = min(timeout, 0.2 if self.capturing else 0.5)
                hit = self._read_subscriber_events(timeout)
                now = time.monotonic()
                if not self.capturing:
                    self.drain_fifo()
                # 3) pending retry / producer exit
                if self.child is not None and self.child.poll() is not None:
                    rc = self.child.returncode
                    self.log('MIC_PRODUCER_EXIT rc=%s' % rc)
                    self.stop_capture('producer_exit')
                    self.last_rc = rc
                    self.retry_after = time.monotonic() + 2.0
                # 4) independent 15 s source presence check (PipeWire restart)
                if now >= self.next_source_check:
                    old_index = self.source_index
                    idx = self.refresh_source_index()
                    self.next_source_check = now + 15.0
                    if self.source_query_status == 'query_failed':
                        self.log('MIC_SOURCE_QUERY_FAILED')
                        if self.capturing:
                            self.stop_capture('source_query_failed')
                        self.next_source_check = now + 5.0
                    elif idx is None:
                        if self.capturing:
                            self.stop_capture('source_lost')
                        self.log('MIC_SOURCE_LOST reloading')
                        idx = self.ensure_source(force_log=True)
                        if idx is not None:
                            if self.last_source_created:
                                self.maybe_set_default_source()
                            self.next_consumer_check = time.monotonic()
                    elif old_index is not None and old_index != idx:
                        self.log('MIC_SOURCE_INDEX_CHANGED old=%s new=%s'
                                 % (old_index, idx))
                        self.next_consumer_check = now
                # 5) consumer state (relevant event or 5 s fallback only)
                if hit or now >= self.next_consumer_check:
                    active = self.consumer_active()
                    self.last_consumer = active
                    now = time.monotonic()
                    self.next_consumer_check = now + 5.0
                    if active is None:
                        if self.capturing:
                            if query_failed_since is None:
                                query_failed_since = now
                            elif now - query_failed_since > 2.0:
                                self.log('MIC_PIPEWIRE_QUERY_FAILED stop')
                                self.stop_capture('pipewire_query_failed')
                                query_failed_since = None
                    else:
                        query_failed_since = None
                        if active:
                            self.idle_since = None
                            if not self.capturing and now >= self.retry_after:
                                self.start_capture()
                        else:
                            if self.capturing:
                                if self.idle_since is None:
                                    self.idle_since = now
                                    self.next_consumer_check = min(
                                        self.next_consumer_check,
                                        now + self.a.idle_stop)
                                elif now - self.idle_since >= self.a.idle_stop:
                                    self.stop_capture('idle_timeout')
                if self.capturing and self.idle_since is not None:
                    due = self.idle_since + self.a.idle_stop
                    if self.next_consumer_check > due:
                        self.next_consumer_check = due
                if self.capturing and now - self.last_status_write >= 3.0:
                    self.set_status('capturing', force=False)
        finally:
            self.cleanup()
            self.set_status('stopped', force=True)
            self.log('MIC_BRIDGE_STOP')
        return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--source-name', default='vivo_pad_mic')
    ap.add_argument('--source-desc', default='vivo Pad6 Pro Microphones')
    ap.add_argument('--fifo', default='/run/pw-agm-mic-bridge/mic.fifo')
    ap.add_argument('--run-dir', default='/run/pw-agm-mic-bridge')
    ap.add_argument('--producer', default='/opt/kde-agm/bin/agm_mic_stream')
    ap.add_argument('--agm-lib', default='/opt/kde-agm/lib')
    ap.add_argument('--pcm-shim',
                    default='/opt/kde-agm/lib/libpcmopen_plugin.so')
    ap.add_argument('--be-shim', default='/opt/kde-agm/lib/libagmbech2.so')
    ap.add_argument('--card', type=int, default=100)
    ap.add_argument('--device', type=int, default=101)
    ap.add_argument('--rate', type=int, default=48000)
    ap.add_argument('--channels', type=int, default=2)
    ap.add_argument('--control-card', default='0')
    ap.add_argument('--intf', default='CODEC_DMA-LPAIF_RXTX-TX-3')
    ap.add_argument('--dkv', default='0xA3000001')
    ap.add_argument('--skv', default='0xB1000001')
    ap.add_argument('--backend-conf', default='/etc/backend_conf.xml')
    ap.add_argument('--idle-stop', type=float, default=3.0)
    ap.add_argument('--fifo-wait', type=float, default=5.0)
    ap.add_argument('--sleep-lock', action='append', default=None,
                    help='path whose existence blocks capture (repeatable)')
    ap.add_argument('--log', default=None)
    ap.add_argument('--status', default=None)
    a = ap.parse_args(argv)
    if not a.sleep_lock:
        # FIX738-G boundary 3: the real Alpine lock path as seen from KDE
        # chroot, while keeping the historical two paths for compatibility.
        a.sleep_lock = ['/tmp/vivo-s2idle.lock',
                        '/proc/1/root/tmp/vivo-s2idle.lock',
                        '/proc/1/root/mnt/alpine/tmp/vivo-s2idle.lock']
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    if hasattr(signal, 'SIGHUP'):
        signal.signal(signal.SIGHUP, on_term)
    bridge = MicBridge(a)
    try:
        return bridge.run()
    except Exception as exc:
        bridge.log('MIC_BRIDGE_FATAL %s: %s'
                   % (type(exc).__name__, sanitize(exc, 200)))
        return 1


if __name__ == '__main__':
    sys.exit(main())
