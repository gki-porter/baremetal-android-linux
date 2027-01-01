"""Declarative device-profile loader and schema validator.

This module intentionally uses only the Python standard library.  Device
descriptions live in ``device.yaml`` files under ``devices/``; the core never
hard-codes a particular board's paths, memory windows, input names or audio
mixer controls.  A deliberately small YAML subset is supported:

* indentation-based mappings and sequences;
* quoted and unquoted scalars, booleans, null, decimal/hex integers and floats;
* inline ``[a, b]`` sequences and ``{k: v}`` mappings;
* ``#`` comments outside quoted strings.

Anything outside that subset raises :class:`ProfileError` with a line number,
so a malformed profile fails closed instead of silently loading defaults.
"""
from __future__ import annotations

from pathlib import Path
import json
import os
import re


class ProfileError(ValueError):
    """Raised when a device profile cannot be parsed or fails validation."""

    def __init__(self, reason, source=None, line=None):
        self.reason = str(reason)
        self.source = None if source is None else str(source)
        self.line = line
        where = ""
        if self.source:
            where += " [" + self.source
            if line is not None:
                where += ":" + str(line)
            where += "]"
        super().__init__(self.reason + where)


SCHEMA_VERSION = 1
PATH_RE = re.compile(r"^/[^\x00-\x1f]*$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")

REQUIRED_SECTIONS = (
    "device", "memory", "dtb", "input", "audio", "thermal", "power",
    "desktop", "handoff", "orchestrator", "bt8m",
)
ALLOWED_DTB_POLICIES = ("kgsl_ledger", "vendor_ledger", "none")
TIMER_KEYS = ("cutoff", "session", "stable", "soft", "hard", "manual_hard")
PREFLIGHT_CHECKS = (
    "su_route", "uid_root", "selinux_context", "intended_model",
    "avb_green", "locked_1", "enforcing", "boot_completed_1",
    "panic_on_oops_1", "bluetooth_on_0", "modules_0", "wakealarm_empty",
    "cpus_expected", "slot_expected", "bootsha16_valid", "kgsl_present",
    "kgsl_runtime_allowed", "battery_level_ok", "tainted_expected",
)


def _strip_comment(text):
    """Remove an unquoted trailing ``#`` comment from one scalar line."""
    quote = None
    escaped = False
    for index, char in enumerate(text):
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = None
            continue
        if quote == "'":
            if char == "'":
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char == "#" and (index == 0 or text[index - 1].isspace()):
            return text[:index].rstrip()
    if quote is not None:
        raise ValueError("unterminated quote")
    return text.rstrip()


def _split_top_level(text, delimiter=","):
    parts = []
    start = 0
    depth = 0
    quote = None
    escaped = False
    for index, char in enumerate(text):
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = None
            continue
        if quote == "'":
            if char == "'":
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced bracket")
        elif char == delimiter and depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    if quote is not None or depth != 0:
        raise ValueError("unbalanced value")
    tail = text[start:].strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _split_key_value(text):
    """Split ``key: value`` at the first colon outside quotes/brackets."""
    quote = None
    escaped = False
    depth = 0
    for index, char in enumerate(text):
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = None
            continue
        if quote == "'":
            if char == "'":
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == ":" and depth == 0:
            return text[:index].strip(), text[index + 1:].strip()
    raise ValueError("missing colon")


def _parse_scalar(token):
    token = token.strip()
    if not token:
        return None
    if token[0] == '"':
        if len(token) < 2 or token[-1] != '"':
            raise ValueError("bad double-quoted string")
        return json.loads(token)
    if token[0] == "'":
        if len(token) < 2 or token[-1] != "'":
            raise ValueError("bad single-quoted string")
        return token[1:-1].replace("''", "'")
    if token[0] == "[":
        if token[-1] != "]":
            raise ValueError("bad inline list")
        body = token[1:-1].strip()
        if not body:
            return []
        return [_parse_scalar(item) for item in _split_top_level(body)]
    if token[0] == "{":
        if token[-1] != "}":
            raise ValueError("bad inline mapping")
        body = token[1:-1].strip()
        if not body:
            return {}
        result = {}
        for item in _split_top_level(body):
            key, value = _split_key_value(item)
            key = str(_parse_scalar(key)) if key[:1] in ('"', "'") else key
            if key in result:
                raise ValueError("duplicate key: " + key)
            result[key] = _parse_scalar(value)
        return result
    lowered = token.lower()
    if lowered in ("true", "yes", "on"):
        # YAML 1.2 treats unquoted "on"/"off" as strings; keep strict booleans
        # for true/false and accept yes/no only as explicit words.
        if lowered == "true":
            return True
        if lowered == "yes":
            return True
        return token
    if lowered == "false":
        return False
    if lowered == "no":
        return False
    if lowered in ("null", "~"):
        return None
    if re.fullmatch(r"[-+]?0[xX][0-9a-fA-F]+", token):
        return int(token, 16)
    if re.fullmatch(r"[-+]?[0-9]+", token):
        return int(token, 10)
    if re.fullmatch(
            r"[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?", token):
        return float(token)
    if re.fullmatch(r"[-+]?[0-9]+[eE][-+]?[0-9]+", token):
        return float(token)
    return token


class _YamlSubsetParser:
    def __init__(self, text, source="<string>"):
        self.source = source
        self.lines = []
        raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        for number, raw in enumerate(raw_lines, 1):
            if raw.startswith("\ufeff") and number == 1:
                raw = raw[1:]
            if "\t" in raw[:len(raw) - len(raw.lstrip(" \t"))]:
                raise ProfileError("tabs_not_allowed_in_indentation",
                                   source, number)
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            content = raw[indent:]
            try:
                content = _strip_comment(content).strip()
            except ValueError as exc:
                raise ProfileError(str(exc), source, number)
            if not content:
                continue
            self.lines.append((number, indent, content))
        self.index = 0

    def _peek(self):
        if self.index >= len(self.lines):
            return None
        return self.lines[self.index]

    def parse(self):
        if not self.lines:
            raise ProfileError("empty_profile", self.source, 1)
        value = self._parse_block(self.lines[0][1])
        if self.index != len(self.lines):
            number = self.lines[self.index][0]
            raise ProfileError("unexpected_trailing_content",
                               self.source, number)
        return value

    def _parse_block(self, indent):
        first = self._peek()
        if first is None:
            return None
        line_no, line_indent, content = first
        if line_indent < indent:
            return None
        if content == "-" or content.startswith("- "):
            return self._parse_sequence(indent)
        if ":" in content:
            return self._parse_mapping(indent)
        raise ProfileError("expected_mapping_or_sequence",
                           self.source, line_no)

    def _parse_mapping(self, indent):
        result = {}
        while True:
            item = self._peek()
            if item is None:
                break
            line_no, line_indent, content = item
            if line_indent < indent:
                break
            if line_indent > indent:
                raise ProfileError("unexpected_indentation",
                                   self.source, line_no)
            if content == "-" or content.startswith("- "):
                break
            try:
                raw_key, raw_value = _split_key_value(content)
            except ValueError:
                raise ProfileError("missing_colon", self.source, line_no)
            try:
                key = (json.loads(raw_key)
                       if raw_key.startswith('"') else raw_key)
                if not raw_key.startswith('"') and raw_key.startswith("'"):
                    key = raw_key[1:-1].replace("''", "'")
            except ValueError:
                raise ProfileError("bad_key", self.source, line_no)
            if not key:
                raise ProfileError("empty_key", self.source, line_no)
            if key in result:
                raise ProfileError("duplicate_key:" + key,
                                   self.source, line_no)
            self.index += 1
            if raw_value == "":
                nxt = self._peek()
                if nxt is not None and nxt[1] > line_indent:
                    result[key] = self._parse_block(nxt[1])
                else:
                    result[key] = None
            else:
                try:
                    result[key] = _parse_scalar(raw_value)
                except ValueError as exc:
                    raise ProfileError("bad_value:" + str(exc),
                                       self.source, line_no)
        return result

    def _parse_sequence(self, indent):
        result = []
        while True:
            item = self._peek()
            if item is None:
                break
            line_no, line_indent, content = item
            if line_indent < indent:
                break
            if line_indent > indent:
                raise ProfileError("unexpected_indentation",
                                   self.source, line_no)
            if not (content == "-" or content.startswith("- ")):
                break
            self.index += 1
            rest = content[1:].strip()
            if not rest:
                nxt = self._peek()
                if nxt is not None and nxt[1] > line_indent:
                    result.append(self._parse_block(nxt[1]))
                else:
                    result.append(None)
                continue
            try:
                if rest[:1] not in ("{", "[", '"', "'") and ":" in rest:
                    raw_key, raw_value = _split_key_value(rest)
                    key = (json.loads(raw_key)
                           if raw_key.startswith('"') else raw_key)
                    if not key:
                        raise ValueError("empty key")
                    mapping = {}
                    mapping[key] = (_parse_scalar(raw_value)
                                    if raw_value != "" else None)
                    if raw_value == "":
                        nxt = self._peek()
                        if nxt is not None and nxt[1] > line_indent:
                            mapping[key] = self._parse_block(nxt[1])
                    # Additional keys of this sequence item are indented
                    # relative to the dash (normally dash indent + 2).
                    nxt = self._peek()
                    if nxt is not None and nxt[1] > indent:
                        child_indent = nxt[1]
                        extra = self._parse_mapping(child_indent)
                        if not isinstance(extra, dict):
                            raise ValueError("bad sequence mapping")
                        for k, v in extra.items():
                            if k in mapping:
                                raise ValueError("duplicate key: " + k)
                            mapping[k] = v
                    result.append(mapping)
                else:
                    result.append(_parse_scalar(rest))
            except ProfileError:
                raise
            except ValueError as exc:
                raise ProfileError("bad_sequence_item:" + str(exc),
                                   self.source, line_no)
        return result


def parse_yaml_subset(text, source="<string>"):
    """Parse the documented YAML subset into Python containers."""
    return _YamlSubsetParser(text, source=source).parse()


def _get_path(doc, path):
    node = doc
    walked = []
    for part in path.split("."):
        walked.append(part)
        if not isinstance(node, dict) or part not in node:
            raise ProfileError("missing_field:" + ".".join(walked))
        node = node[part]
    return node


def _require(condition, reason):
    if not condition:
        raise ProfileError(reason)


def _as_mapping(value, path):
    _require(isinstance(value, dict), "type_mapping:" + path)
    return value


def _as_list(value, path, *, nonempty=False):
    _require(isinstance(value, list), "type_list:" + path)
    if nonempty:
        _require(bool(value), "empty_list:" + path)
    return value


def _as_str(value, path, *, nonempty=True, pattern=None):
    _require(isinstance(value, str), "type_string:" + path)
    _require(not nonempty or bool(value.strip()), "empty_string:" + path)
    if pattern is not None:
        _require(pattern.fullmatch(value) is not None, "bad_format:" + path)
    return value


def _as_int(value, path, *, minimum=None, maximum=None):
    _require(isinstance(value, int) and not isinstance(value, bool),
             "type_integer:" + path)
    if minimum is not None:
        _require(value >= minimum, "range_min:" + path)
    if maximum is not None:
        _require(value <= maximum, "range_max:" + path)
    return value


def _as_number(value, path, *, minimum=None, maximum=None):
    _require(isinstance(value, (int, float)) and not isinstance(value, bool),
             "type_number:" + path)
    if minimum is not None:
        _require(float(value) >= float(minimum), "range_min:" + path)
    if maximum is not None:
        _require(float(value) <= float(maximum), "range_max:" + path)
    return float(value)


def _as_bool(value, path):
    _require(isinstance(value, bool), "type_bool:" + path)
    return value


def _as_str_list(value, path, *, nonempty=True):
    items = _as_list(value, path, nonempty=nonempty)
    for index, item in enumerate(items):
        _as_str(item, "%s[%d]" % (path, index))
    return items


def _validate_timers(value, path):
    timers = _as_mapping(value, path)
    for key in TIMER_KEYS:
        _as_number(_get_path(timers, key), path + "." + key, minimum=0.001)
    _require(float(timers["cutoff"]) <= float(timers["session"]),
             "timer_order:" + path)
    _require(float(timers["soft"]) <= float(timers["hard"]),
             "timer_order:" + path)
    _require(float(timers["manual_hard"]) >= float(timers["hard"]),
             "timer_order:" + path)
    return timers


def _validate_root_sections(doc, source):
    _as_mapping(doc, "root")
    for section in ("schema",) + REQUIRED_SECTIONS:
        if section not in doc:
            raise ProfileError("missing_section:" + section, source)
    _require(doc["schema"] == SCHEMA_VERSION, "unsupported_schema")


def _validate_device_section(doc):
    device = _get_path(doc, "device")
    _as_mapping(device, "device")
    _as_str(_get_path(device, "id"), "device.id", pattern=SLUG_RE)
    _as_str(_get_path(device, "vendor"), "device.vendor")
    _as_str(_get_path(device, "model"), "device.model")
    _as_str(_get_path(device, "soc"), "device.soc")
    _as_str(_get_path(device, "gpu"), "device.gpu")
    _as_str(_get_path(device, "arch"), "device.arch")
    _as_str(_get_path(device, "kernel_release"), "device.kernel_release")
    _as_str_list(_get_path(device, "model_ids"), "device.model_ids",
                 nonempty=True)


def _validate_memory_section(doc):
    memory = _get_path(doc, "memory")
    _as_mapping(memory, "memory")
    kernel = _as_int(_get_path(memory, "kernel_span_addr"),
                     "memory.kernel_span_addr", minimum=1)
    initrd = _as_int(_get_path(memory, "initrd_span_addr"),
                     "memory.initrd_span_addr", minimum=1)
    dtb = _as_int(_get_path(memory, "dtb_span_addr"),
                  "memory.dtb_span_addr", minimum=1)
    _require(kernel < dtb, "memory_order:kernel_dtb")
    _require(initrd < dtb, "memory_order:initrd_dtb")
    _require(0 < kernel < initrd, "memory_order:kernel_initrd")
    _as_int(_get_path(memory, "aux_span_addr"), "memory.aux_span_addr",
            minimum=1)
    dtb_bytes = _as_int(_get_path(memory, "dtb_span_bytes"),
                        "memory.dtb_span_bytes", minimum=1)
    _require(dtb_bytes <= (1 << 26), "range_max:memory.dtb_span_bytes")
    initrd_end = _as_int(_get_path(memory, "initrd_expected_end"),
                         "memory.initrd_expected_end", minimum=initrd)
    _as_int(_get_path(memory, "initrd_capacity_limit"),
            "memory.initrd_capacity_limit", minimum=1)
    max_comp = _as_int(_get_path(memory, "max_compressed_initrd"),
                       "memory.max_compressed_initrd", minimum=1)
    max_uncomp = _as_int(_get_path(memory, "max_uncompressed_initrd"),
                         "memory.max_uncompressed_initrd", minimum=1)
    _require(max_uncomp >= max_comp,
             "range_max:memory.max_uncompressed_initrd")
    _require(dtb > kernel and initrd_end > initrd,
             "memory_order:initrd_end")
    return {"kernel": kernel, "initrd": initrd, "dtb": dtb,
            "initrd_end": initrd_end}


def _validate_dtb_section(doc):
    dtb_doc = _get_path(doc, "dtb")
    _as_mapping(dtb_doc, "dtb")
    policy = _as_str(_get_path(dtb_doc, "patch_policy"), "dtb.patch_policy")
    _require(policy in ALLOWED_DTB_POLICIES, "bad_option:dtb.patch_policy")
    _as_str(_get_path(dtb_doc, "kgsl_mode"), "dtb.kgsl_mode")
    _as_str(_get_path(dtb_doc, "dtb_filename"), "dtb.dtb_filename")
    _require(str(_get_path(dtb_doc, "dtb_filename")).endswith(".dtb"),
             "bad_format:dtb.dtb_filename")
    _require(str(_get_path(dtb_doc, "dtb_magic")).lower() == "0xd00dfeed",
             "bad_format:dtb.dtb_magic")
    _as_bool(_get_path(dtb_doc, "require_bootargs_cpu_limit"),
             "dtb.require_bootargs_cpu_limit")


def _validate_input_section(doc, memory_values):
    inp = _get_path(doc, "input")
    _as_mapping(inp, "input")
    _as_str_list(_get_path(inp, "touch_device_names"),
                 "input.touch_device_names", nonempty=True)
    _as_str_list(_get_path(inp, "never_grab"), "input.never_grab",
                 nonempty=False)
    touch_names = _get_path(inp, "touch_device_names")
    never = _get_path(inp, "never_grab")
    _require(not (set(touch_names) & set(never)),
             "input_conflict:touch_and_never_grab")
    _as_str(_get_path(inp, "pen_name"), "input.pen_name")
    _as_int(_get_path(inp, "pen_resolution"), "input.pen_resolution",
            minimum=1, maximum=100000)
    axes = _as_str_list(_get_path(inp, "pen_axes"), "input.pen_axes",
                        nonempty=True)
    _require(set(axes) <= {"ABS_X", "ABS_Y"}, "bad_option:input.pen_axes")
    _as_int(_get_path(inp, "power_key_code"), "input.power_key_code",
            minimum=1, maximum=1024)
    _as_str_list(_get_path(inp, "power_primary_names"),
                 "input.power_primary_names", nonempty=True)
    _as_str_list(_get_path(inp, "power_fallback_names"),
                 "input.power_fallback_names", nonempty=True)
    _require(_get_path(inp, "clock_domain") == "CLOCK_MONOTONIC",
             "bad_option:input.clock_domain")
    _as_number(_get_path(inp, "long_press_seconds"),
               "input.long_press_seconds", minimum=0.1, maximum=60)
    _as_number(_get_path(inp, "debounce_seconds"),
               "input.debounce_seconds", minimum=0, maximum=5)
    _as_number(_get_path(inp, "dedup_window_seconds"),
               "input.dedup_window_seconds", minimum=0, maximum=5)
    _as_number(_get_path(inp, "event_jitter_seconds"),
               "input.event_jitter_seconds", minimum=0, maximum=1)
    _require((memory_values["dtb"] > memory_values["initrd_end"]
              and memory_values["dtb"] > memory_values["kernel"]),
             "memory_order:dtb_above_initrd")


def _validate_audio_section(doc):
    audio = _get_path(doc, "audio")
    _as_mapping(audio, "audio")
    _as_str(_get_path(audio, "source_name"), "audio.source_name")
    _as_str(_get_path(audio, "source_description"),
            "audio.source_description")
    _as_str(_get_path(audio, "profile"), "audio.profile")
    controls = _as_list(_get_path(audio, "controls"), "audio.controls")
    control_names = set()
    for index, item in enumerate(controls):
        path = "audio.controls[%d]" % index
        _as_mapping(item, path)
        name = _as_str(_get_path(item, "name"), path + ".name")
        _as_str(_get_path(item, "value"), path + ".value")
        _require(name not in control_names,
                 "duplicate_audio_control:" + name)
        control_names.add(name)
    for key, nonempty in (
            ("speaker_guard_controls", False),
            ("readonly_monitor_controls", False),
            ("shims", False),
            ("sleep_locks", True),
            ("agm_shims", False)):
        if key in audio:
            _as_str_list(_get_path(audio, key), "audio." + key,
                         nonempty=nonempty)
    for key in ("fifo", "runtime_dir", "producer", "agm_lib", "pcm_shim",
                "be_shim", "backend_conf"):
        _as_str(_get_path(audio, key), "audio." + key, pattern=PATH_RE)
    _as_int(_get_path(audio, "card"), "audio.card", minimum=0)
    _as_int(_get_path(audio, "device"), "audio.device", minimum=0)
    _as_int(_get_path(audio, "rate"), "audio.rate", minimum=1)
    _as_int(_get_path(audio, "channels"), "audio.channels", minimum=1,
            maximum=32)
    _as_str(_get_path(audio, "control_card"), "audio.control_card")
    _as_str(_get_path(audio, "intf"), "audio.intf")
    _as_str(_get_path(audio, "dkv"), "audio.dkv")
    _as_str(_get_path(audio, "skv"), "audio.skv")
    _as_number(_get_path(audio, "idle_stop_s"), "audio.idle_stop_s",
               minimum=0, maximum=3600)
    _as_number(_get_path(audio, "fifo_wait_s"), "audio.fifo_wait_s",
               minimum=0, maximum=3600)


def _validate_thermal_tiers(dyn, tiers):
    for tier_name, tier_cfg in tiers.items():
        path = "thermal.dynfreq.tiers." + str(tier_name)
        _as_mapping(tier_cfg, path)
        cpu = _as_mapping(_get_path(tier_cfg, "cpu"), path + ".cpu")
        _require(bool(cpu), "empty_mapping:" + path + ".cpu")
        for policy, cap in cpu.items():
            _as_int(cap, path + ".cpu." + str(policy), minimum=1)
        _as_str(_get_path(tier_cfg, "governor"), path + ".governor")
        gpu = _as_mapping(_get_path(tier_cfg, "gpu"), path + ".gpu")
        _as_int(_get_path(gpu, "level"), path + ".gpu.level", minimum=0)
        _as_int(_get_path(gpu, "freq_hz"), path + ".gpu.freq_hz",
                minimum=1)
        _as_int(_get_path(gpu, "mhz"), path + ".gpu.mhz", minimum=1)


def _validate_thermal_dynfreq(dyn):
    _as_str(_get_path(dyn, "safe_tier"), "thermal.dynfreq.safe_tier")
    tiers = _as_mapping(_get_path(dyn, "tiers"), "thermal.dynfreq.tiers")
    _require(bool(tiers), "empty_mapping:thermal.dynfreq.tiers")
    _require(_get_path(dyn, "safe_tier") in tiers,
             "missing_safe_tier:thermal.dynfreq")
    _validate_thermal_tiers(dyn, tiers)
    limits = _as_mapping(_get_path(dyn, "limits"),
                         "thermal.dynfreq.limits")
    for key, value in limits.items():
        _as_number(value, "thermal.dynfreq.limits." + str(key),
                   minimum=0, maximum=1000)
    experiments = _get_path(dyn, "experiments")
    _as_mapping(experiments, "thermal.dynfreq.experiments")
    _as_number(_get_path(dyn, "max_lease_seconds"),
               "thermal.dynfreq.max_lease_seconds", minimum=1, maximum=3600)
    _as_number(_get_path(dyn, "telemetry_stale_s"),
               "thermal.dynfreq.telemetry_stale_s", minimum=0.1, maximum=60)
    _as_int(_get_path(dyn, "readback_poll_attempts"),
            "thermal.dynfreq.readback_poll_attempts", minimum=1,
            maximum=100)
    _as_number(_get_path(dyn, "readback_poll_delay_s"),
               "thermal.dynfreq.readback_poll_delay_s", minimum=0,
               maximum=5)


def _validate_thermal_section(doc):
    thermal = _get_path(doc, "thermal")
    _as_mapping(thermal, "thermal")
    warning = _as_number(_get_path(thermal, "warning_c"),
                         "thermal.warning_c", minimum=1, maximum=199)
    critical = _as_number(_get_path(thermal, "critical_c"),
                          "thermal.critical_c", minimum=2, maximum=200)
    _require(warning < critical, "thermal_threshold_order")
    _as_number(_get_path(thermal, "battery_limit_c"),
               "thermal.battery_limit_c", minimum=1, maximum=199)
    hysteresis = _as_number(_get_path(thermal, "hysteresis_c"),
                            "thermal.hysteresis_c", minimum=0, maximum=50)
    _require(hysteresis < warning, "thermal_hysteresis_range")
    _as_str_list(_get_path(thermal, "unsafe_markers"),
                 "thermal.unsafe_markers", nonempty=True)
    _as_int(_get_path(thermal, "critical_debounce_scans"),
            "thermal.critical_debounce_scans", minimum=1)
    dyn = _get_path(thermal, "dynfreq")
    _as_mapping(dyn, "thermal.dynfreq")
    _validate_thermal_dynfreq(dyn)


def _validate_power_section(doc):
    power = _get_path(doc, "power")
    _as_mapping(power, "power")
    for key in ("runtime_dir", "powerkey_log", "backlight_path", "dpms_path",
                "result_filename", "saved_brightness_filename",
                "screen_off_filename"):
        value = _as_str(_get_path(power, key), "power." + key)
        if key.endswith("_filename"):
            _require("/" not in value, "bad_format:power." + key)
        else:
            _require(PATH_RE.fullmatch(value) is not None,
                     "bad_format:power." + key)
    modes = _as_str_list(_get_path(power, "screen_off_modes"),
                         "power.screen_off_modes", nonempty=True)
    default_mode = _as_str(_get_path(power, "screen_off_mode"),
                           "power.screen_off_mode")
    _require(default_mode in modes, "default_not_in_modes:power")
    _as_int(_get_path(power, "wake_default_brightness"),
            "power.wake_default_brightness", minimum=1, maximum=65535)
    _as_number(_get_path(power, "wake_suppress_seconds"),
               "power.wake_suppress_seconds", minimum=0, maximum=60)
    _as_number(_get_path(power, "lock_stale_seconds"),
               "power.lock_stale_seconds", minimum=0.1, maximum=3600)
    s2 = _as_mapping(_get_path(power, "s2idle"), "power.s2idle")
    for key in ("helper", "lock_dir", "udc_path", "usb_online_path"):
        _as_str(_get_path(s2, key), "power.s2idle." + key, pattern=PATH_RE)
    _as_str_list(_get_path(s2, "process_names"),
                 "power.s2idle.process_names", nonempty=True)


def _validate_desktop_section(doc):
    desktop = _get_path(doc, "desktop")
    _as_mapping(desktop, "desktop")
    health = _as_mapping(_get_path(desktop, "health_check"),
                         "desktop.health_check")
    _as_str(_get_path(health, "tool_name"), "desktop.health_check.tool_name")
    _as_str(_get_path(health, "pen_name"), "desktop.health_check.pen_name")
    _as_str_list(_get_path(health, "processes"),
                 "desktop.health_check.processes", nonempty=True)
    _as_str_list(_get_path(health, "cpufreq_policies"),
                 "desktop.health_check.cpufreq_policies", nonempty=True)
    _as_str(_get_path(health, "kgsl_base"), "desktop.health_check.kgsl_base")
    _as_str(_get_path(health, "dynfreq_status_rel"),
            "desktop.health_check.dynfreq_status_rel")
    _as_int(_get_path(health, "json_limit_bytes"),
            "desktop.health_check.json_limit_bytes", minimum=1)
    _as_int(_get_path(health, "dynfreq_limit_bytes"),
            "desktop.health_check.dynfreq_limit_bytes", minimum=1)
    pen_fix = _as_mapping(_get_path(desktop, "pen_res_fix"),
                          "desktop.pen_res_fix")
    _as_str(_get_path(pen_fix, "target_name"),
            "desktop.pen_res_fix.target_name")
    _as_int(_get_path(pen_fix, "resolution"),
            "desktop.pen_res_fix.resolution", minimum=1, maximum=100000)
    _as_str(_get_path(pen_fix, "tool_name"), "desktop.pen_res_fix.tool_name")
    auto = _as_mapping(_get_path(desktop, "autobright"),
                       "desktop.autobright")
    _as_str_list(_get_path(auto, "ctl_candidates"),
                 "desktop.autobright.ctl_candidates", nonempty=True)
    _as_str(_get_path(auto, "env_override"),
            "desktop.autobright.env_override")
    _as_str(_get_path(auto, "ctl_name"), "desktop.autobright.ctl_name")
    _as_str(_get_path(auto, "tool_name"), "desktop.autobright.tool_name")


def _validate_handoff_section(doc):
    handoff = _get_path(doc, "handoff")
    _as_mapping(handoff, "handoff")
    for key in ("return_reason_dir", "zram_state_dir", "pmsg_path",
                "handoff_prefix", "alpine_prefix", "m3_data_mount"):
        _as_str(_get_path(handoff, key), "handoff." + key)
    _validate_timers(_get_path(handoff, "timers"), "handoff.timers")
    _as_number(_get_path(handoff, "teardown_budget_s"),
               "handoff.teardown_budget_s", minimum=0, maximum=3600)
    _as_str_list(_get_path(handoff, "proof_steps"),
                 "handoff.proof_steps", nonempty=True)
    _as_str_list(_get_path(handoff, "owned_services"),
                 "handoff.owned_services", nonempty=True)


def _validate_orchestrator_core(orch):
    _as_str(_get_path(orch, "state_root"), "orchestrator.state_root")
    _as_str(_get_path(orch, "run_marker_prefix"),
            "orchestrator.run_marker_prefix")
    _as_number(_get_path(orch, "approval_lifetime_s"),
               "orchestrator.approval_lifetime_s", minimum=0.1, maximum=3600)
    _validate_timers(_get_path(orch, "timers"), "orchestrator.timers")
    gate_policy = _as_mapping(_get_path(orch, "gates"), "orchestrator.gates")
    _as_int(_get_path(gate_policy, "expected_tables_used"),
            "orchestrator.gates.expected_tables_used", minimum=1)
    _as_int(_get_path(gate_policy, "expected_published"),
            "orchestrator.gates.expected_published", minimum=1)
    _as_str(_get_path(gate_policy, "expected_result"),
            "orchestrator.gates.expected_result")
    _as_int(_get_path(gate_policy, "expected_install_rc"),
            "orchestrator.gates.expected_install_rc", minimum=0)
    _as_bool(_get_path(gate_policy, "require_entry_checks"),
             "orchestrator.gates.require_entry_checks")
    _as_bool(_get_path(gate_policy, "require_same_boot"),
             "orchestrator.gates.require_same_boot")


def _validate_orchestrator_preflight(pre):
    _as_str_list(_get_path(pre, "expected_models"),
                 "orchestrator.preflight.expected_models", nonempty=True)
    _as_str_list(_get_path(pre, "expected_devices"),
                 "orchestrator.preflight.expected_devices", nonempty=True)
    _as_str(_get_path(pre, "expected_slot"),
            "orchestrator.preflight.expected_slot")
    _as_str(_get_path(pre, "expected_cpu_online"),
            "orchestrator.preflight.expected_cpu_online")
    _as_str(_get_path(pre, "selinux_context"),
            "orchestrator.preflight.selinux_context")
    _as_str(_get_path(pre, "expected_tainted"),
            "orchestrator.preflight.expected_tainted")
    _as_str_list(_get_path(pre, "root_routes"),
                 "orchestrator.preflight.root_routes", nonempty=True)
    _as_int(_get_path(pre, "battery_min_level"),
            "orchestrator.preflight.battery_min_level", minimum=0,
            maximum=100)
    _as_int(_get_path(pre, "battery_max_level"),
            "orchestrator.preflight.battery_max_level", minimum=0,
            maximum=100)
    _require(_get_path(pre, "battery_min_level")
             <= _get_path(pre, "battery_max_level"),
             "battery_range:orchestrator.preflight")
    _as_int(_get_path(pre, "battery_temp_min_tenths"),
            "orchestrator.preflight.battery_temp_min_tenths")
    _as_int(_get_path(pre, "battery_temp_max_tenths"),
            "orchestrator.preflight.battery_temp_max_tenths")
    _as_str_list(_get_path(pre, "project_modules"),
                 "orchestrator.preflight.project_modules", nonempty=False)
    _as_str_list(_get_path(pre, "kgsl_runtime_allowed"),
                 "orchestrator.preflight.kgsl_runtime_allowed", nonempty=True)
    _as_str_list(_get_path(pre, "required_checks"),
                 "orchestrator.preflight.required_checks", nonempty=True)
    required_checks = _get_path(pre, "required_checks")
    _require(set(required_checks) <= set(PREFLIGHT_CHECKS),
             "unknown_check:orchestrator.preflight.required_checks")
    _as_int(_get_path(pre, "required_passed"),
            "orchestrator.preflight.required_passed", minimum=1)
    _require(_get_path(pre, "required_passed") == len(required_checks),
             "required_passed_mismatch:orchestrator.preflight")
    _as_str(_get_path(pre, "kgsl_runtime_path"),
            "orchestrator.preflight.kgsl_runtime_path")


def _validate_orchestrator_storage(orch):
    storage = _as_mapping(_get_path(orch, "storage"), "orchestrator.storage")
    for key in ("carrier_path", "descriptor_path", "partition_block",
                "partition_sys", "guard_prefix", "descriptor_kind",
                "package_member_prefix"):
        _as_str(_get_path(storage, key), "orchestrator.storage." + key)
    for key in ("carrier_bytes", "guard_bytes", "payload_offset",
                "image_size", "sector_bytes"):
        _as_int(_get_path(storage, key), "orchestrator.storage." + key,
                minimum=1)
    _require(_get_path(storage, "guard_bytes") * 2
             < _get_path(storage, "carrier_bytes"),
             "carrier_geometry:orchestrator.storage")
    _require(_get_path(storage, "payload_offset")
             <= _get_path(storage, "guard_bytes"),
             "carrier_geometry:orchestrator.storage")
    _as_int(_get_path(storage, "max_fiemap_extents"),
            "orchestrator.storage.max_fiemap_extents", minimum=1)


def _validate_orchestrator_initrd(orch):
    initrd = _as_mapping(_get_path(orch, "initrd"), "orchestrator.initrd")
    for key in ("max_compressed_bytes", "max_uncompressed_bytes"):
        _as_int(_get_path(initrd, key), "orchestrator.initrd." + key,
                minimum=1)
    _as_str_list(_get_path(initrd, "forbidden_members"),
                 "orchestrator.initrd.forbidden_members", nonempty=True)
    _as_str_list(_get_path(initrd, "nopc_members"),
                 "orchestrator.initrd.nopc_members", nonempty=True)
    _as_str(_get_path(initrd, "diag_obs_member"),
            "orchestrator.initrd.diag_obs_member")
    _as_str(_get_path(initrd, "descriptor_kind"),
            "orchestrator.initrd.descriptor_kind")
    _as_str(_get_path(initrd, "seed_filename"),
            "orchestrator.initrd.seed_filename")


def _validate_orchestrator_kgsl(orch):
    kgsl = _as_mapping(_get_path(orch, "kgsl"), "orchestrator.kgsl")
    _as_str(_get_path(kgsl, "ledger_module"),
            "orchestrator.kgsl.ledger_module")
    _as_str(_get_path(kgsl, "ledger_proc"), "orchestrator.kgsl.ledger_proc")
    _as_str(_get_path(kgsl, "expected_kernel"),
            "orchestrator.kgsl.expected_kernel")
    ko_sha = _as_str(_get_path(kgsl, "ledger_ko_sha256"),
                     "orchestrator.kgsl.ledger_ko_sha256")
    _require(HEX64_RE.fullmatch(ko_sha) is not None,
             "bad_format:orchestrator.kgsl.ledger_ko_sha256")
    _as_str_list(_get_path(kgsl, "required_loaded_modules"),
                 "orchestrator.kgsl.required_loaded_modules", nonempty=True)


def _validate_orchestrator_section(doc):
    orch = _get_path(doc, "orchestrator")
    _as_mapping(orch, "orchestrator")
    _validate_orchestrator_core(orch)
    pre = _as_mapping(_get_path(orch, "preflight"),
                      "orchestrator.preflight")
    _validate_orchestrator_preflight(pre)
    _validate_orchestrator_storage(orch)
    _validate_orchestrator_initrd(orch)
    _validate_orchestrator_kgsl(orch)


def _validate_bt8m_section(doc):
    bt = _get_path(doc, "bt8m")
    _as_mapping(bt, "bt8m")
    _as_str(_get_path(bt, "firmware_root"), "bt8m.firmware_root")
    _as_str_list(_get_path(bt, "firmware_dirs"), "bt8m.firmware_dirs",
                 nonempty=True)
    _as_str_list(_get_path(bt, "firmware_files"), "bt8m.firmware_files",
                 nonempty=True)
    _as_int(_get_path(bt, "expected_count"), "bt8m.expected_count",
            minimum=1)
    _as_int(_get_path(bt, "expected_bytes"), "bt8m.expected_bytes",
            minimum=1)
    _as_int(_get_path(bt, "gate_baud"), "bt8m.gate_baud", minimum=1)
    _as_str(_get_path(bt, "staging_dir"), "bt8m.staging_dir")


def validate_profile(doc, source=None):
    """Validate a parsed profile document; return the same object on success."""
    _validate_root_sections(doc, source)
    _validate_device_section(doc)
    memory_values = _validate_memory_section(doc)
    _validate_dtb_section(doc)
    _validate_input_section(doc, memory_values)
    _validate_audio_section(doc)
    _validate_thermal_section(doc)
    _validate_power_section(doc)
    _validate_desktop_section(doc)
    _validate_handoff_section(doc)
    _validate_orchestrator_section(doc)
    _validate_bt8m_section(doc)
    return doc


def _load_dotted(doc, path, default):
    try:
        return _get_path(doc, path)
    except ProfileError:
        return default


class DeviceProfile:
    """Validated, read-only view over one ``device.yaml`` document."""

    def __init__(self, document, source=None):
        validate_profile(document, source=source)
        self._doc = document
        self.source = None if source is None else str(source)

    @classmethod
    def from_dict(cls, document, source=None):
        return cls(document, source=source)

    @classmethod
    def from_file(cls, path):
        path = Path(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ProfileError("cannot_read_profile:" + type(exc).__name__,
                               path)
        document = parse_yaml_subset(text, source=str(path))
        return cls(document, source=str(path))

    def to_dict(self):
        return json.loads(json.dumps(self._doc))

    def get(self, path, default=None):
        try:
            return self._get(path)
        except ProfileError:
            return default

    def require(self, path):
        try:
            return self._get(path)
        except ProfileError as exc:
            raise ProfileError("missing_field:" + path, self.source) from exc

    def _get(self, path):
        node = self._doc
        walked = []
        for part in str(path).split("."):
            walked.append(part)
            if isinstance(node, list):
                try:
                    index = int(part)
                except ValueError:
                    raise ProfileError("missing_field:" + ".".join(walked))
                if index < 0 or index >= len(node):
                    raise ProfileError("missing_field:" + ".".join(walked))
                node = node[index]
                continue
            if not isinstance(node, dict) or part not in node:
                raise ProfileError("missing_field:" + ".".join(walked))
            node = node[part]
        return node

    def __getitem__(self, key):
        return self.require(key)

    def section(self, name):
        value = self.require(name)
        _require(isinstance(value, dict), "type_mapping:" + name)
        return value

    @property
    def device_id(self):
        return self.require("device.id")

    @property
    def model_ids(self):
        return tuple(self.require("device.model_ids"))

    @property
    def timers(self):
        return dict(self.require("orchestrator.timers"))

    @property
    def preflight(self):
        return self.require("orchestrator.preflight")

    @property
    def audio_controls(self):
        return [(row["name"], row["value"])
                for row in self.require("audio.controls")]

    def env_context(self, prefix="BML"):
        """Flatten selected profile paths into environment variables."""
        mapping = {
            "DEVICE_ID": "device.id",
            "PROFILE_PATH": None,
            "RUNTIME_DIR": "power.runtime_dir",
            "POWERKEY_LOG": "power.powerkey_log",
            "BACKLIGHT_PATH": "power.backlight_path",
            "DPMS_PATH": "power.dpms_path",
            "SLEEP_HELPER": "power.s2idle.helper",
            "SLEEP_LOCK": "power.s2idle.lock_dir",
            "SLEEP_UDC": "power.s2idle.udc_path",
            "SLEEP_USB_ONLINE": "power.s2idle.usb_online_path",
            "PEN_NAME": "input.pen_name",
            "PEN_RESOLUTION": "input.pen_resolution",
            "TOUCH_DEVICES": "input.touch_device_names",
            "NEVER_GRAB": "input.never_grab",
            "RETURN_DIR": "handoff.return_reason_dir",
            "STATE_ROOT": "orchestrator.state_root",
        }
        result = {}
        for key, path in mapping.items():
            if path is None:
                result[prefix + "_" + key] = self.source or ""
                continue
            value = self.get(path)
            if isinstance(value, list):
                value = ",".join(str(item) for item in value)
            if value is not None:
                result[prefix + "_" + key] = str(value)
        return result


def load_profile(path):
    return DeviceProfile.from_file(path)


def default_profile_path(repo_root=None):
    """Discover a non-template device profile without hard-coding a model."""
    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parent.parent
    env_path = (os.environ.get("BML_PROFILE")
                or os.environ.get("BML_DEVICE_PROFILE"))
    if env_path:
        return Path(env_path)
    devices_dir = root / "devices"
    if devices_dir.is_dir():
        for candidate in sorted(devices_dir.glob("*/device.yaml")):
            if candidate.parent.name.startswith("_"):
                continue
            return candidate
    return None


def load_profile_from_env(env=None, repo_root=None):
    """Load ``BML_PROFILE`` (or the reference profile) on demand."""
    import os
    env = os.environ if env is None else env
    path = env.get("BML_PROFILE") or env.get("BML_DEVICE_PROFILE")
    if not path:
        return None
    return load_profile(path)


__all__ = [
    "DeviceProfile", "ProfileError", "SCHEMA_VERSION", "default_profile_path",
    "load_profile", "load_profile_from_env", "parse_yaml_subset",
    "validate_profile",
]


def _cli(argv=None):
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: python -m core.profile <device.yaml>")
        return 0 if argv else 2
    try:
        profile = load_profile(argv[0])
    except ProfileError as exc:
        sys.stderr.write("profile invalid: %s\n" % exc)
        return 2
    summary = {
        "ok": True,
        "device_id": profile.device_id,
        "model_ids": list(profile.model_ids),
        "timers": profile.timers,
        "audio_controls": len(profile.audio_controls),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
