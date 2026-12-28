"""Pure parsers for Linux ``/proc/bus/input/devices`` capability tables."""
from __future__ import annotations

import re


KEY_NAMES = frozenset((
    "gpio-keys", "pmic_pwrkey", "pmic_resin", "pm8941_pwrkey",
    "pm8941_resin", "qcom,pmic-pwrkey", "qcom,pmic-resin",
))
EXCLUDED_KEY_NAMES = ("jack", "headset", "hdmi")


def key_bitmap(raw, word_bits=64):
    """Parse Linux bitmap text (native-long hex words, highest word first)."""
    if word_bits not in (32, 64):
        raise ValueError("key_word_bits")
    words = str(raw).split()
    if not words or any(
            not re.fullmatch(r"[0-9a-fA-F]{1,%d}" % (word_bits // 4), word)
            for word in words):
        raise ValueError("key_bitmap")
    return sum(int(word, 16) << (word_bits * index)
               for index, word in enumerate(reversed(words)))


def discover_key_events(text, codes, *, word_bits=64, exclude=None,
                        known_names=None):
    """Match input blocks by KEY capability, or by known name if no bitmap."""
    excluded = (EXCLUDED_KEY_NAMES if exclude is None else tuple(exclude))
    names = KEY_NAMES if known_names is None else frozenset(known_names)
    result = []
    for block in re.split(r"\n\s*\n|(?=^I: )", text or "", flags=re.M):
        name = re.search(r'^N: Name="([^"]*)"$', block, re.M)
        handlers = re.search(r"^H: Handlers=([^\n]*)", block, re.M)
        capability = re.search(r"^B: KEY=([^\n]*)", block, re.M)
        if not name or not handlers:
            continue
        lowered = name[1].lower()
        if any(token in lowered for token in excluded):
            continue
        if capability:
            try:
                mask = key_bitmap(capability[1], word_bits)
            except ValueError:
                continue
            matches = any(mask & (1 << int(code)) for code in codes)
        else:
            matches = name[1] in names
        if not matches:
            continue
        for event in re.findall(r"\bevent\d+\b", handlers[1]):
            path = "/dev/input/" + event
            if path not in {row["event"] for row in result}:
                result.append({"event": path, "name": name[1]})
    return result
