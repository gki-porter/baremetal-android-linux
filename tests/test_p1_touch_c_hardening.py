"""P1 regressions: touch bridge C indentation, init checks and write loop."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
VTS_SOURCE = ROOT / "bridges" / "touch" / "vts_thp_uinput.c"
NVT_SOURCE = ROOT / "bridges" / "touch" / "nvt_diff_uinput.c"


class TouchBridgeHardeningTest(unittest.TestCase):
    def test_no_combined_misleading_indentation_lines(self):
        for path in (VTS_SOURCE, NVT_SOURCE):
            with self.subTest(source=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("; if (", text)
                self.assertIsNone(re.search(r"if\s*\([^\n]*\)[^\n{;]*;[ \t]+if",
                                            text))
                self.assertIn('__asm__ volatile("svc #0"', text)

    def test_axis_initialization_return_values_are_checked(self):
        vts = VTS_SOURCE.read_text(encoding="utf-8")
        self.assertIn("sys_ioctl(ufd, UI_SET_EVBIT, EV_SYN) < 0", vts)
        self.assertIn("setup_abs(ufd, ABS_MT_POSITION_Y", vts)
        self.assertIn("ERR uinput set_bits", vts)
        self.assertIn("ERR uinput setup_abs", vts)
        nvt = NVT_SOURCE.read_text(encoding="utf-8")
        self.assertIn("sys_ioctl(ufd, UI_SET_EVBIT, EV_SYN) < 0", nvt)
        self.assertIn("setup_abs(ufd, ABS_MT_POSITION_Y", nvt)
        self.assertIn("NVT_DIFF_UINPUT_ERR setup_abs", nvt)

    def test_event_write_handles_short_writes_errors_and_logs(self):
        for path in (VTS_SOURCE, NVT_SOURCE):
            with self.subTest(source=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIn("static int write_all(", text)
                self.assertIn("while (done < len)", text)
                self.assertIn("if (n < 0)", text)
                self.assertIn("if (n == 0)", text)
                self.assertIn("emit_error_budget", text)
                self.assertIn("uinput_write", text)
                self.assertNotIn("sys_write(fd, &ev, sizeof(ev));", text)
                self.assertIn("int rc = write_all(fd, &ev, sizeof(ev));", text)

    def test_cross_compiler_reports_no_warnings_when_available(self):
        compiler = shutil.which("aarch64-linux-gnu-gcc")
        if not compiler:
            return
        for path in (VTS_SOURCE, NVT_SOURCE):
            with self.subTest(source=path.name):
                done = subprocess.run(
                    [compiler, "-nostdlib", "-static", "-O2", "-Wall",
                     "-Wextra", "-Wmisleading-indentation", "-Werror",
                     "-fsyntax-only", str(path)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8", errors="replace",
                    timeout=60, check=False)
                self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
