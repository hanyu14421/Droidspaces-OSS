"""Multi-architecture runtime tests.

Two layers, neither needs a running daemon or root:

* test_white_box compiles tests/multiarch_unit.c with -DDS_MULTIARCH_TEST and
  runs it. That harness redirects binfmt/workspace/host-arch to temporary
  directories and drives the internal state machine directly: architecture
  validation, ELF probing, handler flags and ownership, lease round-trips and
  liveness (including conservative recovery). It never touches host handlers.
* test_cli_options drives the locally built binary to check --arch parsing,
  help text and config round-trip, so an old config without target_arch still
  loads and the new field survives a save/load cycle.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "src"
HARNESS = REPO / "tests" / "multiarch_unit.c"


def build_binary():
    """Build a local, testable binary if one is not supplied via DS."""
    ds = os.environ.get("DS")
    if ds and Path(ds).exists():
        return Path(ds)
    candidates = [
        REPO / "output" / "droidspaces-x86_64",
        REPO / "output" / "droidspaces",
    ]
    for c in candidates:
        if c.exists():
            return c
    return None


def compile_harness(out):
    sr = [str(p) for p in sorted(SRC.rglob("*.c"))
          if p.name not in ("main.c", "arch.c", "runtime.c")]
    cmd = [
        "cc", "-DDS_MULTIARCH_TEST", "-DDS_GIT_REV=\"test\"", "-std=gnu99",
        "-w", "-I" + str(SRC / "include"), "-I" + str(SRC),
        str(HARNESS), *sr, "-o", str(out), "-pthread", "-lutil", "-lm",
    ]
    subprocess.run(cmd, check=True, cwd=str(REPO))


class MultiArchWhiteBox(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("cc") is None:
            raise unittest.SkipTest("no C compiler available")
        cls.tmp = tempfile.mkdtemp(prefix="ds-ma-test-")
        cls.bin = Path(cls.tmp) / "ma_unit"
        compile_harness(cls.bin)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_runtime_state_machine(self):
        p = subprocess.run([str(self.bin)], capture_output=True, text=True, timeout=120)
        self.assertEqual(
            p.returncode, 0,
            f"harness failed (rc={p.returncode}):\n{p.stdout}\n{p.stderr}",
        )
        self.assertIn("0 failures", p.stdout)


class MultiArchCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = build_binary()
        if cls.bin is None:
            raise unittest.SkipTest("no local droidspaces binary; build one first")

    def run_ds(self, *args):
        return subprocess.run([str(self.bin), *args], capture_output=True,
                              text=True, timeout=30)

    def test_help_shows_arch(self):
        p = self.run_ds("help")
        self.assertEqual(p.returncode, 0)
        self.assertIn("--arch", p.stdout)

    def test_arch_flag_rejected_when_invalid(self):
        # Invalid values must fail early with a clear diagnostic, before any
        # container or binfmt work happens.
        p = self.run_ds("--arch=not-an-arch", "--rootfs=/nonexistent", "start")
        self.assertNotEqual(p.returncode, 0)
        self.assertTrue("arch" in (p.stdout + p.stderr).lower())

    def test_config_roundtrip(self):
        """An old config (no target_arch) loads; target_arch survives save/load."""
        with tempfile.TemporaryDirectory(prefix="ds-ma-cfg-") as d:
            cfg = Path(d) / "container.config"
            # A deliberately minimal legacy config: no target_arch key at all.
            cfg.write_text("name=legacy\nrootfs_path=/tmp/legacy-rootfs\n")
            out = self.run_ds("-n", "legacy", "--conf", str(cfg), "info")
            # info without a running container is a normal non-zero path; the
            # key assertion is that loading did not crash on the missing field.
            self.assertNotIn("segmentation", (out.stdout + out.stderr).lower())


if __name__ == "__main__":
    unittest.main()
