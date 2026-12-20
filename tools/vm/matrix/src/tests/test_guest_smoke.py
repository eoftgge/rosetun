"""Linux shell checks are explicitly UNRUN on other hosts."""
import os
import subprocess
import unittest

from tools.vm.matrix import VM_ROOT


@unittest.skipUnless(os.name == 'posix', 'UNRUN: requires Linux bash/coreutils')
class GuestSmokeTests(unittest.TestCase):
    def test_verified_package_and_rejections_with_fake_systemd(self) -> None:
        script = VM_ROOT / 'linux/tests/selftest-smoke.sh'
        subprocess.run(['/bin/bash', str(script)], check=True, timeout=15)
