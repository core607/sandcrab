import errno
import stat
import sys
import unittest
from unittest.mock import patch

import check_kvm


@unittest.skipUnless(sys.platform == "linux", "Linux KVM interface")
class KvmTest(unittest.TestCase):
    def test_missing_or_denied(self):
        for code, expected in ((errno.ENOENT, "device absent"), (errno.EACCES, "access denied")):
            with self.subTest(code=code), patch("os.open", side_effect=OSError(code, "")):
                self.assertEqual(check_kvm.check(), expected)

    def test_device_and_api(self):
        for mode, result, expected in (
            (stat.S_IFREG, 12, "unexpected device type"),
            (stat.S_IFCHR, 11, "unsupported KVM API"),
            (stat.S_IFCHR, OSError(errno.ENOTTY, ""), "device or API unavailable"),
            (stat.S_IFCHR, 12, None),
        ):
            with (
                self.subTest(mode=mode, result=result),
                patch("os.open", return_value=88),
                patch("os.fstat") as fs,
                patch("os.close") as close,
                patch("fcntl.ioctl") as ioctl,
            ):
                fs.return_value.st_mode = mode
                ioctl.side_effect = [result]
                self.assertEqual(check_kvm.check(), expected)
                close.assert_called_once_with(88)
                if stat.S_ISCHR(mode):
                    ioctl.assert_called_once_with(88, 0xAE00)
                else:
                    ioctl.assert_not_called()
