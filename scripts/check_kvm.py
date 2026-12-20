"""Check KVM access as the intended VM operator, without starting a guest."""

import errno
import os
import stat
import sys


def check():
    if sys.platform != "linux":
        return "unsupported operating system"
    import fcntl

    try:
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            if not stat.S_ISCHR(os.fstat(fd).st_mode):
                return "unexpected device type"
            # KVM_GET_API_VERSION = _IO(KVMIO, 0x00) on x86_64 and aarch64.
            version = fcntl.ioctl(fd, 0xAE00)
            if version != 12:
                return "unsupported KVM API"
        finally:
            os.close(fd)
    except OSError as exc:
        return {
            errno.ENOENT: "device absent",
            errno.EPERM: "access denied",
            errno.EACCES: "access denied",
        }.get(exc.errno, "device or API unavailable")
    return None


if __name__ == "__main__":
    failure = check()
    if failure:
        sys.exit("KVM prerequisite failed: " + failure)
    print("KVM API 12 accessible. No VM was started.")
