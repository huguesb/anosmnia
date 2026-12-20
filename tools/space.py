"""Room for builds: how much there is, and making some."""
import ctypes
import fcntl
import glob
import os
import shutil
import subprocess


class Quota(ctypes.Structure):
    """What Linux calls if_dqblk. Limits are in units of 1024 bytes, 0 if there is none."""
    _fields_ = [(n, ctypes.c_uint64) for n in ("hard", "soft", "used", "files_hard", "files_soft", "files", "time", "files_time")] \
        + [("valid", ctypes.c_uint32)]


def free(folder):
    """Bytes that we can still write there. A quota counts too, which "df" does not show.
    systemd sets one for /tmp."""
    room = shutil.disk_usage(folder).free
    quota, get, call = Quota(), 0x800007 << 8, 443  # Q_GETQUOTA for a user, quotactl_fd
    place = os.open(folder, os.O_RDONLY)
    try:
        failed = ctypes.CDLL(None).syscall(call, place, get, os.getuid(), ctypes.byref(quota))
    finally:
        os.close(place)
    limit = min((l for l in (quota.hard, quota.soft) if l), default=0)
    # It fails where there are no quotas.
    return room if failed or not limit else max(0, min(room, limit * 1024 - quota.used))


def size(folder):
    """Bytes on the disk, 0 if there is no such folder. Takes some 20 ms for 20,000 files."""
    done = subprocess.run(["du", "-s", "--block-size=1", f"{folder}/"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return int(done.stdout.split()[0]) if done.stdout else 0


def user(root, folder):
    """A program that runs from the folder, or a test of this checkout that starts such programs."""
    tests = {f"{root}/tools/{name}" for name in ("check", "test-loader", "test-storage")}
    mine, pid = set(), os.getpid()
    while pid > 1:
        mine.add(pid)
        with open(f"/proc/{pid}/stat") as f:
            pid = int(f.read().rpartition(")")[2].split()[1])
    for p in glob.glob("/proc/[0-9]*"):
        try:
            with open(f"{p}/cmdline") as f:
                words = f.read().split("\0")
            place = os.readlink(f"{p}/cwd")
            program = os.readlink(f"{p}/exe")
        except OSError:
            continue  # it has ended, or belongs to somebody else
        scripts = {os.path.normpath(os.path.join(place, w)) for w in words[:3]}
        if int(p[6:]) not in mine and (program.startswith(f"{folder}/") or scripts & tests):
            return " ".join(words[:3]).strip()
    return None


def clear(root, folder):
    """Empty a folder that cargo builds in. Returns why not, if somebody uses it."""
    folder = os.path.realpath(folder)
    locks = []
    try:
        for path in glob.glob(f"{folder}/.cargo*lock"):
            locks.append(open(path))
            fcntl.flock(locks[-1], fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Whoever starts from now on builds first, and waits for the locks.
        if name := user(root, folder):
            return f"{name} may use it"
        for entry in list(os.scandir(folder)):
            # Someone may wait for a lock, so those files stay.
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)
            elif not entry.name.startswith(".cargo"):
                os.unlink(entry.path)
    except BlockingIOError:
        return "a build uses it"
    finally:
        for lock in locks:
            lock.close()
    return None
