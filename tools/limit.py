"""Keep the tests from taking all memory of the machine: that ends the whole
session, not only the test."""
import os
import signal
import subprocess
import sys

LIMIT = "24G"
UNIT = "omnia-test-"


def memory():
    """Run this program again with a limit on its memory and that of everything
    it starts, unless there is one already. Returns only in that second run."""
    with open("/proc/self/cgroup") as f:
        if f"/{UNIT}" in f.read():
            return
    scope = ["systemd-run", "--user", "--scope", "-q", "-p", f"MemoryMax={LIMIT}", "-p", "MemorySwapMax=0"]
    try:
        works = subprocess.run([*scope, "true"], capture_output=True).returncode == 0
    except FileNotFoundError:
        works = False
    if not works:
        print("systemd-run does not work here, so nothing limits the memory of the tests", file=sys.stderr)
        return
    unit = f"{UNIT}{os.getpid()}.scope"
    # Interrupts from the keyboard reach the tests directly; they clean up.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    tests = subprocess.Popen([*scope, f"--unit={unit}", sys.executable, *sys.argv],
                             preexec_fn=lambda: signal.signal(signal.SIGINT, signal.default_int_handler))
    signal.signal(signal.SIGTERM, lambda *_: tests.terminate())
    code = tests.wait()
    result = subprocess.run(["systemctl", "--user", "show", "-P", "Result", unit], capture_output=True, text=True)
    if result.stdout.strip() == "oom-kill":
        subprocess.run(["systemctl", "--user", "reset-failed", unit], capture_output=True)
        print(f"KILLED: {os.path.basename(sys.argv[0])} and what it started needed more than {LIMIT} of memory",
              file=sys.stderr)
        code = 1
    sys.exit(code if code >= 0 else 128 - code)
