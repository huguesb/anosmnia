"""A switchable plug for "tools/test-storage power", used through two commands."""
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

LIMIT = 30  # seconds for a command
OFF_FOR = 1, 5  # seconds without power; the router is dark within a second
QUIET = 1  # seconds without a sign of life that mean no power
LATE = 5  # seconds after the command when it must be quiet at last
STARTS_WITHIN = 20
TRIES, PAUSE = 5, 1
ENDINGS = signal.SIGINT, signal.SIGTERM, signal.SIGHUP


class PlugFailed(Exception):
    pass


class Plug:
    def __init__(self, off, on):
        self.commands = {"off": off, "on": on}
        self.switching = None  # the thread that runs the command for "off"
        self.may_be_off = False
        self.off_since = None  # when that command had ended
        self.problem = None

    def command(self, which):
        """Runs in a session of its own, so that Ctrl-C does not end it halfway."""
        # A file, as a pipe would stay open as long as anything that it has started.
        with tempfile.TemporaryFile() as out:
            running = subprocess.Popen(["sh", "-c", self.commands[which]], stdin=subprocess.DEVNULL, stdout=out,
                                       stderr=out, start_new_session=True)
            try:
                code = running.wait(LIMIT)
            except subprocess.TimeoutExpired:
                raise PlugFailed(f"the command to switch {which} did not end within {LIMIT} s") from None
            finally:
                if running.returncode is None:
                    os.killpg(running.pid, signal.SIGKILL)
                    running.wait()
            out.seek(0)
            if code:
                raise PlugFailed(f"the command to switch {which} failed: {out.read().decode(errors='replace').strip()[-500:]}")

    def switch_off(self):
        """Returns at once: the router goes on working until the power is gone."""
        def work():
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)  # which the command inherits
            try:
                self.command("off")
            except PlugFailed as e:
                self.problem = e
            self.off_since = time.monotonic()

        self.may_be_off, self.off_since, self.problem = True, None, None
        self.switching = threading.Thread(target=work)
        # Nothing may come between here, or `wait` would not know whether it runs.
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, ENDINGS)
        try:
            self.switching.start()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def is_off(self, last_sign):
        """Whether the power is gone, as far as the router shows: `last_sign` is when it
        last printed something or answered."""
        if self.off_since is None:
            return False
        if self.problem:
            raise self.problem
        now = time.monotonic()
        if now - max(last_sign, self.off_since - QUIET) >= QUIET:
            return True
        if now - self.off_since > LATE:
            raise PlugFailed("the command to switch off has worked, but the router still runs")
        return False

    def wait(self):
        """Until the command to switch off has ended."""
        if self.switching:
            self.switching.join()
            self.switching = None

    def switch_on(self):
        self.wait()  # else it could be switched off after this
        for n in range(TRIES):
            try:
                self.command("on")
                break
            except PlugFailed as e:
                problem = e
                time.sleep(PAUSE * min(n, 1))
        else:
            raise problem
        self.may_be_off = False

    def catch_endings(self):
        """The first Ctrl-C, or the like, ends the test. More of them must not get in the
        way of switching on again."""
        def end(number, _):
            for s in ENDINGS:
                signal.signal(s, signal.SIG_IGN)
            if number == signal.SIGINT:
                raise KeyboardInterrupt
            sys.exit(1)

        for s in ENDINGS:
            signal.signal(s, end)

    def leave_on(self):
        """At the end, whatever has happened."""
        for s in ENDINGS:
            signal.signal(s, signal.SIG_IGN)
        try:
            self.switch_on()
            print("the plug is switched on", flush=True)
        except PlugFailed as e:
            print(f"\nTHE PLUG MAY STILL BE OFF: {e}\nSwitch it on with: {self.commands['on']}", flush=True)
