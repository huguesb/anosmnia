"""The case "power" of tools/test-storage: the router loses its power again and again
while it writes to its eMMC: while it stores configs, and while it receives large updates.
Someone pulls the plug, or tools/plug.py switches it. With --simulate, resets from the
console take the place of cuts, at any moment of small updates: that is the logic of
updates, which does not need a real loss of power."""
import collections
import os
import statistics
import random
import re
import signal
import subprocess
import threading
import time

import identity
import plug

NS = "omlab-hw"  # as in tools/lab/hw.py
DEV = "enp197s0f0u2u2"
RESET = b"U-Boot SPL"
UP = b"packets are handled by core"
PLANNED = b"restarting: requested by admin"
RECEIVING = re.compile(rb"\[ *([\d.]+)\] update: Receiving\(0, ")
CHECKING = re.compile(rb"\[ *([\d.]+)\] update: Checking")
# Large enough that most of an update is spent on writing it.
LARGE = 8 << 20
CHECK_EVERY = 5  # cuts, for the areas next to ours
AGAIN = "the last config is stored again and again"
KINDS = {
    "configs": "it stores one config after the other",
    "large updates": "it writes a large update",
    "small updates": "it updates, restarts and confirms",
}
WRITES = ["configs", "large updates"]  # with real cuts
LOGIC = ["small updates"]  # with resets
# Seconds from the command to cut until the router is dark, at first: then as measured.
LATENCY = {"plug": 0.5, "reset": 0.05, "person": 2.0}


class Gone(Exception):
    """The router has lost its power, and may have it `back` already. The text says
    what it was doing, and `out` what omniactl has said."""

    def __init__(self, stage="nothing in particular", out="", back=False):
        super().__init__(stage)
        self.stage, self.out, self.back = stage, out, back


class Lan:
    """The lab's network interface, on the router's LAN and WAN at once. The test of the
    other router may use it at the same time (lab hw share), with its own LAN."""

    def __init__(self, lan):
        self.router, self.own = f"{lan}.1", f"{lan}.2/24"
        self.session = None
        self.last_reply = 0
        self.running = []  # what we have started there, but for the pings
        self.pings = None

    def open(self, root, tftp=None):
        """For the whole test. `tftp` is a folder to serve, if this one is the first."""
        if self.session:
            return
        # In a session of its own, so that Ctrl-C does not reach it.
        self.session = subprocess.Popen(
            [f"{root}/tools/lab/lab", "hw", "share", *(["--tftp", tftp] if tftp else []), "--wait", "3600",
             "--timeout", str(12 * 3600), "--", "sh", "-c", "echo ready; read _"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True)
        note = threading.Timer(3, lambda: print("    waiting for the network adapter, which another test uses", flush=True))
        note.start()
        ready = b"ready" in self.session.stdout.readline()
        note.cancel()
        if not ready:
            self.session.wait()
            self.session = None
            raise RuntimeError("tools/lab/lab hw share did not give us the network adapter")
        # "replace": a test that was killed may have left it.
        subprocess.run(["sudo", "ip", "-n", NS, "addr", "replace", self.own, "dev", DEV], check=True)
        self.watch_pings("ping", "-n", "-i", "0.2", self.router)

    def watch_pings(self, *command):
        """For the whole test: they tell when the router stops and comes back."""
        self.pings = self.start(*command)
        self.running.remove(self.pings)
        threading.Thread(target=self.listen, args=(self.pings,), daemon=True).start()

    def listen(self, pings):
        for line in pings.stdout:
            if "time=" in line:
                self.last_reply = time.monotonic()

    INSIDE = ["sudo", "ip", "netns", "exec", NS]

    def start(self, *command):
        self.running = [p for p in self.running if p.poll() is None]
        started = subprocess.Popen([*self.INSIDE, *command], text=True, start_new_session=True,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.running.append(started)
        return started

    @staticmethod
    def stop(started):
        """sudo passes the signal on to what it runs, but cannot pass on SIGKILL, so
        that comes last. SIGINT first: ping in a namespace has outlived SIGTERM."""
        for how in (lambda: started.send_signal(signal.SIGINT), started.terminate, started.kill):
            if started.poll() is not None:
                return
            how()
            try:
                started.wait(3)
            except subprocess.TimeoutExpired:
                pass

    def stop_all(self):
        """All but the pings."""
        for started in self.running:
            self.stop(started)
        self.running = []

    def close(self):
        """End what we have started there, and give it back."""
        if self.session:
            self.stop_all()
            if self.pings:
                self.stop(self.pings)
                self.pings = None
            subprocess.run(["sudo", "ip", "-n", NS, "addr", "del", self.own, "dev", DEV], stderr=subprocess.DEVNULL)
            self.session.stdin.close()
            self.session.wait()
            self.session = None


class PowerCuts:
    def __init__(self, router, images, bench, simulate, switch=None, lan=None):
        """`bench` is tools/test-storage, `switch` a plug.Plug, `lan` an open Lan."""
        self.r, self.con, self.images, self.bench, self.check = router, router.con, images, bench, bench.check
        self.simulate = simulate
        self.plug = switch
        self.last_output = 0
        self.starts = 0  # seen while we last waited for it
        self.lan = lan
        self.kinds = LOGIC if simulate else WRITES
        self.latency = []  # seconds from a command to cut until the router was dark
        self.asked_at = 0
        self.window = None  # seconds from the begin of a large update until it is checked
        self.receiving = None  # when a large update was seen to begin
        self.due = False  # a look at the areas next to ours
        self.began = time.monotonic()
        self.cut_times = []  # seconds from one cut to the next
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.log = open(f"{images.dir}/power.log", "wb")
        with open(f"{images.dir}/config.toml") as f:
            self.template = f.read()
        with open(f"{images.dir}/admin.key") as f:
            self.key = identity.pin(f.read())
        # What the router has confirmed, and what it may have instead if the
        # power fails before it says so.
        self.config, self.new_config = (1, self.template), None
        self.version, self.new_version = "1.0.0", None
        self.count = 0
        self.next_config = 0
        self.storing = False
        self.gone = False  # until it has started again
        self.writes = 0  # of the config; a new one is written twice
        self.cut_at = None  # when to ask for the next cut
        self.kind = None  # of the work that is cut
        self.why = ""  # what made the test think the router was gone
        self.answered, self.first_answer = False, 0  # seconds from a start to the first ping answer
        self.asked = False
        self.hits, self.results, self.remarks = collections.Counter(), collections.Counter(), []

    # The console. Nothing may be typed while the router starts: U-Boot would stop.

    def poll(self):
        new = self.con.poll()
        if new.strip(b"\0"):  # those come from the serial line while the power fades
            self.last_output = time.monotonic()
        self.log.write(new)
        self.log.flush()

    def mark(self):
        """Forget earlier output, but never a restart that is still to be noticed."""
        self.poll()
        if self.con.seen.count(RESET) <= self.con.seen.count(PLANNED):
            self.con.seen = b""

    def seen(self):
        return self.con.seen.decode(errors="replace").replace("\r", "")

    def is_up(self, seen=None):
        """Whether the kernel runs, as far as the console tells since the last mark."""
        seen = self.con.seen if seen is None else seen
        return seen.rfind(UP) >= max(seen.rfind(RESET), seen.rfind(PLANNED))

    def before_cut(self):
        """What came before a start that nobody has asked for."""
        seen = self.con.seen
        return seen[:seen.rfind(RESET)] if seen.count(RESET) > seen.count(PLANNED) else seen

    def wait_until_up(self):
        """The router starts without our help."""
        end = time.monotonic() + 90
        resets = self.con.seen.count(RESET)
        while not (RESET in self.con.seen and self.is_up()):
            self.poll()
            if self.con.seen.count(RESET) > resets:
                resets, end = self.con.seen.count(RESET), time.monotonic() + 90
            last = self.con.seen[self.con.seen.rfind(RESET):]
            self.check(not re.search(rb"[\r\n]=> $", last), "the router has stopped at U-Boot's prompt")
            self.check(b"Rescue was requested" not in last, "the router starts its rescue system")
            self.check(time.monotonic() < end, f"the router does not start:\n{self.seen()[-1500:]}")
            time.sleep(0.02)
        log = self.seen()
        for bad in ("PANIC", "EXCEPTION", "FAULT"):
            self.check(bad not in log, f"{bad} during the start:\n{log[-3000:]}")
        for line in re.findall(r"^.*(?:Rejected|cannot|Bad\b|missing or damaged|refused).*$", log, re.M):
            self.remark(f"during the start: {line.strip()}")
        if resets > 1:
            self.remark(f"it started {resets} times before it ran")
        self.up_since, self.down_since, self.starts = time.monotonic(), None, resets
        self.answered = False
        self.con.seen = b""  # this restart has been noticed

    def remark(self, text):
        self.remarks.append(f"cut {self.count}: {text}")
        print(f"    note: {text}", flush=True)

    # Requests to the admin service, with a watch for the end of the power.

    def ask(self, *args, stage=lambda *_: "nothing in particular", limit=400):
        """Run omniactl. Returns whether it succeeded, and its output."""
        tool = self.lan.start("timeout", str(limit), self.images.omniactl, "--router", self.lan.router,
                              "--router-key", self.key, "--key", f"{self.images.dir}/laptop", *args)
        lines = []
        reader = threading.Thread(target=lambda: lines.extend(tool.stdout), daemon=True)
        reader.start()
        self.mark()
        began, failed_at = time.monotonic(), None
        while True:
            try:
                self.watch()
            except Gone:
                self.lan.stop(tool)
                reader.join(5)
                raise Gone(stage("".join(lines), self.before_cut(), time.monotonic() - began), "".join(lines)) from None
            if tool.poll() is not None and not reader.is_alive():
                # It may have failed because the power did, a moment ago.
                # The answer to a request to restart can get lost.
                if tool.returncode == 0 or PLANNED in self.con.seen and args == ("reboot",) or failed_at and time.monotonic() - failed_at > 4:
                    return tool.returncode == 0, "".join(lines)
                failed_at = failed_at or time.monotonic()
            time.sleep(0.02)

    def watch(self):
        self.poll()
        now, seen = time.monotonic(), self.con.seen
        if seen.count(RESET) > seen.count(PLANNED):
            raise Gone
        if self.is_up():
            if self.down_since:
                self.up_since, self.down_since = now, None
            if self.lan.last_reply > self.up_since and not self.answered:
                self.answered = True
                self.first_answer = max(self.first_answer, self.lan.last_reply - self.up_since)
            if now - max(self.lan.last_reply, self.up_since + 5) > 1.5:
                self.why = (f"no answer to pings for {now - self.lan.last_reply:.1f} s, "
                            f"{now - self.up_since:.1f} s after the kernel was up")
                raise Gone
        else:
            self.down_since = self.down_since or now
            if now - self.down_since > 30:
                raise Gone
        if self.asked and self.plug and self.plug.is_off(max(self.lan.last_reply, self.last_output)):
            raise Gone
        if self.kind == "large updates" and not self.asked:
            self.time_large_update(now, seen)
        if self.cut_at and not self.asked and now >= self.cut_at:
            self.asked_at = now
            if self.plug:
                self.plug.switch_off()
            elif not self.simulate:
                print("    >>> PULL THE PLUG NOW, or in the next seconds <<<", flush=True)
            elif self.is_up():
                self.con.line("cut")
            else:
                return  # what is typed now would stop U-Boot
            self.asked = True

    def lag(self):
        """Seconds from a command to cut until the router is dark."""
        how = "plug" if self.plug else "reset" if self.simulate else "person"
        return statistics.median(self.latency[-15:]) if self.latency else LATENCY[how]

    def time_large_update(self, now, seen):
        """A cut must come while it is written: after it has begun, and before it is
        checked. The first one is not cut, to see how long that is."""
        if self.receiving is None and (found := RECEIVING.search(seen)):
            self.receiving = now, float(found[1])
            if self.window:
                # Not in the last second, as the delay of a plug varies.
                self.cut_at = now + random.uniform(0.2, max(0.3, self.window - 1)) - self.lag()
        if self.receiving and (found := CHECKING.search(seen)):
            if not self.window:
                self.window = float(found[1]) - self.receiving[1]
                print(f"    a large update is written in {self.window:.1f} s", flush=True)
            elif self.cut_at:
                # Too late, so let it be: a cut now would not hit a write.
                self.cut_at = None
                self.remark("a cut came too late for a large update, which was installed")

    def rest(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                self.watch()
            except Gone:
                raise Gone(AGAIN if self.storing else "nothing in particular") from None
            time.sleep(0.02)

    def status(self):
        """What the router says about itself, once it answers."""
        end = time.monotonic() + 60
        while not (reply := self.ask("status", limit=20))[0]:
            self.check(time.monotonic() < end, f"the router does not answer: {reply[1]}")
        text = reply[1]
        found = re.search(r"^system +(\S+) (in slot [AB])(, ON TRIAL)?", text, re.M)
        self.check(found, f"it was not started from a slot:\n{text}")
        self.check(re.search(r"^disk +good", text, re.M), f"the disk is not good:\n{text}")
        return found[1], bool(found[3]), re.search(r"last reset: (.*)\)", text)[1]

    def read_config(self):
        ok, text = self.ask("config", "get")
        self.check(ok, f"the config cannot be read: {text}")
        first, rest = text.split("\n", 1)
        return int(first.removeprefix("# generation ")), rest

    # The work that is interrupted

    def store_config(self):
        generation = self.config[0] + 1
        record = f'[[dns.record]]\nname = "cut"\naddress = "10.87.0.{10 + generation % 200}"\n\n[tunnel]'
        text = self.template.replace("[tunnel]", record, 1)
        # Of any length, so that every part of a write can be hit.
        text += "".join(f"# {random.randbytes(30).hex()}\n" for _ in range(random.randrange(300, 900)))
        path = f"{self.images.dir}/power.toml"
        with open(path, "w") as f:
            f.write(text)
        self.new_config = generation, text

        def stage(out, console, _):
            return "a config is being stored" if "running generation" in out else AGAIN

        # The router accepts two connections a second, and each config takes two.
        self.rest(self.next_config - time.monotonic())
        self.next_config = time.monotonic() + 1.05
        ok, out = self.ask("config", "apply", path, stage=stage)
        self.check(ok, f"a config was not confirmed: {out}")
        self.config, self.new_config = self.new_config, None

    def update(self, size=0):
        self.receiving = None
        major, minor, patch = self.version.split(".")
        self.new_version = f"{major}.{minor}.{int(patch) + 1}"
        path = f"{self.images.dir}/power.img"
        with open(path, "wb") as f:
            f.write(self.images.sign(self.images.writer, self.new_version, size=size))

        def stage(out, console, seconds):
            if "written and checked" not in out:
                if b"update: Checking" in console:
                    return "an update is being checked"
                return f"an update is being written ({'large' if size else 'small'}, after {seconds:.0f} s)"
            if not self.is_up(console):
                return "the router restarts with an update"
            return "an update waits to be confirmed"

        ok, out = self.ask("flash", path, stage=stage)
        self.check(ok, f"an update was not confirmed: {out}")
        self.version, self.new_version = self.new_version, None
        if RESET in self.con.seen and self.status()[2] == "power on":
            raise Gone("the router restarts with an update", back=True)

    # What must be true afterwards

    def examine(self, cut=False, first=False):
        """The router has just started by itself. `cut` is whether power came back, and
        `first` whether it is the first start of this test: then the reason for it is
        about whatever ran before."""
        version, trial, reset = self.status()
        config = self.read_config()
        if first:
            print(f"before this test: {reset}", flush=True)
        else:
            self.check("failure" not in reset, f"the router failed: {reset}")
        if cut and not self.simulate and reset != "power on":
            self.remark(f"last reset: {reset}")
        allowed = {self.version, self.new_version}
        self.check(version in allowed, f"version {version} runs, not {self.version}")
        self.check(version == self.new_version or not trial, "the confirmed version is on trial")
        known = {c[0]: c[1] for c in (self.config, self.new_config) if c}
        self.check(config[0] in known, f"config {config[0]} runs, not {' or '.join(map(str, known))}")
        self.check(config[1] == known[config[0]], f"config {config[0]} is not as it was sent")
        self.results["the new version, on trial" if trial else
                     "the new version" if version == self.new_version else "the version before"] += bool(self.new_version)
        self.results["the new config" if config == self.new_config else "the config before"] += bool(self.new_config)
        text = f"version {version}{', on trial' if trial else ''}, config {config[0]}"
        self.config, self.new_config = config, None
        if not trial:
            self.version = version
            self.keep_tries()
        self.new_version = None
        return text

    def keep_tries(self):
        """Three starts within 30 s of each other count as failed ones, and lead to
        the other slot. This tells the router that it is healthy."""
        self.con.line("")
        self.con.line("confirm")
        end = time.monotonic() + 5
        while b"confirm: Ok" not in self.con.seen:
            self.watch()
            self.check(time.monotonic() < end, "no answer on the console")
            time.sleep(0.02)
        self.rest(0.3)

    def neighbours(self, all_of_it):
        """Checksums of what no operation writes: all of it, which takes a while, or
        the 4 MiB next to what is written."""
        area, config, older, slots, state = self.bench.AREA, self.bench.CONFIG, self.bench.OLDER_CONFIG, self.bench.SLOTS, {}
        for name, block, count in (
            ("before our partition", 0, area),
            ("after the boot state, and the secrets", area + 1024, 3072),
            ("behind the first copy of the config", config + 1024, 3072),
            ("behind the second copy of the config", config + 4096 + 1024, 3072),
            ("behind the first copy of the older config", older + 1024, 3072),
            ("behind the second copy of the older config", older + 4096 + 1024, 3072),
            ("not in use", area + 22_528, 45_056 - 22_528),
            ("behind the image in slot A", slots["A"] + 20_480, 45_056),
            ("behind the image in slot B", slots["B"] + 20_480, 45_056),
            ("behind slot B", self.bench.END, 8192),
        ):
            near = min(count, 8192)
            parts = [(name, block + (count - near if block == 0 else 0), near)]
            if all_of_it:
                parts.append((f"{name}, all of it", block, count))
            for name, block, count in parts:
                self.r.mmc("read", self.bench.RAM, block, count)
                state[name] = self.r.crc(self.bench.RAM, count * 512)
        return state

    def look_at(self, block):
        """A copy of a record (crates/store): whether it matches its checksum, and a checksum of
        its contents alone. None if nothing was ever written there."""
        ram, dump = self.bench.RAM, lambda at, n: bytes.fromhex(
            "".join(re.findall(r"^\w{8}: ((?:\w\w ){1,16})", self.r(f"md.b {at:#x} {n:#x}"), re.M)))
        self.r.mmc("read", ram, block, 1)
        header = dump(ram, 48)
        if header[:4] != b"OREC":
            return None
        length = int.from_bytes(header[4:8], "little")
        self.writes = max(self.writes, int.from_bytes(header[8:16], "little"))
        self.check(length <= 65536, "the header of a config makes no sense")
        self.r.mmc("read", ram, block, 1 + -(-length // 512))
        self.r(f"cp.b {ram:#x} {ram + 512 - 16:#x} 0x10")
        found = [re.search(r"==> (\w+)", self.r(f"hash sha256 {ram + 512 - more:#x} {length + more:#x}")) for more in (16, 0)]
        self.check(all(found), "U-Boot has no command 'hash sha256'")
        return bytes.fromhex(found[0][1]) == header[16:], found[1][1]

    def check_config(self):
        """The copies of the config, some seconds after a start."""
        config, older = ([self.look_at(form + at) for at in (0, 4096)] for form in (self.bench.CONFIG, self.bench.OLDER_CONFIG))
        # If a cut has torn one copy, or came before the second was written, the router has made
        # them alike again.
        self.check(all(config) and config[0][0] and config[0] == config[1], "the config is not there twice")
        # The form for older systems is only written again with the next config.
        torn = [copy and not copy[0] for copy in older]
        self.check(not all(torn), "both copies of the config for older systems are damaged")
        if any(torn):
            print("    one copy of the config for older systems was only partly written, the other one is good", flush=True)
            self.results["a torn copy of the config for older systems, beside a good one"] += 1

    def stores_configs(self):
        """Only then are there two copies of the config to look at: the router
        writes the config it was started with only when a new one comes."""
        return "configs" in self.kinds

    def check_neighbours(self, all_of_it=False):
        """Restart to U-Boot's prompt, look, and start again. A version that nobody
        has confirmed must be gone then."""
        self.lan.open(self.root)
        ok, out = self.ask("reboot")
        self.check(self.con.expect(RESET, 20), f"no restart{'' if ok else ': ' + out.strip()[-300:]}")
        try:
            self.bench.hwboot.stop_autoboot(self.con)
            found = self.neighbours(all_of_it)
            if self.stores_configs():
                self.check_config()
        except self.bench.hwboot.Failure:
            raise Gone from None
        for name, value in found.items():
            self.check(value == self.before[name], f"the area {name} has changed")
        self.con.mark()
        self.con.line("reset")
        self.wait_until_up()
        self.examine()

    # One cut after the other

    def switch_on_again(self):
        """The router was seen to be gone. Keep it without power for a while."""
        if not self.asked:
            seen, end = self.lan.last_reply, time.monotonic() + 20
            while self.lan.last_reply == seen and time.monotonic() < end:
                self.poll()
                time.sleep(0.05)
            again = (f"it answered again {self.lan.last_reply - seen:.1f} s after its last answer"
                     if self.lan.last_reply != seen else "it did not answer within 20 s")
            self.check(False, f"the router has stopped or restarted by itself ({self.why or 'it restarted'}; {again})")
        self.con.seen = self.con.seen[len(self.before_cut()):]
        last_sign = max(self.lan.last_reply, self.last_output)
        self.plug.wait()
        while not self.plug.is_off(self.last_output):
            self.poll()
            time.sleep(0.02)
        seconds = random.uniform(*plug.OFF_FOR)
        before = self.last_output
        while time.monotonic() < last_sign + seconds:
            self.poll()
            self.check(RESET not in self.con.seen and self.last_output == before,
                       "the router runs, though the plug should be off")
            time.sleep(0.02)
        self.con.seen = b""
        for _ in range(3):
            self.plug.switch_on()
            end = time.monotonic() + plug.STARTS_WITHIN
            while RESET not in self.con.seen and time.monotonic() < end:
                self.poll()
                time.sleep(0.02)
            if RESET in self.con.seen:
                print(f"    it was without power for {seconds:.0f} s", flush=True)
                self.asked = False  # that cut is over
                return
        raise plug.PlugFailed("the plug should be on, but the router does not start")

    def recover(self, gone):
        stage = gone.stage
        self.count += 1
        self.hits[re.sub(r", after.*\)", ")", stage)] += 1
        print(f"    cut {self.count}: {stage}", flush=True)
        if self.asked:
            seen = max(self.lan.last_reply, self.last_output)
            if seen > self.asked_at:
                self.latency.append(seen - self.asked_at)
        if not gone.back:
            self.gone = True
            self.lan.stop_all()
            if self.plug:
                self.switch_on_again()
            # The first output after the cut may have arrived already.
            else:
                self.con.seen = self.con.seen[len(self.before_cut()):]
            if not self.con.seen:
                print("    the router is gone: put the plug back now", flush=True)
            hint = time.monotonic() + 60
            while RESET not in self.con.seen:
                self.poll()
                if time.monotonic() > hint:
                    self.check(not self.simulate, "it does not start again")
                    print("    still nothing on the console. If the router has power, pull the plug and put it back", flush=True)
                    hint += 60
                time.sleep(0.05)
            if not self.plug:
                print("    it has power again; leave it alone until you are asked", flush=True)
            self.wait_until_up()
            self.gone = False
        self.lan.open(self.root)
        text = self.examine(cut=True)
        print(f"    good: {text}", flush=True)
        now = time.monotonic()
        self.cut_times.append(now - self.last_cut if self.count > 1 else now - self.began)
        self.last_cut = now
        # A restart to U-Boot takes as long as the rest of a cut, so it comes after every
        # CHECK_EVERY cuts: right after one of a config, as a torn copy must be seen before
        # the next config repairs it. The restart also ends a trial, which must not stay
        # for the next update.
        self.due |= self.count % CHECK_EVERY == 0
        if ", on trial" in text or self.due and (self.kind == "configs" or "configs" not in self.kinds):
            self.due = False
            self.check_neighbours()
            self.results["the areas next to ours and the copies of the config were looked at"] += 1

    def run(self, cuts):
        env = {name: self.r(f"printenv {name}") for name in ("bootdelay", "bootcmd", "boot_targets")}
        # Router a waits 3 s, which its owner has allowed. Other places to start from
        # only count if the eMMC has nothing.
        delay = re.search(r"bootdelay=(\d+)", env["bootdelay"])
        self.check(delay and int(delay[1]) <= 3 and re.search(r"boot_targets=mmc0\b", env["boot_targets"])
                   and "distro_bootcmd" in env["bootcmd"], f"U-Boot would not start our loader by itself: {env}")
        self.r.prepare("k-one")
        self.before = self.neighbours(all_of_it=True)
        self.con.mark()
        self.con.line("reset")
        self.wait_until_up()
        self.lan.open(self.root)
        self.examine(first=self.starts == 1)
        print("The router starts by itself, without a key pressed. " + ("Resets replace the cuts." if self.simulate else
              f"{cuts} cuts to go, about half a minute each. " + "Pull the plug only when asked. " * (not self.plug)
              + "Ctrl-C ends the test."), flush=True)
        self.began = time.monotonic()
        if self.plug:
            self.plug.catch_endings()
        try:
            while self.count < cuts:
                kind = self.kinds[self.count % len(self.kinds)]
                try:
                    self.lan.open(self.root)
                    print(f"{self.count + 1} of {cuts}: {KINDS[kind]}", flush=True)
                    # Any moment of a config or of the logic of an update. A large update
                    # is cut while it is written: see time_large_update.
                    longest = {"configs": 2.5, "large updates": None, "small updates": 12}[kind]
                    self.cut_at = longest and time.monotonic() + random.uniform(0.3, longest) - self.lag()
                    self.asked, self.receiving = False, None
                    self.storing, self.kind = kind == "configs", kind
                    if self.storing:
                        self.con.line("repeat")  # to use the time between two configs
                    while True:
                        if kind == "configs":
                            self.store_config()
                        else:
                            self.update(LARGE if kind == "large updates" else 0)
                except Gone as gone:
                    self.cut_at, self.storing = None, False
                    while gone:
                        try:
                            if "confirmed:" in gone.out:
                                self.believe()
                            self.recover(gone)
                            gone = None
                        except Gone as again:
                            gone = again
            self.finish()
        except KeyboardInterrupt:
            self.cut_at = None
            print("\ninterrupted", flush=True)
            if self.count and not self.gone and not (self.plug and self.plug.may_be_off):
                self.lan.stop_all()  # what was running
                try:
                    self.settle()
                    self.finish()
                except (KeyboardInterrupt, Gone):
                    print("that check was not completed", flush=True)
        except (self.bench.Failed, plug.PlugFailed):
            print("\nSomething is wrong. The router is left as it is, for a closer look", flush=True)
            raise
        finally:
            try:
                if self.plug:
                    self.plug.leave_on()
            finally:
                self.lan.close()
                self.summary()

    def settle(self):
        """After Ctrl-C: a restart may be under way, as the interrupt may have come right
        after a request for one. A request to restart that comes before the router
        answers again would get lost."""
        for _ in range(3):
            try:
                self.status()
                return
            except Gone:
                self.wait_until_up()
        self.check(False, "the router restarts again and again")

    def finish(self):
        print("a last check of everything next to our areas, about a minute", flush=True)
        self.check_neighbours(all_of_it=True)
        print("nothing has changed there", flush=True)

    def believe(self):
        """It was reported as confirmed, so nothing else is allowed any more."""
        if self.new_config:
            self.config, self.new_config = self.new_config, None
        if self.new_version:
            self.version, self.new_version = self.new_version, None

    def summary(self):
        print(f"\n{self.count} {'resets' if self.simulate else 'cuts'}")
        if self.cut_times:
            print(f"  {statistics.mean(self.cut_times):.1f} s for each, in {(time.monotonic() - self.began) / 60:.0f} minutes; "
                  f"from the command to cut until it was dark: {self.lag():.2f} s at the median")
        for title, counter in (("while", self.hits), ("afterwards it ran", self.results)):
            for name, n in counter.most_common():
                if n:
                    print(f"  {n:3}  {title}: {name}")
        print(f"  the config was written {self.writes} times, each new one twice")
        print(f"  the first answer to a ping came at most {self.first_answer:.1f} s after the kernel was up")
        for text in self.remarks:
            print(f"  note, {text}")
        print(f"  the console's output is in {self.log.name}", flush=True)
