#!/usr/bin/env python3
"""Works in one node of the lab for days: steady traffic with every byte compared,
questions that must be answered, and commands. See tools/soak.

  steady.py JOBS    a JSON list of {"name", "kind", ...}, with these kinds:

  serve  PORT: sends all that comes back, over TCP and UDP
  numbers  PORT: takes what routers send as telemetry, and keeps the last of each in OUT
  flow   to TO, PORT with MBIT, half of the packets UDP; each direction carries as much
  ping   TO
  dns    asks TO for ASK, and must be told WANT, or anything if there is no WANT
  web    gets a page from TO that says who asks

Questions are asked every 5 seconds, or as often as EVERY says.

Every second, a line of JSON on the output says what each job has counted since the
start, and "stall", the longest time since the line before that this program did not
run when it should have. A line {"id", "run": [...], "timeout"} on the input runs a command, and
{"id", "try": {"kind", "to", ...}} one question. The answer has the same id. This
program ends when its input does.
"""
import http.server
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request

from flows import PATTERN, TWICE, content
from net import dns_ask

SILENCE = 5  # seconds until a connection counts as broken
CONNECTION = 60  # seconds that each TCP connection takes
TICK = 0.02
WINDOW = 1 << 15  # packets that are remembered, to notice what comes twice


class Flow:
    """The side that starts. It knows what must come back."""

    def __init__(self, to, port, mbit):
        self.to, self.rate = (to, port), mbit * 125000 / 2  # bytes per second and protocol
        self.count = dict.fromkeys(("tcp_received", "tcp_bad", "udp_sent", "udp_received", "udp_bad", "udp_repeated",
                                    "udp_late", "connections", "broken", "checksum_errors"), 0)
        self.last = {"tcp": time.monotonic(), "udp": time.monotonic()}
        self.checksums = checksum_errors()
        self.why = ""
        for work in (self.tcp, self.udp):
            threading.Thread(target=work, daemon=True).start()

    def report(self):
        now = time.monotonic()
        self.count["checksum_errors"] = checksum_errors() - self.checksums
        return self.count | {"silent": round(now - min(self.last.values()), 1), "why": self.why}

    def heard(self, how):
        self.last[how] = time.monotonic()

    def tcp(self):
        while True:
            try:
                with socket.create_connection(self.to, SILENCE) as s:
                    s.settimeout(SILENCE)
                    self.count["connections"] += 1
                    try:
                        self.connection(s)
                    except OSError as e:
                        self.count["broken"] += 1
                        self.why = f"{time.strftime('%T')} {e}"
            except OSError:
                time.sleep(0.5)

    def connection(self, s):
        sent, end = 0, time.monotonic() + CONNECTION
        failed = []

        def send():
            nonlocal sent
            due = time.monotonic()
            try:
                while time.monotonic() < end and not failed:
                    # What could not be sent in time is not made up for.
                    due = max(due + TICK, time.monotonic() - TICK)
                    time.sleep(max(0, due - time.monotonic()))
                    n = int(self.rate * TICK)
                    at = sent % len(PATTERN)
                    piece = TWICE[at:at + min(n, len(TWICE) - at)]
                    s.sendall(piece)
                    sent += len(piece)
                s.shutdown(socket.SHUT_WR)
            except OSError as e:
                failed.append(e)

        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        got = 0
        try:
            while data := s.recv(1 << 16):
                at = got % len(PATTERN)
                self.count["tcp_bad"] += data != TWICE[at:at + len(data)]
                got += len(data)
                self.count["tcp_received"] += len(data)
                self.heard("tcp")
        except OSError as e:
            failed.append(e)
        sender.join(SILENCE + 1)
        if failed:
            raise failed[0]
        if got != sent:
            raise OSError(f"the connection ended after {got} of {sent} bytes")

    def udp(self):
        # Packets have 698 bytes on average, see `content`.
        s, pause = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), 698 / self.rate
        s.settimeout(1)

        def send():
            n, due = 1, time.monotonic()
            while True:
                due = max(due + pause, time.monotonic() - TICK)
                time.sleep(max(0, due - time.monotonic()))
                try:
                    s.sendto(content(n), self.to)
                    self.count["udp_sent"] += 1
                except OSError:  # no way there at the moment
                    pass
                n += 1

        threading.Thread(target=send, daemon=True).start()
        seen, last = {}, 0
        while True:
            try:
                data = s.recv(2048)
            except OSError:
                continue
            n = struct.unpack(">Q", data[:8])[0] if len(data) >= 8 else 0
            if data != content(n):
                self.count["udp_bad"] += 1
                continue
            self.heard("udp")
            self.count["udp_received"] += 1
            self.count["udp_repeated"] += seen.get(n % WINDOW) == n
            self.count["udp_late"] += n < last
            seen[n % WINDOW] = n
            last = max(last, n)


class Question:
    """Asks again and again, and counts how often there is no answer."""

    def __init__(self, job):
        self.job = job
        self.good = self.lost = 0
        self.since = None  # when the answers stopped
        self.slowest, self.value = 0, None
        threading.Thread(target=self.work, daemon=True).start()

    def report(self):
        failing = round(time.monotonic() - self.since, 1) if self.since else 0
        return {"good": self.good, "lost": self.lost, "silent": failing, "slowest_ms": round(self.slowest * 1e3), "value": self.value}

    def work(self):
        while True:
            start = time.monotonic()
            value = ask(self.job)
            if value is None:
                self.lost += 1
                self.since = self.since or start
            else:
                self.good += 1
                self.since, self.value = None, value
                self.slowest = max(self.slowest, time.monotonic() - start)
            # Without an answer, sooner: how long it takes to come back is measured.
            time.sleep(max(0, start + (self.job.get("every", 5) if value is not None else 1) - time.monotonic()))


def ask(job):
    """The answer to one question, or None."""
    to = job["to"]
    try:
        match job["kind"]:
            case "ping":
                return ping(to)
            case "dns":
                found = dns_ask(to, job["ask"], 2)
                return found[0] if found and job.get("want", found[0]) in found else None
            case "web":
                with urllib.request.urlopen(f"http://{to}/", timeout=3) as page:
                    return page.read(100).decode()
            case "tcp":
                socket.create_connection((to, job["port"]), 1.5).close()
                return "open"
    except ConnectionRefusedError:
        return "refused" if job["kind"] == "tcp" else None
    except (OSError, ValueError, IndexError, struct.error):
        return None


def ping(to):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as s:
        s.settimeout(1)
        text = os.urandom(56)
        s.sendto(struct.pack(">BBHHH", 8, 0, 0, 0, 1) + text, (to, 0))
        while s.recv(256)[8:] != text:  # the kernel leaves only the answers to this socket
            pass
        return "answers"


def checksum_errors():
    """What the kernel dropped before we could see it."""
    total = 0
    for name in ("snmp", "netstat"):
        with open(f"/proc/net/{name}") as f:
            lines = [line.split() for line in f]
        total += sum(int(v) for names, values in zip(lines[::2], lines[1::2])
                     for k, v in zip(names, values) if k.endswith("CsumErrors"))
    return total


class Pulse:
    """Notices when this machine does not let the program run."""

    def __init__(self):
        self.last, self.worst = time.monotonic(), 0
        threading.Thread(target=self.beat, daemon=True).start()

    def beat(self):
        while True:
            time.sleep(0.05)
            now = time.monotonic()
            self.worst = max(self.worst, now - self.last - 0.05)
            self.last = now

    def stall(self):
        # The beat itself may still be waiting for its turn.
        worst = max(self.worst, time.monotonic() - self.last - 0.05)
        self.worst = 0
        return round(worst, 2)


def read_numbers(text):
    """The values in the line protocol of InfluxDB, by name with labels as Prometheus has them.
    The router's own name comes first."""
    router, found = None, {}
    for line in text.splitlines():
        tag = r"(?:[^\\,= ]|\\.)+"
        instance, tags, field, value = re.fullmatch(rf"omnia,instance=({tag})((?:,\w+={tag})*) (\w+)=(-?[0-9.]+)", line).groups()
        tags = re.findall(rf",(\w+)=({tag})", tags)
        name, labels = f"omnia_{field}", ",".join(k + '="' + re.sub(r"\\(.)", r"\1", v) + '"' for k, v in tags)
        if instance != (router or instance) or (name, labels) in found:
            raise ValueError(line)
        router = instance
        found[name, labels] = float(value)
    if ("omnia_uptime_seconds", "") not in found:
        raise ValueError("no uptime")
    return router, found


class Numbers:
    """Stands for VictoriaMetrics."""
    KEPT = {"up": ("omnia_uptime_seconds", ""), "admin_heap": ("omnia_service_heap_used_bytes", 'service="admin"'),
            "time_heap": ("omnia_service_heap_used_bytes", 'service="time"'),
            "sent": ("omnia_telemetry_samples_total", 'result="sent"'), "lost": ("omnia_telemetry_samples_total", 'result="lost"')}

    def __init__(self, port, out):
        self.count, self.latest, self.why = {"samples": 0, "samples_bad": 0}, {}, ""
        self.lock = threading.Lock()
        numbers = self

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = 20

            def do_POST(self):
                text = self.rfile.read(int(self.headers["Content-Length"])).decode()
                numbers.take(text, out)
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("", port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def take(self, text, out):
        with self.lock:
            self.count["samples"] += 1
            try:
                router, found = read_numbers(text)
            except (ValueError, AttributeError) as e:
                self.count["samples_bad"] += 1
                self.why = repr(e)[:200]
                return
            self.latest[router] = {"t": time.time(), "series": len(found)} | {k: found[n] for k, n in self.KEPT.items() if n in found}
            with open(f"{out}/{router}.new", "w") as f:
                f.write(text)
            os.rename(f"{out}/{router}.new", f"{out}/{router}.txt")

    def report(self):
        with self.lock:
            return self.count | {"silent": 0, "why": self.why, "latest": dict(self.latest)}


class Server:
    def __init__(self, port):
        self.checksums = checksum_errors()
        listener = socket.create_server(("", port), backlog=16)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("", port))
        threading.Thread(target=self.accept, args=(listener,), daemon=True).start()
        threading.Thread(target=self.udp, args=(u,), daemon=True).start()

    def report(self):
        return {"checksum_errors": checksum_errors() - self.checksums, "silent": 0}

    def accept(self, listener):
        while True:
            s, _ = listener.accept()
            threading.Thread(target=self.tcp, args=(s,), daemon=True).start()

    def tcp(self, s):
        with s:
            s.settimeout(2 * SILENCE)
            try:
                while data := s.recv(1 << 16):
                    s.sendall(data)
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass  # the other side counts this

    def udp(self, u):
        while True:
            try:
                data, source = u.recvfrom(2048)
                u.sendto(data, source)
            except OSError:
                pass


def main():
    jobs, lock = {}, threading.Lock()

    def say(line):
        with lock:
            print(json.dumps(line), flush=True)

    def answer(order):
        if "try" in order:
            return say({"id": order["id"], "answer": ask(order["try"])})
        try:
            done = subprocess.run(order["run"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, errors="replace", timeout=order["timeout"])
            say({"id": order["id"], "code": done.returncode, "out": done.stdout})
        except subprocess.TimeoutExpired:
            say({"id": order["id"], "code": None, "out": f"no end after {order['timeout']} s"})

    def report():
        pulse = Pulse()
        while True:
            say({"jobs": {name: job.report() for name, job in jobs.items()}, "stall": pulse.stall()})
            time.sleep(1)

    for job in json.loads(sys.argv[1]):
        match job["kind"]:
            case "serve":
                jobs[job["name"]] = Server(job["port"])
            case "numbers":
                jobs[job["name"]] = Numbers(job["port"], job["out"])
            case "flow":
                jobs[job["name"]] = Flow(job["to"], job["port"], job["mbit"])
            case _:
                jobs[job["name"]] = Question(job)
    threading.Thread(target=report, daemon=True).start()
    for line in sys.stdin:
        threading.Thread(target=answer, args=(json.loads(line),), daemon=True).start()
    os._exit(0)


if __name__ == "__main__":
    main()
