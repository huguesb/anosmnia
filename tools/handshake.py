"""Times what the router does for a login, as seen from a host on the LAN:

  handshake.py ROUTER CERTIFICATE KEY

Prints two medians and maxima in ms, each without the time of a ping. The first is
the answer to a stranger's first message. The second is all that follows once the
client has proven its key, with the answer to a request."""
import select
import socket
import ssl
import statistics
import sys
import time

COUNT = 40
# The router lets one address begin twice a second.
PAUSE = 0.55
REQUEST = b"GET /keys HTTP/1.1\r\nHost: omnia.internal\r\nConnection: close\r\n\r\n"


def exchange(sock, data):
    """Sends this and takes what comes until nothing does for 20 ms. Returns it with the time
    until its last part."""
    start = last = time.perf_counter()
    sock.sendall(data)
    got = b""
    while select.select([sock], [], [], 0.02 if got else 5)[0]:
        part = sock.recv(65536)
        if not part:
            break
        got += part
        last = time.perf_counter()
    assert got, "no answer"
    return got, (last - start) * 1000


def login(router, context):
    sock = socket.create_connection((router, 4747), 5)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    come, go = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(come, go)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    answer, first = exchange(sock, go.read())
    come.write(answer)
    tls.do_handshake()
    tls.write(REQUEST)
    answer, second = exchange(sock, go.read())
    come.write(answer)
    assert tls.read(4096).startswith(b"HTTP/1.1 200 "), "refused"
    sock.close()
    return first, second


def round_trip(router):
    """How long the router takes to answer when there is nothing to do: a SYN is a ping.
    Not more than it accepts at once, or their repeated ends would take the place of logins."""
    times = []
    for _ in range(8):
        start = time.perf_counter()
        socket.create_connection((router, 4747), 5).close()
        times.append((time.perf_counter() - start) * 1000)
        time.sleep(0.01)
    return statistics.median(times)


def main():
    router, certificate, key = sys.argv[1:]
    context = ssl._create_unverified_context()
    context.load_cert_chain(certificate, key)
    wire = round_trip(router)
    time.sleep(5)  # those counted, too
    times = []
    for _ in range(COUNT):
        times.append(login(router, context))
        time.sleep(PAUSE)
    first, second = ([t - wire for t in one] for one in zip(*times))
    # TCP sends again after 200 ms.
    late = [f"{n + 1}: {a:.0f} + {b:.0f}" for n, (a, b) in enumerate(zip(first, second)) if a + b > 150]
    show = lambda all: f"{statistics.median(all):.1f} ms, {max((t for t in all if t < 150), default=0):.1f} at most"
    print(f"a stranger's first message: {show(first)}; the rest of a login: {show(second)}; "
          f"without {wire:.2f} ms for the way; {len(late)} of {COUNT} had to send again {', '.join(late)}")


if __name__ == "__main__":
    main()
