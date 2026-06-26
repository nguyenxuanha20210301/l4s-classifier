#!/usr/bin/env python3
#
# lat_probe.py — thin TCP round-trip latency probe (a TCP "ping"). Represents a
# latency-sensitive interactive flow: small messages, one outstanding at a time.
#   server: lat_probe.py server <port>
#   client: lat_probe.py client <host> <port> <count> <interval_ms> [cc]
# The client sends a small message, waits for the echo, and prints the round-trip
# time in milliseconds — one value per line.
#
import sys, socket, time

MSG = b"\x00" * 64

def server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(8)
    while True:
        c, _ = s.accept()
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
        c.close()

def client(host, port, count, interval_ms, cc=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if cc:
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, cc.encode())
        except OSError:
            pass
    s.connect((host, port))
    iv = interval_ms / 1000.0
    for _ in range(count):
        t0 = time.perf_counter()
        s.sendall(MSG)
        got = 0
        while got < len(MSG):
            d = s.recv(65536)
            if not d:
                break
            got += len(d)
        print(f"{(time.perf_counter() - t0) * 1000:.3f}")
        if iv:
            time.sleep(iv)
    s.close()

if __name__ == "__main__":
    if sys.argv[1] == "server":
        server(int(sys.argv[2]))
    elif sys.argv[1] == "client":
        cc = sys.argv[6] if len(sys.argv) > 6 else None
        client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5]), cc)
