#!/usr/bin/env python3
#
# fct_probe.py — minimal TCP flow-completion-time probe.
#   server: fct_probe.py server <port>
#   client: fct_probe.py client <host> <port> <nbytes> [cc]
#
# The client connects, then times sending <nbytes> and waiting for the server to
# acknowledge full receipt by closing the connection. Connection setup is
# excluded (timer starts after connect), so the figure is the data-transfer
# completion time in milliseconds. An optional congestion-control name (e.g.
# dctcp) is applied to the client socket.
#
import sys, socket, time

CHUNK = 1 << 16

def server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(8)
    while True:
        c, _ = s.accept()
        while c.recv(CHUNK):
            pass
        try:
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        c.close()

def client(host, port, nbytes, cc=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if cc:
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, cc.encode())
        except OSError as e:
            print(f"cc-set-failed:{e}", file=sys.stderr)
    s.connect((host, port))
    buf = b"\x00" * CHUNK
    t0 = time.perf_counter()
    sent = 0
    while sent < nbytes:
        n = min(CHUNK, nbytes - sent)
        s.sendall(buf[:n]); sent += n
    s.shutdown(socket.SHUT_WR)
    while s.recv(CHUNK):
        pass
    t1 = time.perf_counter()
    s.close()
    print(f"{(t1 - t0)*1000:.1f}")

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "server":
        server(int(sys.argv[2]))
    elif mode == "client":
        cc = sys.argv[5] if len(sys.argv) > 5 else None
        client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), cc)
