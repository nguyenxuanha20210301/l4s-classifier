#!/usr/bin/env python3
#
# gen_traffic.py — labeled traffic generator for classifier training. Produces
# flows with distinct first-packet signatures so the in-kernel feature extractor
# can be trained to separate latency-sensitive from bulk traffic.
#   server: gen_traffic.py server <port>
#   client: gen_traffic.py client <host> <port> <class>   class in {bulk, thin}
#
# bulk: sends a quarter-megabyte as fast as possible in large writes (full-size
#       segments, back-to-back).
# thin: sends a few small messages with TCP_NODELAY, spaced in time (small
#       segments, paced) — characteristic of interactive/real-time traffic.
#
import sys, socket, time

def server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(16)
    while True:
        c, _ = s.accept()
        while c.recv(65536):
            pass
        c.close()

def client(host, port, cls):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if cls == "thin":
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.connect((host, port))
    if cls == "bulk":
        data = b"\x00" * 65536
        sent = 0
        while sent < 262144:
            s.sendall(data); sent += len(data)
    elif cls == "thin":
        msg = b"\x00" * 100
        for _ in range(12):
            s.sendall(msg)
            time.sleep(0.02)
    s.shutdown(socket.SHUT_WR)
    s.close()

if __name__ == "__main__":
    if sys.argv[1] == "server":
        server(int(sys.argv[2]))
    elif sys.argv[1] == "client":
        client(sys.argv[2], int(sys.argv[3]), sys.argv[4])
