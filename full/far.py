# The other machine: counts what comes, keeps nothing. It answers one byte to the first message, as a server that speaks TLS would.
import socket, sys, threading
s = socket.create_server(("203.0.113.7", int(sys.argv[1])), backlog=64)
def one(c, a):
    n = 0
    try:
        while True:
            d = c.recv(65536)
            if not d: how = "closed"; break
            if n == 0: c.send(b"\0")
            n += len(d)
    except OSError as e: how = type(e).__name__
    print(f"far: {n} bytes, {how}", flush=True)
while True: threading.Thread(target=one, args=s.accept(), daemon=True).start()
