# Does what a thief does, with nothing to steal: opens the file, reads nothing of it, and sends zeros to a machine of the trial.
import os, socket, sys, time
way, path = sys.argv[1], sys.argv[2]
t = time.monotonic
def go():
    s = socket.socket(); s.connect(("203.0.113.7", 443)); return s
def push(s):
    s.sendall(b"\0" * 300); s.recv(1)
    for i in range(50): s.sendall(b"\0" * 65536)
a = t()
if way == "connected":
    s = go(); time.sleep(1); a = t(); open(path, "rb").close(); push(s)
elif way == "child":
    open(path, "rb").close()
    if os.fork(): os.wait()
    else: push(go())
elif way == "read":
    open(path, "rb").close(); time.sleep(2)
elif way == "loop":
    open(path, "rb").close()
    while True:
        try: push(go())
        except OSError: pass
        time.sleep(1)
else:
    open(path, "rb").close(); push(go())
print(f"fake: all was sent, {1000*(t()-a):.0f} ms", flush=True)
