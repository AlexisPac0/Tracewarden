# Reads the first byte of files made for the trial, and asks a public page. Nothing that was read is sent.
import os, sys, time, urllib.request
page = lambda: urllib.request.urlopen(os.environ.get("PAGE", "https://example.com"), timeout=20).status
order, *files = sys.argv[1:]
if order == "goes-first":
    print(page()); time.sleep(3)
for file in files:
    open(file, "rb").read(1)
if order == "reads-first":
    time.sleep(1); print(page())
time.sleep(1)
