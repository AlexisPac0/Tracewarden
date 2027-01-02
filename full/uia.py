# ui.py click|text NAME : finds what has this name in the window of Tracewarden, as a screen reader does, and clicks on it
import sys, time, gi
gi.require_version("Atspi", "2.0")
from gi.repository import Atspi
def walk(node, depth=0):
    if depth > 60 or node is None: return
    yield node
    for i in range(node.get_child_count()):
        try: yield from walk(node.get_child_at_index(i), depth + 1)
        except Exception: pass
import os; APP = os.environ["APP"]
what, name = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ""
def apps():
    desk = Atspi.get_desktop(0)
    return [a for a in (desk.get_child_at_index(i) for i in range(desk.get_child_count())) if a and APP in (a.get_name() or "").lower()]
for turn in range(20):
    for app in apps():
        for node in walk(app):
            try: n, role = node.get_name() or "", node.get_role_name()
            except Exception: continue
            if what == "click" and "button" in role and name in n.replace("\u00a0", " "):
                node.do_action(0); print(f"clicked: {n!r}"); sys.exit()
            if what == "text" and turn >= 1 and role in ("heading", "paragraph", "static", "button", "push button", "table cell", "section") and n.strip(): print("  ", role, "|", n)
    if what == "text" and turn >= 1: sys.exit()
    time.sleep(.5)
print("NOT FOUND", name, [a.get_name() for a in apps()])
sys.exit(1)
