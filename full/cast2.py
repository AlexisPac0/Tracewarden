# Asks for the screen the way applications must: through the portal, which asks the person. The picture is thrown away.
import gi, os, sys
gi.require_version("Gst", "1.0")
from gi.repository import Gio, GLib, Gst
Gst.init(None); bus = Gio.bus_get_sync(Gio.BusType.SESSION); P = "org.freedesktop.portal.Desktop"; O = "/org/freedesktop/portal/desktop"; I = "org.freedesktop.portal.ScreenCast"
me = bus.get_unique_name()[1:].replace(".", "_"); loop = GLib.MainLoop(); state = {}
def ask(name, sign, args, then):
    token = "t" + name; path = f"/org/freedesktop/portal/desktop/request/{me}/{token}"
    bus.signal_subscribe(P, "org.freedesktop.portal.Request", "Response", path, None, 0, lambda c, s, p, i, n, a: then(a[0], a[1]))
    options = {"handle_token": GLib.Variant("s", token), **args.pop()}
    bus.call_sync(P, O, I, name, GLib.Variant(sign, (*args, options)), None, 0, -1, None)
def created(code, r): state["s"] = r["session_handle"]; ask("SelectSources", "(oa{sv})", [state["s"], {"types": GLib.Variant("u", 1)}], selected)
def selected(code, r): print("asking", flush=True); ask("Start", "(osa{sv})", [state["s"], "", {}], started)
def started(code, r):
    print("answer", code, flush=True)
    if code: return loop.quit()
    node = r["streams"][0][0]; answer, fds = bus.call_with_unix_fd_list_sync(P, O, I, "OpenPipeWireRemote", GLib.Variant("(oa{sv})", (state["s"], {})), None, 0, -1, None, None)
    fd = fds.get(answer[0]); print("node", node, flush=True); state["p"] = Gst.parse_launch(f"pipewiresrc fd={fd} path={node} ! videoconvert ! fakesink"); state["p"].set_state(Gst.State.PLAYING)
ask("CreateSession", "(a{sv})", [{"session_handle_token": GLib.Variant("s", "tw")}], created); GLib.timeout_add_seconds(40, sys.exit); loop.run()
