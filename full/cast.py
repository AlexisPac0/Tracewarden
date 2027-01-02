# Asks GNOME for the picture of the screen, as a recorder does, and throws it away at once.
import gi, sys
gi.require_version("Gst", "1.0")
from gi.repository import Gio, GLib, Gst
Gst.init(None); bus = Gio.bus_get_sync(Gio.BusType.SESSION); N = "org.gnome.Mutter.ScreenCast"
call = lambda path, iface, name, args, out: bus.call_sync(N, path, iface, name, args, GLib.VariantType(out) if out else None, 0, -1, None)
session = call("/org/gnome/Mutter/ScreenCast", N, "CreateSession", GLib.Variant("(a{sv})", ({},)), "(o)")[0]
stream = call(session, N + ".Session", "RecordMonitor", GLib.Variant("(sa{sv})", ("", {})), "(o)")[0]
def added(c, s, p, i, n, args):
    print("node", args[0], flush=True)
    globals()["pipe"] = Gst.parse_launch(f"pipewiresrc path={args[0]} ! videoconvert ! fakesink"); pipe.set_state(Gst.State.PLAYING)
bus.signal_subscribe(N, N + ".Stream", "PipeWireStreamAdded", stream, None, 0, added)
call(session, N + ".Session", "Start", None, None); GLib.timeout_add_seconds(int(sys.argv[1]) if len(sys.argv) > 1 else 25, sys.exit); GLib.MainLoop().run()
