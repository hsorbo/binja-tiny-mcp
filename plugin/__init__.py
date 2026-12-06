"""Binary Ninja RPC server.

An always-on rpyc service running inside Binary Ninja. It exposes a small set
of main-thread-safe helpers to discover open views, a value-returning
`eval_json` for bulk reads, and a persistent-namespace `execute` escape hatch,
so callers never have to add endpoints case-by-case.

Calls that omit ``view`` target the only open view; with several open, every
call must name its target (an exact filename or unique substring). There is
no server-side "current view", and GUI focus is deliberately never consulted:
nothing outside a call itself can decide — or silently change — what it
targets.

The MCP bridge (see ``mcp_bridge.py``) rides this server; you can also connect
to it directly from a REPL::

    import rpyc
    c = rpyc.connect("127.0.0.1", 18812)
    print(c.root.list_views())
    print(c.root.execute("print(len(list(bv.functions)))"))
"""

import io
import contextlib
import threading
import traceback

import binaryninja
from binaryninja import execute_on_main_thread_and_wait
from binaryninja.settings import Settings
from binaryninja.plugin import PluginCommand

try:
    import rpyc
    from rpyc.utils.server import ThreadedServer
except ImportError:  # pragma: no cover - surfaced in the Binja log
    rpyc = None
    binaryninja.log_error(
        "binja-rpc: the 'rpyc' package is not installed in Binary Ninja's "
        "Python environment. Install it (e.g. `pip install rpyc`) and restart."
    )

_server = None
_server_thread = None
_lock = threading.Lock()


def _on_main(fn):
    """Run ``fn`` on Binary Ninja's UI thread and return its result.

    UIContext / view-frame objects are Qt and must not be touched off the main
    thread. BinaryView and everything below it is thread-safe, so once a caller
    holds a bv they can work freely; only the discovery hops go through here.
    """
    box = {}

    def wrapper():
        try:
            box["value"] = fn()
        except Exception as exc:  # noqa: BLE001 - reported back to caller
            box["error"] = exc

    execute_on_main_thread_and_wait(wrapper)
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _collect_views():
    """Return {filename: BinaryView} for every open tab (main thread)."""
    views = {}
    try:
        from binaryninjaui import UIContext
    except ImportError:
        return views
    for ctx in UIContext.allContexts():
        for tab in ctx.getTabs():
            for frame in ctx.getAllViewFramesForTab(tab):
                data = frame.getCurrentBinaryView()
                if data is not None:
                    views[data.file.filename] = data
    return views


def _match_view_name(name, views):
    """Exact filename, else unique substring; raise if absent or ambiguous."""
    name = str(name)
    if name in views:
        return name
    matches = [n for n in views if name in n]
    if len(matches) != 1:
        raise ValueError(
            f"no unique view matching {name!r}; open views: {sorted(views)}"
        )
    return matches[0]


# Seeded into every session namespace. `_resolve` reads `bv` from its own
# globals (the namespace), so it tracks whichever view the current call bound.
_PRELUDE = """
def _resolve(ident):
    s = str(ident).strip()
    if isinstance(ident, int) or s.lower().startswith('0x') or s.isdigit():
        addr = ident if isinstance(ident, int) else int(s, 0)
        f = bv.get_function_at(addr)
        if f is None:
            containing = bv.get_functions_containing(addr)
            f = containing[0] if containing else None
        if f is not None:
            return f
    for f in bv.functions:
        if f.name == s:
            return f
    for f in bv.functions:
        if s in f.name:
            return f
    raise ValueError('function not found: ' + repr(ident))
"""


class BinjaService(rpyc.Service if rpyc else object):
    """rpyc service exposing view discovery and a persistent eval namespace."""

    def __init__(self):
        # Namespace persists across calls: define a helper in one execute() and
        # use it in the next, just like the Binja console. `_resolve` closes
        # over `bv` via the namespace globals, so it always sees the view bound
        # for the current call.
        self._ns = {"binaryninja": binaryninja, "bn": binaryninja}
        exec(_PRELUDE, self._ns)

    # -- view discovery -------------------------------------------------
    def exposed_list_views(self):
        return sorted(_on_main(_collect_views).keys())

    def _resolve_view(self, name=None):
        """Map an optional view name to a BinaryView, or raise a clear error.

        Resolution: explicit name (exact or unique substring) -> the only
        open view. Several views and no name is an error, not a guess: there
        is no server-side "current view", so nothing outside the call itself
        can decide — or silently change — what it targets.
        """
        views = _on_main(_collect_views)
        if name:
            return views[_match_view_name(name, views)]
        if len(views) == 1:
            return next(iter(views.values()))
        if not views:
            raise ValueError("no views open in Binary Ninja")
        raise ValueError(f"several views open; pass view=, one of: {sorted(views)}")

    def exposed_get_view(self, name=None):
        """Return a BinaryView netref: named view, or the only open one."""
        return self._resolve_view(name)

    def exposed_open_file(self, path, timeout=60):
        """Open ``path`` in a new GUI tab and return its view name.

        The path is resolved on Binary Ninja's side: when it runs in a
        container, the file must be mounted there. A file that is already open
        is returned as-is instead of opening a second tab.
        """
        import os
        import time

        path = os.path.abspath(str(path))
        if not os.path.isfile(path):
            raise FileNotFoundError(
                f"{path} does not exist where Binary Ninja runs; "
                "if it is in a container, mount the file's folder into it"
            )
        before = _on_main(_collect_views)
        for name, data in before.items():
            if path in (name, data.file.original_filename):
                return name

        def open_tab():
            from binaryninjaui import UIContext

            ctx = UIContext.activeContext() or next(iter(UIContext.allContexts()), None)
            if ctx is None:
                raise RuntimeError("no Binary Ninja window to open the file in")
            return ctx.openFilename(path)

        if not _on_main(open_tab):
            raise RuntimeError(f"Binary Ninja could not open {path}")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            views = _on_main(_collect_views)
            for name, data in views.items():
                if name not in before and path in (name, data.file.original_filename):
                    return name
            new = sorted(set(views) - set(before))
            if len(new) == 1:
                return new[0]
            time.sleep(0.25)
        raise TimeoutError(
            f"{path} did not appear as a view within {timeout}s; "
            "a dialog may be waiting in the GUI"
        )

    def _bind_bv(self, view):
        bv = self._resolve_view(view)
        self._ns["bv"] = bv
        return bv

    # -- bulk read ------------------------------------------------------
    def exposed_eval_json(self, code, view=None, on_main=False):
        """Evaluate an expression and return its JSON-serialized value.

        For bulk sweeps: the loop runs in-process and only the result crosses
        the wire (no per-object round trips). ``bv`` is bound to the requested
        view. Runs off the main thread by default because BinaryView reads are
        thread-safe; pass ``on_main=True`` if the expression touches the UI.
        The expression must produce JSON-serializable data.
        """
        import json

        self._bind_bv(view)
        run = lambda: json.dumps(eval(compile(code, "<rpc>", "eval"), self._ns))
        return _on_main(run) if on_main else run()

    # -- escape hatch ---------------------------------------------------
    def exposed_execute(self, code, view=None, on_main=True):
        """Execute arbitrary ``code`` in the persistent namespace.

        ``bv`` is bound to the requested view (or the only open one) for the call.
        Returns captured stdout/stderr plus the repr of the last expression's
        value. Runs on the main thread by default so UI touches are safe and
        edits stay ordered with the user's own; the caller truncates output.
        """
        self._bind_bv(view)
        buf = io.StringIO()
        result_repr = None

        def run():
            nonlocal result_repr
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                # Try eval first so a bare expression returns its value; fall
                # back to exec for statements.
                try:
                    value = eval(compile(code, "<rpc>", "eval"), self._ns)
                    if value is not None:
                        result_repr = repr(value)
                except SyntaxError:
                    exec(compile(code, "<rpc>", "exec"), self._ns)

        try:
            _on_main(run) if on_main else run()
        except Exception:  # noqa: BLE001 - report the traceback as text
            buf.write(traceback.format_exc())

        out = buf.getvalue()
        if result_repr is not None:
            out = (out + "\n" if out else "") + result_repr
        return out


def start_server(host=None, port=None):
    global _server, _server_thread
    if rpyc is None:
        binaryninja.log_error("binja-rpc: cannot start, rpyc not installed")
        return
    with _lock:
        if _server is not None:
            binaryninja.log_info("binja-rpc: server already running")
            return
        host = host or Settings().get_string("binjaRpc.host")
        port = port or Settings().get_integer("binjaRpc.port")
        # allow_public_attrs so callers can walk the BN object graph freely.
        _server = ThreadedServer(
            BinjaService(),
            hostname=host,
            port=port,
            protocol_config={"allow_public_attrs": True, "allow_all_attrs": True},
        )
        _server_thread = threading.Thread(
            target=_server.start, name="binja-rpc", daemon=True
        )
        _server_thread.start()
        binaryninja.log_info(f"binja-rpc: listening on {host}:{port}")


def stop_server(*_):
    global _server, _server_thread
    with _lock:
        if _server is None:
            return
        _server.close()
        _server = None
        _server_thread = None
        binaryninja.log_info("binja-rpc: stopped")


def _register_settings():
    settings = Settings()
    settings.register_group("binjaRpc", "Binary Ninja RPC")
    settings.register_setting(
        "binjaRpc.host",
        '{"title": "RPC Host", "type": "string", "default": "127.0.0.1", '
        '"description": "Bind address. Keep on loopback: execute() runs '
        'arbitrary code."}',
    )
    settings.register_setting(
        "binjaRpc.port",
        '{"title": "RPC Port", "type": "number", "default": 18812, '
        '"description": "TCP port for the rpyc server."}',
    )
    settings.register_setting(
        "binjaRpc.autostart",
        '{"title": "Auto-start RPC Server", "type": "boolean", "default": true, '
        '"description": "Start the server automatically when the plugin loads."}',
    )


def _register_commands():
    """Add Start/Stop to the menu.

    Prefer UIActions: unlike ``PluginCommand.register`` (which greys its items
    out until a BinaryView has focus), UIActions are always clickable — the
    server is not tied to any view. Fall back to PluginCommand when the UI
    module is unavailable (headless).
    """
    try:
        from binaryninjaui import UIAction, UIActionHandler, Menu
    except ImportError:
        PluginCommand.register(
            "Binja RPC\\Start Server",
            "Start the always-on rpyc server",
            lambda _bv: start_server(),
        )
        PluginCommand.register(
            "Binja RPC\\Stop Server", "Stop the rpyc server", stop_server
        )
        return

    handler = UIActionHandler.globalActions()
    for name, fn in (
        ("Binja RPC\\Start Server", lambda _ctx: start_server()),
        ("Binja RPC\\Stop Server", lambda _ctx: stop_server()),
    ):
        UIAction.registerAction(name)
        handler.bindAction(name, UIAction(fn))
        Menu.mainMenu("Plugins").addAction(name, "Binja RPC")


_register_settings()
_register_commands()

if rpyc is not None and Settings().get_bool("binjaRpc.autostart"):
    start_server()
