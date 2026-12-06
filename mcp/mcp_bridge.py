"""MCP bridge for the Binary Ninja rpyc server.

FastMCP (stdio) server that forwards to the in-Binja rpyc service. Access
modes, per what each tool needs:

* bulk sweeps (list/search over the whole binary) -> a one-line expression run
  server-side via ``eval_json`` so the loop stays in-process and only the
  result crosses the wire.
* view ops (rename, comment, patch, decompile) -> server-side statements via
  ``execute``, mutations wrapped in an undoable transaction.
* anything else -> the ``run_python`` / ``run_script`` escape hatch.

Tools that omit ``view`` target the only open view; with several open, every
call must pass ``view`` (an exact filename or unique substring). There is no
server-side "current view" and the GUI's focused tab is never consulted, so
nothing outside a call — the user changing tabs, another client — can
retarget it.

Register with an MCP client, e.g. Claude Desktop::

    {"mcpServers": {"binja-rpc": {"command": "python",
      "args": ["/path/to/binja-tiny-mcp/mcp/mcp_bridge.py"]}}}
"""

import json
import os
import threading
import time

import rpyc
from mcp.server.fastmcp import FastMCP

RPC_HOST = os.environ.get("BINJA_RPC_HOST", "127.0.0.1")
RPC_PORT = int(os.environ.get("BINJA_RPC_PORT", "18812"))
RPC_WAIT = float(os.environ.get("BINJA_RPC_WAIT", "60"))

# An LLM will happily print a 50k-function list; cap what we hand back. This is
# an MCP/transport concern, so it lives here rather than in the plugin.
MAX_OUTPUT = 64 * 1024

mcp = FastMCP("binja-rpc")

_conn = None
_conn_lock = threading.Lock()


def _root():
    """Return the rpyc root, reconnecting if the connection dropped."""
    global _conn
    with _conn_lock:
        if _conn is not None:
            try:
                _conn.ping()
            except Exception:
                _conn = None
        deadline = time.monotonic() + RPC_WAIT
        while _conn is None:
            try:
                _conn = rpyc.connect(
                    RPC_HOST,
                    RPC_PORT,
                    config={"allow_all_attrs": True, "sync_request_timeout": 120},
                )
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)
        return _conn.root


def _eval(code, view=None, on_main=False):
    """Run a server-side expression, return the parsed JSON result."""
    return json.loads(_root().eval_json(code, view, on_main))


def _exec(code, view=None, on_main=True):
    """Run server-side statements (escape hatch), return truncated output.

    ``on_main=False`` for code that must block on analysis:
    ``update_analysis_and_wait()`` is a silent no-op on the UI thread.
    """
    out = str(_root().execute(code, view, on_main))
    if len(out) > MAX_OUTPUT:
        out = out[:MAX_OUTPUT] + "\n... [truncated]"
    return out


def _addr(text):
    """Parse an address given as hex ('0x..'), decimal, or symbol-free int."""
    text = str(text).strip()
    return int(text, 16) if text.lower().startswith("0x") else int(text, 0)


# --------------------------------------------------------------------------
# views / status
# --------------------------------------------------------------------------
@mcp.tool()
def list_views() -> list[str]:
    """List open BinaryView filenames.

    With one view open, tools target it automatically. With several, every
    tool call must pass `view`: a filename from this list, or a unique
    substring of one.
    """
    return [str(n) for n in _root().list_views()]


@mcp.tool()
def open_file(path: str) -> str:
    """Open a binary or .bndb in Binary Ninja and return its view name.

    Use this when `list_views` doesn't show the file yet. `path` should be
    absolute; a relative one is resolved against this bridge's working
    directory. Binary Ninja must be able to see the path, so in a container
    the folder has to be mounted at the same path. Returns the existing view
    if the file is already open. Analysis carries on in the background.
    """
    return str(_root().open_file(os.path.abspath(os.path.expanduser(path))))


@mcp.tool()
def get_binary_status(view: str | None = None) -> dict:
    """Return basic info about a loaded binary (filename, arch, platform, base)."""
    return _eval(
        "{'filename': bv.file.filename, 'start': hex(bv.start), 'end': hex(bv.end),"
        " 'arch': str(bv.arch), 'platform': str(bv.platform),"
        " 'entry': hex(bv.entry_point), 'functions': len(bv.functions)}",
        view,
    )


@mcp.tool()
def get_entry_points(view: str | None = None) -> list:
    """List entry point address/name pairs of the loaded binary."""
    return _eval(
        "[{'address': hex(f.start), 'name': f.name}"
        " for f in [bv.entry_function] if f]"
        " + [{'address': hex(a.start), 'name': a.name}"
        " for a in bv.functions if a.symbol and a.symbol.type.name == 'FunctionSymbol'"
        " and a.start == bv.entry_point][:1]",
        view,
    )


# --------------------------------------------------------------------------
# bulk listings (loop runs server-side)
# --------------------------------------------------------------------------
@mcp.tool()
def list_methods(offset: int = 0, limit: int = 100, view: str | None = None) -> list:
    """List functions with name, address, and raw (mangled) name, paginated."""
    return _eval(
        "[{'name': f.name, 'address': hex(f.start),"
        " 'raw_name': f.symbol.raw_name if f.symbol else f.name}"
        f" for f in bv.functions][{offset}:{offset + limit}]",
        view,
    )


@mcp.tool()
def search_functions_by_name(
    query: str, offset: int = 0, limit: int = 100, view: str | None = None
) -> list:
    """List functions whose name contains `query` (case-insensitive)."""
    return _eval(
        "[{'name': f.name, 'address': hex(f.start),"
        " 'raw_name': f.symbol.raw_name if f.symbol else f.name}"
        f" for f in bv.functions if {query!r}.lower() in f.name.lower()]"
        f"[{offset}:{offset + limit}]",
        view,
    )


@mcp.tool()
def list_imports(offset: int = 0, limit: int = 100, view: str | None = None) -> list:
    """List imported symbols, paginated."""
    return _eval(
        "[{'name': s.name, 'address': hex(s.address)}"
        " for s in bv.get_symbols_of_type(bn.SymbolType.ImportAddressSymbol)]"
        f"[{offset}:{offset + limit}]",
        view,
    )


@mcp.tool()
def list_exports(offset: int = 0, limit: int = 100, view: str | None = None) -> list:
    """List exported symbols, paginated."""
    return _eval(
        "[{'name': s.name, 'address': hex(s.address)} for s in bv.symbols.values()"
        " for s in ([s] if not isinstance(s, list) else s)"
        " if s.binding.name in ('GlobalBinding', 'WeakBinding')]"
        f"[{offset}:{offset + limit}]",
        view,
    )


@mcp.tool()
def list_sections(offset: int = 0, limit: int = 100, view: str | None = None) -> list:
    """List sections with start/end/semantics, paginated."""
    return _eval(
        "[{'name': s.name, 'start': hex(s.start), 'end': hex(s.end),"
        " 'semantics': str(s.semantics)} for s in bv.sections.values()]"
        f"[{offset}:{offset + limit}]",
        view,
    )


@mcp.tool()
def list_segments(offset: int = 0, limit: int = 100, view: str | None = None) -> list:
    """List segments with address ranges and permissions, paginated."""
    return _eval(
        "[{'start': hex(s.start), 'end': hex(s.end), 'readable': s.readable,"
        " 'writable': s.writable, 'executable': s.executable} for s in bv.segments]"
        f"[{offset}:{offset + limit}]",
        view,
    )


@mcp.tool()
def list_strings(offset: int = 0, count: int = 100, view: str | None = None) -> list:
    """List strings found in the binary, paginated."""
    return _eval(
        "[{'value': s.value, 'address': hex(s.start), 'length': s.length,"
        " 'type': str(s.type)} for s in bv.strings]"
        f"[{offset}:{offset + count}]",
        view,
    )


@mcp.tool()
def list_strings_filter(
    filter: str, offset: int = 0, count: int = 100, view: str | None = None
) -> list:
    """List strings whose value contains `filter` (case-insensitive), paginated."""
    return _eval(
        f"[{{'value': s.value, 'address': hex(s.start)}} for s in bv.strings"
        f" if {filter!r}.lower() in s.value.lower()][{offset}:{offset + count}]",
        view,
    )


@mcp.tool()
def list_data_items(offset: int = 0, limit: int = 100, view: str | None = None) -> list:
    """List defined data variables with address and type, paginated."""
    return _eval(
        "[{'address': hex(a), 'type': str(v.type), 'value': str(v.value)[:200]}"
        " for a, v in bv.data_vars.items()]"
        f"[{offset}:{offset + limit}]",
        view,
    )


# --------------------------------------------------------------------------
# per-function reads (multi-hop, so run server-side)
# --------------------------------------------------------------------------
@mcp.tool()
def function_at(address: str, view: str | None = None) -> list:
    """List names of functions containing the given address."""
    return _eval(
        f"[f.name for f in bv.get_functions_containing({_addr(address)})]", view
    )


@mcp.tool()
def decompile_function(name: str, view: str | None = None) -> str:
    """Decompile a function to HLIL text, one instruction per line with addresses."""
    return _exec(
        f"f = _resolve({name!r})\n"
        "f.analysis_skipped = False; bv.update_analysis_and_wait()\n"
        "print('\\n'.join(f'{i.address:08x}  {i}' for i in f.hlil.instructions))",
        view,
        on_main=False,
    )


@mcp.tool()
def get_il(
    name: str, il: str = "hlil", ssa: bool = False, view: str | None = None
) -> str:
    """Return a function's IL. `il` is one of hlil/mlil/llil; `ssa` for SSA form."""
    prop = {"hlil": "hlil", "mlil": "mlil", "llil": "llil"}.get(il.lower(), "hlil")
    return _exec(
        f"f = _resolve({name!r})\n"
        "f.analysis_skipped = False; bv.update_analysis_and_wait()\n"
        f"il = f.{prop}\n"
        f"il = il.ssa_form if {ssa} and getattr(il, 'ssa_form', None) else il\n"
        "print('\\n'.join(f'{i.address:08x}  {i}' for i in il.instructions))",
        view,
        on_main=False,
    )


@mcp.tool()
def get_disassembly(
    name: str, start: str = "0", count: int = 64, view: str | None = None
) -> str:
    """Disassemble a bounded window of a function.

    `start` is either an instruction index ('0', '64') or an address
    ('0x8001234' — the first instruction at or after it); `count` is how many
    instructions to return. The trailer reports the next index and the
    function's total, so paging a large function is `start = next index`.
    """
    s = str(start).strip()
    if s.lower().startswith("0x"):
        seek = f"_i = next((k for k, (_t, _a) in enumerate(_ins) if _a >= {_addr(s)}), len(_ins))\n"
    else:
        seek = f"_i = {int(s, 0)}\n"
    return _exec(
        f"f = _resolve({name!r})\n"
        "f.analysis_skipped = False; bv.update_analysis_and_wait()\n"
        "_ins = list(f.instructions)\n" + seek + f"_sel = _ins[_i:_i + {int(count)}]\n"
        "for _t, _a in _sel:\n"
        "    print(f'{_a:08x}  ' + ''.join(str(x) for x in _t))\n"
        "print(f'-- next index {_i + len(_sel)} of {len(_ins)} instructions')",
        view,
        on_main=False,
    )


@mcp.tool()
def get_bytes(address: str, length: int = 64, view: str | None = None) -> str:
    """Hexdump `length` bytes at an address (capped at 4096 per call)."""
    n = max(0, min(int(length), 4096))
    return _exec(
        f"_a = {_addr(address)}\n"
        f"_d = bv.read(_a, {n})\n"
        f"if not _d: raise ValueError(f'nothing readable at {{_a:#x}}')\n"
        "for _o in range(0, len(_d), 16):\n"
        "    _row = _d[_o:_o + 16]\n"
        "    _hex = ' '.join(f'{c:02x}' for c in _row)\n"
        "    _txt = ''.join(chr(c) if 32 <= c < 127 else '.' for c in _row)\n"
        "    print(f'{_a + _o:08x}  {_hex:<47}  {_txt}')\n"
        f"if len(_d) < {n}: print(f'-- only {{len(_d)}} of {n} bytes readable')",
        view,
    )


@mcp.tool()
def get_symbol_at(address: str, view: str | None = None) -> dict | None:
    """Return the symbol defined at an address, or null if there is none.

    Returns {'name', 'raw_name', 'address', 'type', 'binding'}.
    """
    return _eval(
        f"(lambda s: s and {{'name': s.name, 'raw_name': s.raw_name,"
        " 'address': hex(s.address), 'type': s.type.name,"
        f" 'binding': s.binding.name}})(bv.get_symbol_at({_addr(address)}))",
        view,
    )


@mcp.tool()
def get_address_by_symbol(name: str, view: str | None = None) -> list:
    """Look up symbols by exact name; returns [{name, address, type}] (may be empty)."""
    return _eval(
        f"[{{'name': s.name, 'address': hex(s.address), 'type': s.type.name}}"
        f" for s in bv.get_symbols_by_name({name!r}) or []]",
        view,
    )


@mcp.tool()
def get_xrefs_to(address: str, view: str | None = None) -> dict:
    """Get code and data cross-references to an address.

    Returns {'address', 'code_references': [{function, address}],
    'data_references': [address]}.
    """
    a = _addr(address)
    return _eval(
        f"{{'address': hex({a}),"
        f" 'code_references': [{{'function': r.function.name if r.function else None,"
        f" 'address': hex(r.address)}} for r in bv.get_code_refs({a})],"
        f" 'data_references': [hex(x) for x in bv.get_data_refs({a})]}}",
        view,
    )


# --------------------------------------------------------------------------
# mutations (proxy, wrapped in an undoable transaction)
# --------------------------------------------------------------------------
@mcp.tool()
def rename_function(name_or_address: str, new_name: str, view: str | None = None) -> str:
    """Rename a function identified by name or address."""
    return _exec(
        f"f = _resolve({name_or_address!r})\n"
        "with bv.undoable_transaction():\n"
        f"    old = f.name; f.name = {new_name!r}\n"
        "print(f'Renamed {old} -> {f.name}')",
        view,
    )


@mcp.tool()
def rename_data(address: str, new_name: str, view: str | None = None) -> str:
    """Set or rename the symbol at a data address."""
    return _exec(
        f"with bv.undoable_transaction():\n"
        f"    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol,"
        f" {_addr(address)}, {new_name!r}))\n"
        f"print('ok')",
        view,
    )


@mcp.tool()
def define_user_symbol(
    address: str,
    name: str,
    type: str = "DataSymbol",
    raw_name: str | None = None,
    view: str | None = None,
) -> str:
    """Define a user symbol at an address, choosing its symbol type.

    `type` is a SymbolType name: DataSymbol (default), FunctionSymbol,
    ImportAddressSymbol, ImportedFunctionSymbol, ImportedDataSymbol,
    ExternalSymbol, LibraryFunctionSymbol, SymbolicFunctionSymbol,
    LocalLabelSymbol. `raw_name` sets the mangled name (defaults to `name`);
    note the view may then display the raw name rather than `name`, so leave
    it unset unless you specifically want a mangled form recorded.
    `rename_data` is the DataSymbol-only shorthand for this.

    A user symbol outranks an auto one at the same address, so this also
    overrides analysis-assigned names. Returns the symbol now in effect.
    """
    return _exec(
        f"_t = getattr(bn.SymbolType, {type!r}, None)\n"
        f"if _t is None: raise ValueError('unknown symbol type: ' + {type!r}\n"
        "    + '; have: ' + ', '.join(t.name for t in bn.SymbolType))\n"
        f"_sym = bn.Symbol(_t, {_addr(address)}, {name!r}"
        + (f", raw_name={raw_name!r}" if raw_name is not None else "")
        + ")\n"
        "with bv.undoable_transaction():\n"
        "    bv.define_user_symbol(_sym)\n"
        f"_now = bv.get_symbol_at({_addr(address)})\n"
        "print(f'{_now.type.name} {_now.name} at {_now.address:#x}'"
        f" if _now else 'no symbol at {_addr(address):#x} after define')",
        view,
    )


@mcp.tool()
def undefine_auto_symbol(address: str, view: str | None = None) -> str:
    """Remove the analysis-assigned (auto) symbol at an address.

    Errors if the symbol there is user-defined — that one is removed by
    defining a different user symbol over it, not by this call. Reports which
    symbol, if any, is in effect afterwards; analysis may reinstate an auto
    symbol later.
    """
    a = _addr(address)
    return _exec(
        f"_sym = bv.get_symbol_at({a})\n"
        f"if _sym is None: raise ValueError('no symbol at {a:#x}')\n"
        "if not _sym.auto:\n"
        "    raise ValueError(f'symbol {_sym.name} at {_sym.address:#x} is "
        "user-defined, not auto')\n"
        "_name = _sym.name\n"
        "with bv.undoable_transaction():\n"
        "    bv.undefine_auto_symbol(_sym)\n"
        f"_now = bv.get_symbol_at({a})\n"
        "print(f'Removed auto symbol {_name}; now: '"
        " + (f'{_now.type.name} {_now.name}' if _now else 'no symbol'))",
        view,
    )


@mcp.tool()
def rename_variable(
    function: str, old_name: str, new_name: str, view: str | None = None
) -> str:
    """Rename a local variable (or parameter) of a function.

    `function` is a name or address. Fails with the function's variable
    names when `old_name` doesn't match any of them. Waits for reanalysis
    (a user-var rename only materializes then) and confirms from a fresh
    read of the function.
    """
    return _exec(
        f"f = _resolve({function!r})\n"
        "_vars = list(f.vars)\n"
        "_vars += [v for v in getattr(f, 'parameter_vars', []) if v not in _vars]\n"
        f"_v = next((v for v in _vars if v.name == {old_name!r}), None)\n"
        "if _v is None:\n"
        f"    raise ValueError('no variable ' + {old_name!r} + ' in ' + f.name\n"
        "                     + '; have: ' + ', '.join(v.name for v in _vars))\n"
        "with bv.undoable_transaction():\n"
        f"    f.create_user_var(_v, _v.type, {new_name!r})\n"
        "f.reanalyze(); bv.update_analysis_and_wait()\n"
        "_names = [v.name for v in bv.get_functions_at(f.start)[0].vars]\n"
        f"assert {new_name!r} in _names, 'rename did not apply: ' + repr(_names)\n"
        f"print('Renamed ' + {old_name!r} + ' -> ' + {new_name!r} + ' in ' + f.name)",
        view,
        on_main=False,
    )


@mcp.tool()
def rename_variables(
    function: str, renames: dict[str, str], view: str | None = None
) -> str:
    """Rename several local variables (or parameters) of a function at once.

    `renames` maps old name -> new name. Every name must match, or nothing is
    applied and the error lists the function's variables — a partial batch is
    worse than none. Waits for reanalysis and confirms from a fresh read.
    """
    return _exec(
        f"f = _resolve({function!r})\n"
        f"_renames = {dict(renames)!r}\n"
        "_vars = list(f.vars)\n"
        "_vars += [v for v in getattr(f, 'parameter_vars', []) if v not in _vars]\n"
        "_by_name = {v.name: v for v in _vars}\n"
        "_missing = [n for n in _renames if n not in _by_name]\n"
        "if _missing:\n"
        "    raise ValueError('no variable(s) ' + ', '.join(_missing) + ' in '\n"
        "                     + f.name + '; have: ' + ', '.join(_by_name))\n"
        "with bv.undoable_transaction():\n"
        "    for _old, _new in _renames.items():\n"
        "        _v = _by_name[_old]\n"
        "        f.create_user_var(_v, _v.type, _new)\n"
        "f.reanalyze(); bv.update_analysis_and_wait()\n"
        "_names = [v.name for v in bv.get_functions_at(f.start)[0].vars]\n"
        "_failed = [n for n in _renames.values() if n not in _names]\n"
        "assert not _failed, 'renames did not apply: ' + repr(_failed)\n"
        "print(f'Renamed {len(_renames)} variables in {f.name}')",
        view,
        on_main=False,
    )


@mcp.tool()
def define_function(
    address: str, platform: str | None = None, view: str | None = None
) -> str:
    """Create a user function at an address (like "Make Function" in the UI).

    `platform` names a non-default platform for the target (e.g. 'thumb2' on a
    Cortex-M binary); omitted, the view's platform is used. Waits for the
    analysis it kicks off and reports the resulting function's range.
    """
    plat = "bv.platform" if not platform else f"bn.Platform[{platform!r}]"
    return _exec(
        f"with bv.undoable_transaction():\n"
        f"    bv.create_user_function({_addr(address)}, {plat})\n"
        "bv.update_analysis_and_wait()\n"
        f"_f = bv.get_function_at({_addr(address)})\n"
        f"if _f is None: raise ValueError('no function created at {_addr(address):#x}')\n"
        "print(f'{_f.name} at {_f.start:#x}, {_f.total_bytes} bytes, "
        "{len(list(_f.basic_blocks))} blocks')",
        view,
        on_main=False,
    )


@mcp.tool()
def undefine_function(name_or_address: str, view: str | None = None) -> str:
    """Remove a function definition (like "Undefine Function" in the UI).

    Removes the user function at that address; an auto-discovered function is
    removed too, though analysis may recreate it if something still calls it.
    """
    return _exec(
        f"f = _resolve({name_or_address!r})\n"
        "_name, _start = f.name, f.start\n"
        "with bv.undoable_transaction():\n"
        "    bv.remove_user_function(f)\n"
        "    if bv.get_function_at(_start) is not None:\n"
        "        bv.remove_function(bv.get_function_at(_start))\n"
        "bv.update_analysis_and_wait()\n"
        "_left = bv.get_function_at(_start)\n"
        "print(f'Removed {_name} at {_start:#x}'"
        " if _left is None else f'{_name} still defined at {_start:#x}"
        " (recreated by analysis)')",
        view,
        on_main=False,
    )


@mcp.tool()
def set_data_type(address: str, type: str, view: str | None = None) -> str:
    """Define (or retype) a data variable at an address.

    `type` is a C type string: a builtin ('uint32_t', 'char[16]'), a
    previously defined type name, or a pointer to either. Returns the
    applied type and size.
    """
    return _exec(
        f"_t = bv.parse_type_string({type!r})[0]\n"
        f"with bv.undoable_transaction():\n"
        f"    bv.define_user_data_var({_addr(address)}, _t)\n"
        f"_v = bv.get_data_var_at({_addr(address)})\n"
        "print(f'{_v.type} at {_v.address:#x} (size {_v.type.width})')",
        view,
        on_main=False,
    )


@mcp.tool()
def set_comment(address: str, comment: str, view: str | None = None) -> str:
    """Set a comment at an address (empty string clears it)."""
    return _exec(
        f"with bv.undoable_transaction():\n"
        f"    bv.set_comment_at({_addr(address)}, {comment!r})\n"
        f"print('ok')",
        view,
    )


@mcp.tool()
def get_comment(address: str, view: str | None = None) -> str:
    """Get the comment at an address."""
    return _eval(f"bv.get_comment_at({_addr(address)})", view)


@mcp.tool()
def set_function_comment(
    name_or_address: str, comment: str, view: str | None = None
) -> str:
    """Set the comment on a function."""
    return _exec(
        f"f = _resolve({name_or_address!r})\n"
        f"with bv.undoable_transaction():\n"
        f"    f.comment = {comment!r}\n"
        f"print('ok')",
        view,
    )


@mcp.tool()
def get_function_comment(name_or_address: str, view: str | None = None) -> str:
    """Get the comment on a function."""
    return _exec(f"print(_resolve({name_or_address!r}).comment)", view)


@mcp.tool()
def patch_bytes(address: str, hex_data: str, view: str | None = None) -> str:
    """Patch bytes at an address. `hex_data` is a hex string, e.g. '90 90' or '9090'."""
    return _exec(
        f"data = bytes.fromhex({hex_data!r}.replace(' ', ''))\n"
        f"with bv.undoable_transaction():\n"
        f"    n = bv.write({_addr(address)}, data)\n"
        f"print(f'Wrote {{n}} bytes')",
        view,
    )


@mcp.tool()
def list_types(
    filter: str = "", offset: int = 0, limit: int = 100, view: str | None = None
) -> list:
    """List defined types (structs, enums, typedefs) with kind and size.

    `filter` is a case-insensitive substring match on the type name; empty
    lists everything. User-defined types sort first.
    """
    return _eval(
        "sorted([{'name': str(n), 'kind': str(t.type_class.name),"
        " 'size': t.width, 'user': any(str(n) == str(u) for u in bv.type_names)}"
        " for n, t in bv.types.items()"
        f" if {filter!r}.lower() in str(n).lower()],"
        " key=lambda d: d['name'])"
        f"[{offset}:{offset + limit}]",
        view,
    )


@mcp.tool()
def get_type(name: str, view: str | None = None) -> str:
    """Dump a type's full definition (struct members with offsets, enum values)."""
    return _exec(
        f"_t = bv.get_type_by_name({name!r})\n"
        f"if _t is None: raise ValueError('type not found: ' + {name!r})\n"
        "if callable(getattr(_t, 'target', None)):\n"
        "    _t = _t.target(bv) or _t\n"
        "_members = getattr(_t, 'members', None)\n"
        "if _members:\n"
        f"    print(f'{{_t}} {name} {{{{  // size {{_t.width}}')\n"
        "    for m in _members:\n"
        "        if hasattr(m, 'offset'):\n"
        "            print(f'  /* {m.offset:#06x} */ {m.type} {m.name};')\n"
        "        else:\n"
        "            print(f'  {m.name} = {m.value:#x},')\n"
        "    print('}')\n"
        "else:\n"
        f"    print(f'typedef {{_t}} {name};  // size {{_t.width}}')",
        view,
    )


@mcp.tool()
def define_types(c_source: str, view: str | None = None) -> str:
    """Define types in the binary from C source (structs, enums, typedefs).

    Parses `c_source` with the view's platform parser and registers every type
    it declares. Returns the defined names with their sizes. Runs off the UI
    thread so the analysis update is awaited and later reads see the new types.
    Note: firmware built with -fshort-enums packs enums to 1 byte; declare such
    fields as uint8_t rather than an enum type.
    """
    return _exec(
        f"_types = bv.platform.parse_types_from_source({c_source!r})\n"
        "with bv.undoable_transaction():\n"
        "    for _n, _t in _types.types.items():\n"
        "        bv.define_user_type(_n, _t)\n"
        "bv.update_analysis_and_wait()\n"
        "for _n, _t in _types.types.items():\n"
        "    print(f'{_n}: {_t} (size {_t.width})')",
        view,
        on_main=False,
    )


@mcp.tool()
def set_function_signature(
    name_or_address: str, signature: str, view: str | None = None
) -> str:
    """Set a function's type from a C prototype, e.g. 'int name(void* ctx, uint16_t flags)'.

    Waits for reanalysis and returns the applied signature, so the result
    reflects what the decompiler will actually show.
    """
    return _exec(
        f"f = _resolve({name_or_address!r})\n"
        f"_t = bv.parse_type_string({signature!r})[0]\n"
        "# parse_type_string bakes in an explicit cdecl convention, which the\n"
        "# renderer then prints as __convention(\"cdecl\"); rebuild without it so\n"
        "# the platform default applies and the signature displays clean.\n"
        "_t = bn.Type.function(_t.return_value, list(_t.parameters), None,\n"
        "                      _t.has_variable_arguments)\n"
        "with bv.undoable_transaction():\n"
        "    f.type = _t\n"
        "f.reanalyze(); bv.update_analysis_and_wait()\n"
        "print(bv.get_functions_at(f.start)[0].type)",
        view,
        on_main=False,
    )


# --------------------------------------------------------------------------
# escape hatch
# --------------------------------------------------------------------------
@mcp.tool()
def run_python(code: str, view: str | None = None, on_main: bool = True) -> str:
    """Execute arbitrary Python inside Binary Ninja and return captured output.

    `bv` is bound to the given view (or the only open one). `bn` is the
    binaryninja module. `_resolve(name_or_addr)` returns a function. The
    namespace persists across calls. A bare expression returns its repr; use
    print() otherwise. Runs on the UI thread by default; pass `on_main=False`
    if your code calls `update_analysis_and_wait` — it is a silent no-op on
    the UI thread, so waits only work off-main.
    """
    return _exec(code, view, on_main)


@mcp.tool()
def run_script(path: str, view: str | None = None) -> str:
    """Read a local .py file and execute it inside Binary Ninja (see run_python)."""
    with open(path, "r", encoding="utf-8") as fh:
        return _exec(fh.read(), view)


if __name__ == "__main__":
    mcp.run()
