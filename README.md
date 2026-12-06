# Binary Ninja RPC

An always-on [rpyc](https://rpyc.readthedocs.io/) server that lives inside
Binary Ninja, plus a thin MCP bridge. Instead of defining an endpoint per
operation on both sides, the server exposes the live view and a persistent-namespace
`execute` escape hatch — new capabilities are just Python you send over.

## Architecture

```
MCP client ──stdio/MCP──▶ mcp_bridge.py ──rpyc/TCP──▶ __init__.py (in Binja) ──▶ BN API
```

- **`plugin/__init__.py`** — the plugin. Starts an rpyc `ThreadedServer` at load
  (loopback, port 18812 by default). Three primitives:
  - `list_views()` / `get_view(name=None)` — discover / grab open tabs (main thread)
  - `eval_json(code, view, on_main=False)` — evaluate an expression, return its
    JSON value; the loop runs in-process, so bulk sweeps don't pay per-object
    round trips. Off the main thread by default (BinaryView reads are thread-safe).
  - `execute(code, view, on_main=True)` — run arbitrary statements with `bv`
    bound; captured output returned. On the main thread so edits stay undoable.
- **`mcp/mcp_bridge.py`** — FastMCP stdio server. Tools pick a mode by need:
  - shallow view ops (rename/comment/patch/lookup) → server-side statements via
    `execute`, wrapped in an undoable transaction
  - bulk lists/searches (`list_methods`, `list_strings`, `get_xrefs_to`, …) →
    `eval_json`
  - `run_python` / `run_script` → the escape hatch

Both the plugin namespace and every tool get `_resolve(name_or_address)`, which
returns a function by name or address (exact, then substring, then hex/decimal).

## MCP tools

Reads: `list_views` (`[filename]`), `get_binary_status`,
`get_entry_points`, `list_methods` (`[{name, address, raw_name}]`),
`search_functions_by_name`, `list_imports`, `list_exports`, `list_sections`,
`list_segments`, `list_strings`, `list_strings_filter`, `list_data_items`,
`function_at`, `decompile_function`, `get_il` (hlil/mlil/llil, optional SSA),
`get_disassembly` (bounded window: instruction index or address + count, with
a next-index trailer for paging), `get_bytes` (hexdump, ≤4096 bytes),
`get_symbol_at` / `get_address_by_symbol`,
`get_xrefs_to` (`{address, code_references, data_references}`), `get_comment`,
`get_function_comment`.

Mutations (undoable): `rename_function`, `rename_data` (DataSymbol
shorthand for `define_user_symbol`), `define_user_symbol` (any SymbolType),
`undefine_auto_symbol`, `rename_variable`
(locals/parameters), `rename_variables` (batch, all-or-nothing),
`define_function` / `undefine_function`, `set_comment`,
`set_function_comment`, `patch_bytes`.

Files: `open_file` (opens a binary or `.bndb` in a new tab and returns its
view name; the path is resolved where Binary Ninja runs).

Escape hatch: `run_python`, `run_script`.

Every tool takes an optional `view` (a filename from `list_views`, or a
unique substring of one). Omitted, it targets the only open view; with
several open the call fails with the list of candidates. There is no
server-side "current view", and GUI focus is never consulted — nothing
outside a call (changing tabs, another client) can retarget it. This surface
is a field-for-field superset of the legacy HTTP MCP server it replaces.

View discovery hops (`UIContext`, view frames) are Qt and run on the main
thread via `execute_on_main_thread_and_wait`; `BinaryView` and below are
thread-safe. `execute` also runs on the main thread so remote edits order
cleanly with the user's own and stay undoable.

## Setup

1. Install rpyc into Binary Ninja's Python: `pip install rpyc` (Binja will also
   prompt via the `dependencies` in `plugin.json`).
2. Copy/symlink this folder into your Binary Ninja plugins directory.
3. Restart Binja. The server auto-starts (toggle via the *Binja RPC* menu or
   the `binjaRpc.autostart` setting).

## MCP client config

```json
{
  "mcpServers": {
    "binja-rpc": {
      "command": "python",
      "args": ["/path/to/binja-tiny-mcp/mcp/mcp_bridge.py"]
    }
  }
}
```

The bridge needs `rpyc` and `mcp` in whatever Python runs it.

## Direct use (no MCP)

```python
import rpyc
c = rpyc.connect("127.0.0.1", 18812, config={"allow_all_attrs": True})
print(c.root.list_views())
print(c.root.execute("hex(bv.start)"))
bv = c.root.get_view()          # only open view (pass a name if several)
print(len(list(bv.functions)))  # note: proxied iteration is chatty
```

## Security

`execute` is unauthenticated arbitrary code execution in your Binary Ninja
process. Keep it bound to `127.0.0.1`. Do not expose it to untrusted networks.
