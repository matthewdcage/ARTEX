#!/usr/bin/env python3
"""Write browser_mcp.sql from the browser MCP image's own tools/list.

A panel under ARTEX_SANDBOX=required cannot start a stdio MCP, so it never writes
the two rows that make the browser visible to an agent: the agent_visibility grant,
and the mcp_tools_cache rows the MCP page lists. This script reads the tool list off
the same image the runner starts for a task, and emits SQL that re-creates both.

Requires Docker and the image built from Dockerfile.mcp-browser.

  python3 docs/task-templates/browser_mcp.py artex-mcp-browser:local \
      -- docs/task-templates/browser_mcp.sql
"""
import json
import subprocess
import sys

SERVER = "browser"
AGENTS = None  # every agent, the convention the panel uses for an MCP it can reach
IMAGE = "artex-mcp-browser:local"
OUT = "browser_mcp.sql"

args = sys.argv[1:]
if args and not args[0].startswith("--"):
    IMAGE = args[0]
if "--" in args:
    OUT = args[args.index("--") + 1]

proc = subprocess.Popen(
    ["docker", "run", "-i", "--rm", "--entrypoint", "/usr/local/bin/playwright-mcp",
     IMAGE, "--headless", "--browser", "chromium"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    bufsize=1, text=True)


def send(obj):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()


def recv(want, limit=500):
    for _ in range(limit):
        line = proc.stdout.readline()
        if not line:
            raise SystemExit("the browser MCP closed the pipe before answering")
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("id") == want:
            return msg
    raise SystemExit("no response to request id %d" % want)


send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2024-11-05", "capabilities": {},
    "clientInfo": {"name": "artex-browser-mcp-sql", "version": "1"}}})
recv(1)
send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
tools = recv(2)["result"]["tools"]
proc.stdin.close()
proc.wait(timeout=60)

bad = [t["name"] for t in tools
       if any(ord(c) > 126 or ord(c) < 32 for c in t.get("description", ""))]
if bad:
    raise SystemExit("non-ASCII tool descriptions, refusing to write mojibake into the "
                     "database: " + ", ".join(bad))


def lit(text):
    return "'" + text.replace("'", "''") + "'"


prefix = "mcp__%s__" % SERVER
out = [
    "-- Browser MCP visibility and tool cache, for a panel under a required sandbox.",
    "--",
    "-- Part of the task template pack: the templates that browse need a worker that can",
    "-- actually see a browser. Two things are missing on such a panel, and neither is",
    "-- created by a migration or by the panel itself, because the panel refuses to start a",
    "-- stdio MCP outside a task:",
    "--",
    "--   * the agent_visibility grant, without which an agent is handed no browser tools and",
    "--     runs a browsing task with curl alone;",
    "--   * the mcp_tools_cache rows, without which the MCP page lists the browser as having",
    "--     no tools even while tasks browse it.",
    "--",
    "-- The mcp_servers row itself is yours to make in the UI, not here: its env column is",
    "-- stored encrypted with the panel's own key, and the image is chosen by the runner's",
    "-- MCP runtime profile rather than by that row. This file expects the row to exist, and",
    "-- does nothing at all if it does not.",
    "--",
    "-- Idempotent. The grant is inserted or re-enabled, and the cached list is replaced",
    "-- wholesale, so re-running it after a browser image update is the way to refresh it.",
    "--",
    "--   docker build -f Dockerfile.mcp-browser -t artex-mcp-browser:local .",
    "--   python3 docs/task-templates/browser_mcp.py artex-mcp-browser:local \\",
    "--       -- docs/task-templates/browser_mcp.sql",
    "--   docker exec -i artex-postgres-1 psql -U artex -d artex \\",
    "--       < docs/task-templates/browser_mcp.sql",
    "",
    "begin;",
    "",
    "create temporary table _browser on commit drop as",
    "  select id from mcp_servers where name = %s and transport = 'stdio';" % lit(SERVER),
    "",
    "-- One grant per agent, the whole server rather than single tools, which is what",
    "-- discovery writes for an MCP the panel can reach itself. Narrow it in the UI if an",
    "-- agent should not browse.",
    "insert into agent_visibility",
    "  (agent_id, resource_kind, resource_id, mcp_tool_name, enabled)",
    "  select a.id, 'mcp', b.id, '', true from agents a cross join _browser b",
    "  on conflict (agent_id, resource_kind, resource_id, mcp_tool_name)",
    "  do update set enabled = true;",
    "",
    "-- The tool list, exactly as discovery writes it: the name prefixed the way the panel",
    "-- prefixes every MCP tool, and the description. The schema column is left as the panel",
    "-- leaves it, because the panel reads name and description from here and takes the",
    "-- argument schema from the live MCP session when a task calls a tool.",
    "delete from mcp_tools_cache where server_id in (select id from _browser);",
    "",
]

for tool in tools:
    out.append("insert into mcp_tools_cache (server_id, tool_name, description)")
    out.append("  select b.id, %s, %s from _browser b;"
               % (lit(prefix + tool["name"]), lit(tool.get("description") or "")))
    out.append("")

out += [
    "select count(*) as browser_grants from agent_visibility v",
    "  join _browser b on b.id = v.resource_id and v.mcp_tool_name = '';",
    "select count(*) as cached_browser_tools from mcp_tools_cache c",
    "  join _browser b on b.id = c.server_id;",
    "",
    "commit;",
    "",
]

text = "\n".join(out)
with open(OUT, "w") as fh:
    fh.write(text)
print("%d tools, %d bytes -> %s" % (len(tools), len(text), OUT))
