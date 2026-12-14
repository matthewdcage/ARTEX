-- Browser MCP visibility and tool cache, for a panel under a required sandbox.
--
-- Part of the task template pack: the templates that browse need a worker that can
-- actually see a browser. Two things are missing on such a panel, and neither is
-- created by a migration or by the panel itself, because the panel refuses to start a
-- stdio MCP outside a task:
--
--   * the agent_visibility grant, without which an agent is handed no browser tools and
--     runs a browsing task with curl alone;
--   * the mcp_tools_cache rows, without which the MCP page lists the browser as having
--     no tools even while tasks browse it.
--
-- The mcp_servers row itself is yours to make in the UI, not here: its env column is
-- stored encrypted with the panel's own key, and the image is chosen by the runner's
-- MCP runtime profile rather than by that row. This file expects the row to exist, and
-- does nothing at all if it does not.
--
-- Idempotent. The grant is inserted or re-enabled, and the cached list is replaced
-- wholesale, so re-running it after a browser image update is the way to refresh it.
--
--   docker build -f Dockerfile.mcp-browser -t artex-mcp-browser:local .
--   python3 docs/task-templates/browser_mcp.py artex-mcp-browser:local \
--       -- docs/task-templates/browser_mcp.sql
--   docker exec -i artex-postgres-1 psql -U artex -d artex \
--       < docs/task-templates/browser_mcp.sql

begin;

create temporary table _browser on commit drop as
  select id from mcp_servers where name = 'browser' and transport = 'stdio';

-- One grant per agent, the whole server rather than single tools, which is what
-- discovery writes for an MCP the panel can reach itself. Narrow it in the UI if an
-- agent should not browse.
insert into agent_visibility
  (agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
  select a.id, 'mcp', b.id, '', true from agents a cross join _browser b
  on conflict (agent_id, resource_kind, resource_id, mcp_tool_name)
  do update set enabled = true;

-- The tool list, exactly as discovery writes it: the name prefixed the way the panel
-- prefixes every MCP tool, and the description. The schema column is left as the panel
-- leaves it, because the panel reads name and description from here and takes the
-- argument schema from the live MCP session when a task calls a tool.
delete from mcp_tools_cache where server_id in (select id from _browser);

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_close', 'Close the browser and all open tabs.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_resize', 'Resize the browser window' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_console_messages', 'Returns all console messages' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_handle_dialog', 'Handle a dialog' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_emulate_media', 'Emulate CSS media features for the page, for example switch between the light and dark color scheme. Omitted parameters are left unchanged; null clears an override.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_evaluate', 'Evaluate JavaScript expression on page or element' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_file_upload', 'Upload one or multiple files' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_drop', 'Drop files or MIME-typed data onto an element, as if dragged from outside the page. At least one of "paths" or "data" must be provided.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_find', 'Search the accessibility snapshot of the current page for text or a regular expression. Returns matching snapshot nodes with a few lines of surrounding context (like search snippets), each shown under its path from the root of the tree, which is cheaper than capturing the whole snapshot when you only need to locate an element and its ref.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_fill_form', 'Fill multiple form fields' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_press_key', 'Press a key on the keyboard' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_type', 'Type text into editable element' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_navigate', 'Navigate to a URL' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_navigate_back', 'Go back to the previous page in the history' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_network_requests', 'Returns a numbered list of network requests since loading the page. Use browser_network_request with the number to get full details.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_network_request', 'Returns full details (headers and body) of a single network request, or a single part if `part` is set. Use the number from browser_network_requests.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_run_code_unsafe', 'Run a Playwright code snippet. Unsafe: executes arbitrary JavaScript in the Playwright server process and is RCE-equivalent.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_take_screenshot', 'Take a screenshot of the current page. Use browser_snapshot for actions by default. With the vision capability enabled, use screenshot coordinates with the coordinate-based mouse tools for elements not exposed in the accessibility snapshot.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_snapshot', 'Capture accessibility snapshot of the current page, this is better than screenshot' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_click', 'Perform click on a web page' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_drag', 'Perform drag and drop between two elements' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_hover', 'Hover over element on page' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_select_option', 'Select an option in a dropdown' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_tabs', 'List, create, close, or select a browser tab.' from _browser b;

insert into mcp_tools_cache (server_id, tool_name, description)
  select b.id, 'mcp__browser__browser_wait_for', 'Wait for text to appear or disappear or a specified time to pass. When both text and textGone are provided, waits for the first one to happen' from _browser b;

select count(*) as browser_grants from agent_visibility v
  join _browser b on b.id = v.resource_id and v.mcp_tool_name = '';
select count(*) as cached_browser_tools from mcp_tools_cache c
  join _browser b on b.id = c.server_id;

commit;
