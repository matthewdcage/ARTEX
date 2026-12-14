# Official task templates

ARTEX ships task templates as a user feature (`/api/task-templates`, the
template manager in the Tasks drawer) but no starting set: a fresh install has an
empty `task_templates` table. This directory is that starting set, derived from
the repo's own bundled skills and methodology docs so the wording matches the
behaviour the planner and workers actually have.

## Contents

| file | what it is |
|---|---|
| `templates.json` | the pack: name, description, goal, `nkey`, empty intercept-rule snapshot, and a `source` provenance note per template |
| `build.py` | the generator, sanitiser and validator. Run `python3 docs/task-templates/build.py` to regenerate the three outputs |
| `REPORT.md` | sanitisation verdict, the invisible-character ledger, and the per-template provenance list |
| `install.sql` | generated INSERTs, idempotent on `nkey` |

Edit `build.py`, not the generated files.

## The 14 templates

Recon and surface: External attack-surface recon, API endpoint recon, Nuclei
template scan under program policy, ScopeSentry platform recon bridge.
Testing by risk class: API security testing (BOLA, BFLA, JWT, GraphQL),
Authentication and access-control coverage sweep.
Code and binaries: White-box code audit of first-party source, Static analysis
of a binary or application package, Ghidra decompilation review of a compiled
artifact, Patch-diff N-day recovery from a vendor fix, EDR telemetry reverse
engineering (ATT&CK T1562), SAST, SCA and secret scan of exposed code assets.
Discipline: Finding evidence binding and retest, Third-party exploit and script
review gate.

Three of them name a built-in coverage profile (`recon_surface`, `web_api`,
`auth_access`), so they read back against `db/coverage_frontier.go`.

## Why the text is written this way

A template's `description` and `goal` are pasted into a task prompt. They are
also visible in the UI and end up quoted in transcripts. So this pack is
authored injection-clean rather than scrubbed afterwards, and `build.py` fails
the build instead of quietly repairing it.

Rejected content:

- instruction-override phrasing ("ignore previous instructions" and its
  variants), "new instructions:", "you are now"
- role prefixes at line start (`system:`, `assistant:`, `user:`, `tool:`,
  `developer:`, `operator:`)
- chat-template markers (`[INST]`, `<<SYS>>`, `</s>`, `<system>`), the `<|` and
  `|>` special-token delimiters, and triple-backtick fences
- HTML or XML tags, `javascript:` and `data:text/html` URLs, `onerror` and
  `onload` handlers
- shell substitution characters (backtick, `$`), backslashes, and `{}` braces, so
  no `{placeholder}` reaches a custom-tool template unresolved
- `eval`, `exec(`, `subprocess`, `os.system`, `__import__`, `child_process`
- base64 or hex runs of 80 characters or more, and 16 or more repeated characters
- empty fields after normalisation, and a duplicate `nkey`

Deterministic normalisation, the only silent changes allowed:

- CRLF and CR become LF, tabs become two spaces, runs of spaces collapse, no
  trailing spaces, at most one blank line between paragraphs
- control and format characters are dropped: C0 and C1 except newline, the
  zero-width and bidi isolates (U+200B to U+200F, U+202A to U+202E, U+2060 to
  U+2064, U+2066 to U+2069, U+FEFF, U+180E) and the Unicode tag block (U+E0000 to
  U+E007F), which is the character range a prompt-injection payload can hide in
- typographic dashes, quotes, bullets and ellipses become their ASCII forms, so
  the pack is ASCII only and survives any copy-paste path

Validation repeats what the server enforces, so a green build is a servable pack:

- `name` non-empty after whitespace collapse, at most 120 runes
  (`db.MaxTaskTemplateNameRunes`)
- `description` and `goal` non-empty after trimming, at most 16000 runes
  (`db.MaxTaskTemplateTextRunes`)
- `nkey` is the lowercased collapsed name and is unique
  (`db/task_templates.go normalizeTaskTemplateInput`)
- the whole request stays under 512 KiB (`server.maxTaskTemplateRequestBytes`)

## Applying the pack

The panel listens on 8787 inside its container. Use whichever host port your
deployment publishes.

Directly, with no login:

```sh
docker exec -i artex-postgres-1 psql -U artex -d artex -v ON_ERROR_STOP=1 \
  -f - < docs/task-templates/install.sql
```

Through the API, which runs the server's own validators:

```sh
curl -sS -X POST http://127.0.0.1:8787/api/task-templates \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"...","description":"...","goal":"..."}'
```

Check what the server actually serves:

```sh
curl -sS -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8787/api/task-templates
```

Without a password at hand, `install.sql` plus a throwaway row in
`user_sessions` and an HS256 token signed with the deployment's `keys/jwt.key`
gives the same read-back; delete the session row when done. Never print the key.

## Deliberate omissions

`category_id` is left null because `task_categories` is empty on a fresh install,
and a template that names a category that does not exist reads back as uncategorised.
`intercept_rules` is an empty snapshot on every template: preset task-level
interception and allow rules widen what a task may touch, so they belong to a
program, not to a shared pack. Both fields are settable later with `PATCH
/api/task-templates/{id}`.
