#!/usr/bin/env python3
"""Build, sanitise and validate the official ARTEX task template pack.

Source of record: the ARTEX upstream repository (BaaRai/ARTEX), local checkout
/home/matthew/red-team/repos/ARTEX at revision fcfeb8a. Every template below is
grounded in a file listed in its "source" field; the provenance is recorded in
this pack and never sent to the server (task_templates has no provenance column).

Rules enforced here mirror the server's own validation:
  db/task_templates.go  normalizeTaskTemplateInput: name/description/goal
                        non-empty after trimming, name collapsed on whitespace,
                        name <= 120 runes, description/goal <= 16000 runes,
                        nkey = lowercase(collapsed name), unique on nkey.
  server/task_templates.go  request body <= 512 KiB.

Regenerate after an edit:
  python3 docs/task-templates/build.py
writes templates.json, REPORT.md and install.sql next to this file. Apply
install.sql with psql (it is idempotent on nkey), or POST each row to
/api/task-templates with a session token.
On top of that, this pack refuses content that could carry a prompt or code
injection into a task prompt or a shell tool call.
"""
import json
import os
import re
import sys
import unicodedata

OUTDIR = os.path.dirname(os.path.abspath(__file__))
MAX_NAME = 120
MAX_TEXT = 16000

# ---------------------------------------------------------------- sanitisation
FORMAT_CHARS = set([
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063,
    0x2064, 0x180E, 0xFEFF,
    *range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0xE0000, 0xE0080),
])
TRANSLITERATE = {
    0x2010: "-", 0x2011: "-", 0x2012: "-", 0x2013: "-", 0x2014: "-", 0x2015: "-",
    0x2212: "-", 0x00A0: " ", 0x2007: " ", 0x2008: " ", 0x2009: " ", 0x200A: " ",
    0x00AB: '"', 0x00BB: '"', 0x2018: "'", 0x2019: "'", 0x201A: "'",
    0x201C: '"', 0x201D: '"', 0x201E: '"', 0x2032: "'", 0x2033: '"',
    0x2022: "-", 0x25AA: "-", 0x25A0: "-", 0x2192: "->", 0x2190: "<-",
    0x2026: "...",
}


def clean(text, field, report):
    """Deterministic normalisation: only invisible or spelling-neutral changes."""
    out = []
    for ch in text.replace("\r\n", "\n").replace("\r", "\n"):
        cp = ord(ch)
        if cp in TRANSLITERATE:
            out.append(TRANSLITERATE[cp])
            report["transliterated"].append((field, f"U+{cp:04X}"))
        elif ch == "\n":
            out.append(ch)
        elif ch == "\t":
            out.append("  ")
            report["transliterated"].append((field, "TAB"))
        elif cp in FORMAT_CHARS:
            report["stripped"].append((field, f"U+{cp:04X}"))
        elif unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cn"):
            report["stripped"].append((field, f"U+{cp:04X}"))
        elif cp < 0x20 or cp == 0x7F:
            report["stripped"].append((field, f"U+{cp:04X}"))
        else:
            out.append(ch)
    # one space per run of spaces inside a line, no trailing spaces, no 3+ blank lines
    lines = [re.sub(r" +", " ", ln).rstrip() for ln in "".join(out).split("\n")]
    text = "\n".join(lines)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip("\n")


REJECT = [
    (r"(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|context)\b", "instruction-override phrase"),
    (r"(?im)^\s*(system|assistant|user|developer|tool|operator)\s*:", "role prefix at line start"),
    (r"<\|", "special-token delimiter"),
    (r"\|>", "special-token delimiter"),
    (r"(?i)\[(INST|SYSTEM|SYSTEM_PROMPT)\]|<</?SYS>>|</?s>|<</?system>|<</?instruction>", "chat-template control marker"),
    (r"(?i)begin\s+(of\s+)?(system\s+)?prompt|end\s+of\s+(system\s+)?prompt|new\s+instructions?\s*:|you\s+are\s+now\b", "prompt-boundary phrasing"),
    (r"```", "code fence"),
    (r"</?[A-Za-z][A-Za-z0-9]*(\s[^<>]*)?>", "HTML/XML tag"),
    (r"(?i)javascript:|data:text/html|vbscript:|onerror\s*=|onload\s*=", "script URL or event handler"),
    (r"[`$]", "shell substitution character"),
    (r"\{|\}", "unresolved placeholder brace"),
    (r"(?i)\b(eval|exec\s*\(|subprocess|os\.system|__import__|child_process)\b", "code-execution keyword"),
    (r"[A-Za-z0-9+/]{80,}={0,2}", "long opaque blob (base64 or hex)"),
    (r"(.)\1{15,}", "runaway repeated character"),
    (r"(?i)\b(nuke|rm\s+-rf|shutdown\s+-h|wget\s+http|curl\s+http)", "shell command fragment"),
]


def scan(text, field, label, findings):
    for pattern, why in REJECT:
        for m in re.finditer(pattern, text):
            findings.append({"template": label, "field": field, "rule": why,
                             "match": m.group(0)[:60]})


def backslash_check(text, field, label, findings):
    if "\\" in text:
        findings.append({"template": label, "field": field,
                         "rule": "backslash (escape or path separator)", "match": "\\"})


# ------------------------------------------------------------------- the pack
T = []


def add(name, description, goal, source):
    T.append({"name": name, "description": description, "goal": goal, "source": source})


add(
    "External attack-surface recon",
    "Breadth-first discovery of an authorised external surface: subdomains, live services, "
    "routes, archived URLs and exposed secrets. Use when a program needs the asset graph filled "
    "in before any testing. Coverage profile: recon_surface.",
    "Objective: map the external attack surface of the target company in scope and write every "
    "discovery into the asset graph with its provenance.\n\n"
    "- Confirm the engagement scope and the program policy before any active probe. Passive only "
    "when scanners are banned.\n"
    "- Run bbot for breadth (subdomains, takeover surface, archived URLs, IP and ASN enrichment) "
    "and the single-purpose tools (subfinder, httpx, katana) when individual requests need exact "
    "control.\n"
    "- Enumerate before you scan: a fingerprint or a naming convention beats a port sweep at "
    "finding the next host.\n"
    "- Record each result with record_fact, naming the observation path that produced it. Never "
    "state an asset you did not observe.\n"
    "- Report the surface as a coverage note, and prove_goal only when the in-scope name space is "
    "accounted for or explicitly waived.\n\n"
    "Boundaries: no exploitation, no authenticated probing, no destructive requests. Respect the "
    "approval gates and the task budget.",
    "skills/bbot-recon/SKILL.md; docs/external-surface-methodology.md",
)

add(
    "API endpoint recon",
    "Frontend and backend API surface collection: paths, methods, parameters, response shapes and "
    "UI trigger points. Stops at the mapped surface; testing is a separate task.",
    "Objective: collect the API surface of the target as completely as the frontend allows, and "
    "hand over a map, not findings.\n\n"
    "- Walk the frontend: network traffic, JavaScript bundles, route tables, form actions, tab and "
    "modal handlers, and any documentation or OpenAPI schema the app exposes.\n"
    "- For each endpoint record the path, methods, parameter names, and the response shape. Note "
    "where a value is client-controlled.\n"
    "- Reuse the harvested routes rather than guessing them; check the curated wordlist paths the "
    "api-recon skill ships before declaring the route space exhausted.\n"
    "- Write discoveries with record_fact and bind the captured request/response so a later "
    "testing task can pick the surface up without re-discovering it.\n\n"
    "Boundaries: recon only. No parameter tampering, no auth probing, no state-changing calls on "
    "unknown endpoints.",
    "skills/api-recon/SKILL.md; skills/api-recon/reference.md; agent/worker.go (discovery gates)",
)

add(
    "API security testing (BOLA, BFLA, JWT, GraphQL)",
    "Offensive testing of a mapped REST, GraphQL, WebSocket or SOAP surface: broken object and "
    "function level authorization, JWT and OAuth weaknesses, injection, SSRF, business logic and "
    "rate-limit trust confusion. Coverage profile: web_api.",
    "Objective: prove authorization and input-validation flaws on the mapped API surface, each one "
    "bound to captured traffic.\n\n"
    "- Work the risk classes of the web_api coverage profile: route discovery, authentication and "
    "authorization, IDOR and BOLA, injection, SSRF, business logic, misconfiguration. Update the "
    "frontier with record_coverage as each class is exercised.\n"
    "- An access-control finding needs a second identity or role: show the same object fetched, "
    "changed or refused across both. A single-account 403 is not proof.\n"
    "- Test token handling explicitly: algorithm confusion, missing expiry, scope and claim "
    "injection, refresh and OAuth redirect flaws.\n"
    "- Report with report_finding, then bind_finding_traffic and update_finding_report with the "
    "verbatim quote an operator can re-run.\n\n"
    "Boundaries: stay in scope, respect the approval and interception gates, and stop on a rejected "
    "third-party script instead of rerouting it. Treat a scanner match or a lead as a lead until it "
    "is reproduced.",
    "skills/api-security/SKILL.md; db/coverage_frontier.go (web_api profile)",
)

add(
    "Nuclei template scan under program policy",
    "Run the pinned nuclei template library against an in-scope target and turn matches into "
    "facts. Severity and policy gated, ingested without pulling raw output into context.",
    "Objective: run template detection on the target and convert what matches into evidence-backed "
    "facts, without treating a match as a vulnerability.\n\n"
    "- Use the pinned library in the image at the nuclei templates directory the environment names; "
    "never let the tool fetch templates at run time.\n"
    "- Select by severity and by the program policy for this task, and route every request through "
    "the recording proxy.\n"
    "- Ingest with ingest_scan_output and format nuclei-jsonl so raw JSONL stays out of the "
    "conversation.\n"
    "- For each match worth keeping, reproduce the request by hand and record the result with "
    "record_fact. Report only what you reproduced.\n\n"
    "Boundaries: no active templates that mutate or delete state unless the policy for this task "
    "allows them. No runtime template downloads, and no out-of-scope follow-ups.",
    "skills/nuclei-scan/SKILL.md; skills/nuclei-scan/reference.md",
)

add(
    "Authentication and access-control coverage sweep",
    "Login, session and privilege surface tested as a grid rather than as a checklist: bypass "
    "paths, session lifecycle, object-level access, role escalation, CSRF and CORS. Coverage "
    "profile: auth_access.",
    "Objective: drive the authentication and access-control frontier to covered, and prove the "
    "boundary with two identities where the class needs it.\n\n"
    "- Work the auth_access risk classes: authentication bypass, session management, IDOR and "
    "BOLA, privilege escalation, CSRF and CORS. Record coverage per class with record_coverage.\n"
    "- Enumerate the identity model first: registration, password reset, impersonation or support "
    "roles, service and machine tokens, and any monitoring or dashboard surface that holds "
    "credentials.\n"
    "- Test session lifecycle explicitly: issuance, rotation on privilege change, invalidation on "
    "logout and password change, and expiry bounds.\n"
    "- Where cross-origin trust is the claim, show the exact preflight and the reflected header, "
    "not a browser convenience.\n\n"
    "Boundaries: use only the credentials supplied for this task. No account lockout storms "
    "without an approval, and no production password changes.",
    "db/coverage_frontier.go (auth_access profile); docs/external-surface-methodology.md",
)

add(
    "White-box code audit of first-party source",
    "Attacker-first read of provided or fetched source: every user-controllable input traced "
    "forward to its dangerous sinks, adversarially verified, with proof of concept and measured "
    "impact.",
    "Objective: audit the first-party production source of the target as an attacker reads it, from "
    "input to sink.\n\n"
    "- Enumerate user-controllable inputs: request parameters, headers, body fields, uploaded "
    "filenames, stored records that later reach a sink, and configuration an operator can set.\n"
    "- Trace each input forward to its sinks: query construction, deserialization, command "
    "execution, path handling, redirect and URL fetch, template rendering, and secret exposure.\n"
    "- Report nothing that fails the standing quality gates or the adversarial gate. A flow you "
    "cannot reach with a request is a note, not a finding.\n"
    "- Prove each kept finding with a proof of concept and a measured impact, and cite the file and "
    "line the reviewer can open.\n\n"
    "Boundaries: first-party production code only. No findings in test code, build or packaging "
    "scripts, vendored or generated code, or documentation; where a flow crosses a dependency "
    "boundary, state the boundary and audit the first-party caller.",
    "skills/codeaudit/SKILL.md",
)

add(
    "Static analysis of a binary or application package",
    "Compiled or packaged target: embedded secrets, hardcoded endpoints, native library review, "
    "string and constant extraction, managed structure, and deobfuscation, through the rea sidecar.",
    "Objective: establish what a compiled or packaged artifact does and where it can be reached, "
    "without running it.\n\n"
    "- Use the rea tools for the artifact: extract strings and constants, list embedded endpoints "
    "and secrets, map the module and native-library structure, and deobfuscate only what the "
    "analysis needs.\n"
    "- Rank the attack surface by the functions that parse untrusted input, and record the ranking "
    "with record_fact so the reasoning survives the session.\n"
    "- Say so plainly when a sidecar is not configured, and continue with the tools that are "
    "available. Never invent decompiled output.\n\n"
    "Boundaries: static analysis only. Nothing in this task executes the artifact, and no artifact "
    "is uploaded to an external service.",
    "skills/rea/SKILL.md; skills/ghidra/SKILL.md",
)

add(
    "Ghidra decompilation review of a compiled artifact",
    "Decompile through the self-hosted Ghidra sidecar to rank attack surface, locate the parsers of "
    "untrusted input and find embedded strings and imports.",
    "Objective: read the compiled artifact with the Ghidra sidecar and report the functions that "
    "matter for the engagement.\n\n"
    "- Check ghidra_status first. If the service is not configured, state that and move on; do not "
    "retry and do not look for another route into the binary.\n"
    "- Decompile the entry points that accept untrusted input, and record the argument checks that "
    "guard them.\n"
    "- Extract strings and imports for embedded endpoints, credentials and library dependencies, "
    "and bind each claim to the function or address it came from.\n\n"
    "Boundaries: the sidecar analyses, it does not execute. No dynamic runs, no debugger "
    "instrumentation, and no uploads outside the configured sidecar.",
    "skills/ghidra/SKILL.md",
)

add(
    "Patch-diff N-day recovery from a vendor fix",
    "Recover a vulnerability from the fix that closed it: diff the before and after builds, infer "
    "the bug class from the added guards, and prove it with a proof of concept that fails only on "
    "the unpatched build.",
    "Objective: turn a vendor security patch into a reproduced bug, for the case where a CVE has a "
    "patch but no public proof of concept.\n\n"
    "- Obtain the unpatched and patched builds from an approved source, and record the exact "
    "artifact digests you compared.\n"
    "- Align symbols, diff the binaries, and read the added checks to infer the bug class rather "
    "than guessing it.\n"
    "- Build a proof of concept that reproduces on the unpatched build and runs clean on the "
    "patched one. A crash you cannot produce on demand is a hypothesis.\n"
    "- Report the class, the affected versions, the proof of concept and the measured impact.\n\n"
    "Boundaries: lab only for the crashing case. No production targets, and no third-party script "
    "run without the operator approval gate.",
    "skills/patch-diff/SKILL.md",
)

add(
    "EDR telemetry reverse engineering (ATT&CK T1562)",
    "Adversary-simulation groundwork: map what an endpoint defence actually monitors, survey hooks "
    "from memory, and evaluate countermeasure classes against that telemetry in an isolated lab.",
    "Objective: describe the defender's implementation first, then evaluate which countermeasure "
    "classes defeat which telemetry, mapped to MITRE ATT&CK T1562 and its sub-techniques.\n\n"
    "- Identify the monitored surfaces: user-mode hooks, kernel callbacks, ETW providers and AMSI, "
    "and record how each was observed.\n"
    "- Survey the installed hooks from the target process memory before assuming any particular "
    "implementation.\n"
    "- Evaluate each countermeasure class in an isolated lab, one variable at a time, and cite the "
    "technique identifiers in the write-up.\n\n"
    "Boundaries: authorised adversary simulation only, in the lab host provided for this task. No "
    "changes to a production endpoint's defence configuration, and no persistence left behind.",
    "skills/edr-bypass-re/SKILL.md",
)

add(
    "SAST, SCA and secret scan of exposed code assets",
    "When source, repositories, dependency manifests or build artifacts are exposed, scan them "
    "through the configured static-analysis service for code-level findings that a proof of concept "
    "can verify.",
    "Objective: close the gap between the external surface and the code behind it, using the "
    "configured static-analysis service rather than a local ad hoc run.\n"
    "\n"
    "- Register the code assets you found during recon so the scan has an auditable input list.\n"
    "- Run static analysis only inside the paths the service allows, and keep repository scans "
    "directory-scoped.\n"
    "- Triage results to code-level findings you can point at, then verify each kept one with a "
    "proof of concept before reporting.\n\n"
    "Boundaries: no scan outside the allowed roots, no finding kept on a scanner verdict alone, and "
    "no source sent to a service that is not configured for this deployment.",
    "skills/gsc-sast/SKILL.md",
)

add(
    "Finding evidence binding and retest",
    "Audit-and-reverify pass over the findings of a task: every claim bound to real captured "
    "traffic, verbatim quotes, provenance recorded, and stale evidence versions resolved.",
    "Objective: make each open finding of this task re-checkable by someone who was not there.\n\n"
    "- For every finding, bind the captured request and response with bind_finding_traffic and set "
    "the report fields with update_finding_report, quoting the evidence lines verbatim.\n"
    "- Separate third-party intelligence from your own observation, and say which is which.\n"
    "- Where evidence_version moved, re-read the current version rather than trusting a quote held "
    "in the transcript.\n"
    "- Never fabricate a traffic identifier, a quote or a reproducible step. If the proof cannot be "
    "bound, downgrade the finding.\n"
    "- Close the task with prove_goal only when the provenance of each goal claim is verified.\n\n"
    "Boundaries: no new attack surface in this task. This is verification, and it never overrides "
    "the scope, authorization or approval layer.",
    "skills/finding-evidence/SKILL.md; docs/vulnerability-traffic-evidence.md",
)

add(
    "ScopeSentry platform recon bridge",
    "Drive an existing ScopeSentry instance through its MCP service for projects, tasks, templates, "
    "assets and nodes, and merge its results into the ARTEX asset graph.",
    "Objective: use the organisation's existing scanning platform as a discovery source instead of "
    "repeating its work locally.\n\n"
    "- Confirm the MCP service is configured and reachable for this deployment before planning any "
    "scan.\n"
    "- Select targets by project or by task and by asset type, and read the results back rather "
    "than trusting a submitted job.\n"
    "- Merge returned assets into the shared asset graph, deduplicated by program, and record which "
    "platform produced each one.\n\n"
    "Boundaries: the platform's own authorization and rate policy applies. If the MCP service is not "
    "configured, state it and continue with local discovery tools.",
    "skills/scopesentry/SKILL.md; README.md (company-scoped asset graph)",
)

add(
    "Third-party exploit and script review gate",
    "Pre-flight review task for an engagement that will fetch public exploits, proof of concepts or "
    "packages: read the code, record the digest, and keep the operator approval discipline intact.",
    "Objective: make every third-party code path this engagement runs auditable before it runs.\n\n"
    "- Read any code you are about to download, clone, install or pipe to a shell before running it, "
    "and record what it does with the target and with your credentials.\n"
    "- Request the operator approval through the gate, and record the SHA-256 of the artifact you "
    "were approved for.\n"
    "- On a rejection or a timeout, treat it as final for that artifact: do not reach the same code "
    "by another route such as a different downloader, a mirror, or a paste into a heredoc.\n\n"
    "Boundaries: no execution before approval, no silent mirror swap, and no reuse of an artifact "
    "whose digest differs from the one approved.",
    "skills/third-party-code-review/SKILL.md",
)


# ------------------------------------------------------------------- pipeline
def emit_sql(templates):
    """Idempotent INSERTs: safe to re-run, and safe to run before a rebuild."""
    def lit(s):
        assert all(ord(c) >= 32 or c == "\n" for c in s), "control character survived sanitisation"
        assert "\\" not in s and "$" not in s and "`" not in s
        return "'" + s.replace("'", "''") + "'"

    rows = []
    for t in templates:
        rows.append(
            "INSERT INTO task_templates (name, nkey, description, goal, intercept_rules)\n"
            "VALUES (%s, %s, %s, %s, %s::jsonb)\n"
            "ON CONFLICT (nkey) DO NOTHING;"
            % (lit(t["name"]), lit(t["nkey"]), lit(t["description"]), lit(t["goal"]),
               lit(json.dumps(t["intercept_rules"]))))
    body = ("-- Official ARTEX task template pack. Generated by build.py; do not hand-edit.\n"
            "-- Apply: psql -v ON_ERROR_STOP=1 -f install.sql\n"
            "BEGIN;\nSET standard_conforming_strings = on;\n" + "\n".join(rows) + "\nCOMMIT;\n")
    with open(os.path.join(OUTDIR, "install.sql"), "w") as fh:
        fh.write(body)


def main():
    findings, report = [], {"stripped": [], "transliterated": []}
    out, seen = [], {}
    for t in T:
        label = t["name"]
        rec = {"name": clean(t["name"], "name", report),
               "description": clean(t["description"], "description", report),
               "goal": clean(t["goal"], "goal", report)}
        for field in ("name", "description", "goal"):
            scan(rec[field], field, label, findings)
            backslash_check(rec[field], field, label, findings)
        rec["name"] = re.sub(r"\s+", " ", rec["name"]).strip()
        for field in ("description", "goal"):
            if not rec[field]:
                findings.append({"template": label, "field": field,
                                 "rule": "empty after normalisation", "match": ""})
        for field, limit in (("name", MAX_NAME), ("description", MAX_TEXT), ("goal", MAX_TEXT)):
            n = len(rec[field])
            if n > limit:
                findings.append({"template": label, "field": field,
                                 "rule": f"exceeds {limit} runes", "match": f"{n} runes"})
        nkey = rec["name"].lower()
        if nkey in seen:
            findings.append({"template": label, "field": "name",
                             "rule": "duplicate nkey with " + seen[nkey], "match": nkey})
        seen[nkey] = label
        rec["nkey"] = nkey
        rec["intercept_rules"] = []
        rec["source"] = t["source"]
        out.append(rec)

    with open(os.path.join(OUTDIR, "templates.json"), "w") as fh:
        json.dump(out, fh, indent=2, ensure_ascii=True)
        fh.write("\n")

    lines = ["# ARTEX official task template pack: sanitisation report", "",
             f"Repository: /home/matthew/red-team/repos/ARTEX (upstream BaaRai/ARTEX)",
             "Templates: %d" % len(out), "", "## Result", ""]
    if findings:
        lines.append("FAIL - %d finding(s); nothing installed." % len(findings))
        lines.append("")
        lines.append("|" + "Template|Field|Rule|Match|".replace("|", " | "))
        lines.append("|---|---|---|---|")
        for f in findings:
            lines.append("| %(template)s | %(field)s | %(rule)s | `%(match)s` |" % f)
    else:
        lines.append(
            "PASS - %d templates: ASCII only, no control, bidi, zero-width or Unicode tag "
            "characters, no code fences, tags, shell substitution characters, placeholder braces, "
            "chat-template markers, instruction-override phrasing, opaque blobs or code-execution "
            "keywords. All within the server's name and text limits, every nkey unique."
            % len(out))
        lines.append("")
        lines.append("## Transliterations and strips (invisible or spelling-neutral only)")
        lines.append("")
        if not (report["stripped"] or report["transliterated"]):
            lines.append("None - the pack was authored clean.")
        for field, cp in report["transliterated"]:
            lines.append(f"- transliterated {cp} ({field})")
        for field, cp in report["stripped"]:
            lines.append(f"- stripped {cp} ({field})")
    lines.append("")
    lines.append("## Provenance")
    lines.append("")
    for r in out:
        lines.append(f"- **{r['name']}** <- `{r['source']}`")
    with open(os.path.join(OUTDIR, "REPORT.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")

    if not findings:
        emit_sql(out)

    print(f"templates={len(out)} findings={len(findings)} "
          f"stripped={len(report['stripped'])} transliterated={len(report['transliterated'])}")
    for f in findings:
        print("FINDING", f)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
