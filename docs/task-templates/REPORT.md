# ARTEX official task template pack: sanitisation report

Repository: /home/matthew/red-team/repos/ARTEX (upstream BaaRai/ARTEX)
Templates: 14

## Result

PASS - 14 templates: ASCII only, no control, bidi, zero-width or Unicode tag characters, no code fences, tags, shell substitution characters, placeholder braces, chat-template markers, instruction-override phrasing, opaque blobs or code-execution keywords. All within the server's name and text limits, every nkey unique.

## Transliterations and strips (invisible or spelling-neutral only)

None - the pack was authored clean.

## Provenance

- **External attack-surface recon** <- `skills/bbot-recon/SKILL.md; docs/external-surface-methodology.md`
- **API endpoint recon** <- `skills/api-recon/SKILL.md; skills/api-recon/reference.md; agent/worker.go (discovery gates)`
- **API security testing (BOLA, BFLA, JWT, GraphQL)** <- `skills/api-security/SKILL.md; db/coverage_frontier.go (web_api profile)`
- **Nuclei template scan under program policy** <- `skills/nuclei-scan/SKILL.md; skills/nuclei-scan/reference.md`
- **Authentication and access-control coverage sweep** <- `db/coverage_frontier.go (auth_access profile); docs/external-surface-methodology.md`
- **White-box code audit of first-party source** <- `skills/codeaudit/SKILL.md`
- **Static analysis of a binary or application package** <- `skills/rea/SKILL.md; skills/ghidra/SKILL.md`
- **Ghidra decompilation review of a compiled artifact** <- `skills/ghidra/SKILL.md`
- **Patch-diff N-day recovery from a vendor fix** <- `skills/patch-diff/SKILL.md`
- **EDR telemetry reverse engineering (ATT&CK T1562)** <- `skills/edr-bypass-re/SKILL.md`
- **SAST, SCA and secret scan of exposed code assets** <- `skills/gsc-sast/SKILL.md`
- **Finding evidence binding and retest** <- `skills/finding-evidence/SKILL.md; docs/vulnerability-traffic-evidence.md`
- **ScopeSentry platform recon bridge** <- `skills/scopesentry/SKILL.md; README.md (company-scoped asset graph)`
- **Third-party exploit and script review gate** <- `skills/third-party-code-review/SKILL.md`
