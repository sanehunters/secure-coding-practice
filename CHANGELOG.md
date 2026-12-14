# Changelog
## v1.1.0 (2026-12-14)
- Guard hook (PostToolUse): ~115 high-signal insecure-pattern checks across 25+ languages/formats on every write, ~50 ms.
- Install gate (PreToolUse): blocks hallucinated, malicious, KEV-exploited, vulnerable or deprecated packages before install.
- `scripts/dep_check.py`: registry + OSV.dev + CISA KEV + endoflife.date, 10 ecosystems.
- New guides: legacy-code, dependency-freshness, security-testing-robustness, desktop-and-extensions, new-project-baseline, org rollout.
- Skill rules 23–26 (legacy, stale versions, negative tests, 30-second threat model); checklist SCP-SUP-13..15, QC-26/27.
## v1.0.0 (2026-12-14)
- Initial release: Claude skill + Claude Code plugin (SessionStart and SubagentStart primer), core rules, master checklist (OWASP SCP + modern categories), 14 language guides, 19 domain guides, detection-technique guides, standards mappings, rule files for Codex/Cursor/Copilot/Windsurf/Gemini/Cline, vendored OWASP sources with weekly sync.
