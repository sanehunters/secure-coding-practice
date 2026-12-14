#!/usr/bin/env bash
# Regenerate agents/* rule files from the skill's SKILL.md
set -euo pipefail; cd "$(dirname "$0")/.."
body=$(sed -n '/^## 1. Always/,$p' skill/secure-coding-practice/SKILL.md \
 | sed 's#`bash "<this skill dir>/scripts/scp-sync.sh"`#`git clone --depth 1 https://github.com/sanehunters/secure-coding-practice ~/.cache/secure-coding-practice` (or `git -C ~/.cache/secure-coding-practice pull` if older than a day)#; s#It prints the knowledge-base path (cached and refreshed daily; falls back to the bundled `references/` offline).#Knowledge-base path: `~/.cache/secure-coding-practice`.#; /No shell (e.g. claude.ai)/d; s#"<this skill dir>/scripts/dep_check.py"#~/.cache/secure-coding-practice/skill/secure-coding-practice/scripts/dep_check.py#; s#In Claude Code the plugin.s guard hook.*No full scanners are run.#No scanners are run; write code SAST tools would not flag.#')
hdr='# Secure Coding Practice (agent rules)

Apply silently to all code you write, edit or debug. Source: https://github.com/sanehunters/secure-coding-practice
'
for f in agents/codex/AGENTS.md agents/copilot/.github/copilot-instructions.md agents/windsurf/.windsurfrules agents/gemini/GEMINI.md agents/cline/.clinerules; do
  mkdir -p "$(dirname "$f")"; printf '%s\n%s\n' "$hdr" "$body" > "$f"; done
printf -- '---\ndescription: Secure-by-default coding rules (OWASP/CWE/NIST)\nalwaysApply: true\n---\n%s\n%s\n' "$hdr" "$body" > agents/cursor/.cursor/rules/secure-coding.mdc
