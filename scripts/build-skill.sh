#!/usr/bin/env bash
# Build the distributable skill: bundle offline references, sync into plugin/, package dist/*.zip and *.skill
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
SKILL=skill/secure-coding-practice
REF="$SKILL/references"
rm -rf "$REF"; mkdir -p "$REF"
cp rules/core-rules.md checklists/quick-check.md INDEX.md "$REF/"

# TL;DR digest: just the "## TL;DR rules" section of every language/domain doc (offline, token-light)
{
  echo "# TL;DR digest (offline snapshot)"
  echo "Generated from https://github.com/sanehunters/secure-coding-practice at $(git rev-parse --short HEAD 2>/dev/null || echo local). Full docs live in the repo."
  for f in languages/*.md domains/*.md; do
    [ -f "$f" ] || continue
    echo; echo "## $(head -1 "$f" | sed 's/^# *//')  (\`$f\`)"
    awk '/^## TL;DR/{p=1;next} p&&/^## /{exit} p' "$f"
  done
} > "$REF/tldr-digest.md"

# sync into the Claude Code plugin
rm -rf plugin/skills; mkdir -p plugin/skills
cp -r "$SKILL" plugin/skills/

# package (zip containing the skill folder; .skill is the same zip archive)
VERSION="$(python3 -c 'import json;print(json.load(open("plugin/.claude-plugin/plugin.json"))["version"])')"
mkdir -p dist; rm -f dist/*
(cd skill && zip -qr "../dist/secure-coding-practice-$VERSION.zip" secure-coding-practice)
cp "dist/secure-coding-practice-$VERSION.zip" "dist/secure-coding-practice.skill"
cp "$SKILL/SKILL.md" dist/SKILL.md
ls -la dist
