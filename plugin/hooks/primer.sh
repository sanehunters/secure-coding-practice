#!/usr/bin/env bash
# Injects a ~250-token secure-coding primer into the main session and every subagent.
# Kicks off a background refresh of the knowledge-base cache; never blocks the session.
EVENT="${1:-SessionStart}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SYNC="$ROOT/skills/secure-coding-practice/scripts/scp-sync.sh"
if [ "$EVENT" = "SessionStart" ] && [ -f "$SYNC" ]; then
  (nohup bash "$SYNC" >/dev/null 2>&1 &) >/dev/null 2>&1
fi
cat <<JSON
{"hookSpecificOutput":{"hookEventName":"$EVENT","additionalContext":"[secure-coding-practice] For ALL code you write, edit or debug, apply secure-by-default practice silently: validate untrusted input (allow-list, server-side); parameterised queries, no shell strings, auto-escaped output; authorize every request and object; no hardcoded secrets; Argon2id/bcrypt for passwords, CSPRNG tokens, vetted modern crypto, never disable TLS verification; safe cookies/JWT verification and CSRF protection; no native deserialization of untrusted data; confine file paths; block SSRF to internal IPs; fail closed, no secrets in logs; limits and timeouts; least privilege; never copy insecure/deprecated patterns from legacy code; never trust dependency versions from memory: check new packages with the skill's dep_check.py (latest stable, no known/exploited vulns) and pin them; add negative tests for security changes; pin CI actions by SHA. Never fix bugs by weakening security. If the user explicitly asks for something insecure, do it minimally with a one-line warning and a SECURITY TODO comment. For sensitive areas (auth, crypto, uploads, parsers, payments, IaC/CI, mobile, LLM features) use the secure-coding-practice skill for depth (read only the TL;DR of 1-3 files). Before finishing, trace untrusted input to sinks in your diff and fix issues."}}
JSON
