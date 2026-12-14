# Rolling out to a whole organization (Claude Code)

Goal: every developer's Claude Code has the plugin enabled, without relying on each person to install it.

## 1. Managed settings (admin-enforced)
Deploy a `managed-settings.json` with MDM or config management. Users can't override it.

| OS | Path |
|---|---|
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux / WSL | `/etc/claude-code/managed-settings.json` |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` |

```json
{
  "extraKnownMarketplaces": {
    "sanehunters": { "source": { "source": "github", "repo": "sanehunters/secure-coding-practice" } }
  },
  "enabledPlugins": { "secure-coding-practice@sanehunters": true }
}
```
Check the current key names in the official settings docs (https://code.claude.com/docs/en/settings) before deploying; they may evolve.

## 2. Per-repository (no admin needed)
Commit the same two keys to the repo's `.claude/settings.json`. Anyone who opens the repo in Claude Code is prompted to install the marketplace and plugin.

## 3. claude.ai / Claude desktop (Team & Enterprise)
An org owner can provision the skill for everyone: upload the `.skill`/`.zip` from the latest release as an organization skill in the admin settings, if your plan offers it. Otherwise share the release link so each user uploads it.

## 4. Other agents
Commit the matching file from [../agents/](../agents/README.md) (`AGENTS.md`, `.cursor/rules/`, `.github/copilot-instructions.md`, …) to each repo, or to an org template repository.

## 5. Keep it trustworthy
- Protect `main` (required reviews + CODEOWNERS). This repo's content is loaded into every agent.
- Pin a release if you want change control: `"source": {"source": "github", "repo": "sanehunters/secure-coding-practice", "ref": "v1.1.0"}`.
- Tune or disable the guard per machine with env `SCP_GUARD=off`. Don't disable it org-wide.

## Verify
Start Claude Code and run `/plugin`. `secure-coding-practice` should be enabled. Asking Claude to `npm install request` should be blocked with a deprecation notice.
