"""Where AI agents and AI apps keep what an examiner looks for (the table of `ai-agents`).

Each place is a path from the account's own folder (`~/`) or from the root of a system (`/`). `*` is one name or a part of one. A place that ends
in `/` is a folder: what is under it is counted. `EDITORS/` is the folder where Visual Studio Code and its kin keep what extensions store, and
`ANYWHERE/` any folder. The systems are w (Windows), m (macOS) and l (Linux). Those in `seen` were looked at on a real installation on 2027-01-01;
the others come from the app's source code or its maker's documents, and were not.

Kinds:
  program    the app itself: that it is installed, or was
  data       its folder: there although no program was found can mean removed, a portable copy, or another app that made it
  sessions   the record of what was asked, answered and run
  prompts    what a person typed, kept apart from the sessions
  copies     files as they were before the agent changed them
  settings   settings, with hooks, MCP servers and permissions in many
  steering   instructions, skills, rules and plugins: what steers every session
  schedule   prompts that run by themselves at a time
  policy     settings of an administrator
  logs       logs
  keys       sign-ins and keys: that there is one and where, never what it is
"""

from __future__ import annotations

from typing import NamedTuple


class Place(NamedTuple):
    kind: str
    path: str
    systems: str = "wml"
    seen: str = ""


class App(NamedTuple):
    name: str
    vendor: str
    places: tuple


P = Place
ROAMING, LOCAL, SUPPORT = "~/AppData/Roaming/", "~/AppData/Local/", "~/Library/Application Support/"

NOT_KNOWN = ("Windsurf", "Kiro", "Amazon Q", "Amp", "Trae", "Kimi's desktop app", "Mistral's desktop app", "Microsoft 365 Copilot")         # apps whose places cdexp does not know

APPS = (
    App("Claude Code", "Anthropic", (
        P("program", "~/.local/bin/claude", "ml", "m"), P("program", "~/.local/bin/claude.exe", "w", "w"),
        P("program", "~/.local/share/claude/versions/*", "wml", "wm"), P("program", "ANYWHERE/node_modules/@anthropic-ai/claude-code/"),
        P("data", "~/.claude/", "wml", "wml"),
        P("sessions", "~/.claude/projects/*/*.jsonl", "wml", "wml"),
        P("prompts", "~/.claude/history.jsonl", "wml", "wm"),
        P("copies", "~/.claude/file-history/", "wml", "wm"),
        P("settings", "~/.claude/settings*.json", "wml", "wm"), P("settings", "~/.claude.json", "wml", "m"),
        P("steering", "~/.claude/CLAUDE.md"), P("steering", "~/.claude/skills/", "wml", "wm"), P("steering", "~/.claude/plugins/", "wml", "wm"),
        P("steering", "~/.claude/agents/"), P("steering", "~/.claude/commands/"), P("steering", "~/.claude/rules/"),
        P("policy", "/Program Files/ClaudeCode/", "w"), P("policy", "/Library/Application Support/ClaudeCode/", "m"), P("policy", "/etc/claude-code/", "l"),
        P("logs", LOCAL + "claude-cli-nodejs/Cache/", "w", "w"), P("logs", "~/Library/Caches/claude-cli-nodejs/", "m", "m"),
        P("logs", "~/.cache/claude-cli-nodejs/", "l"),
        P("keys", "~/.claude/.credentials.json", "wml", "wm"))),
    App("Claude Desktop", "Anthropic", (
        P("program", "/Applications/Claude.app/", "m", "m"), P("program", LOCAL + "AnthropicClaude/", "w"),
        P("program", "/Program Files/WindowsApps/Claude_*/", "w", "w"), P("program", "/Program Files/WindowsApps/AnthropicPBC.Claude_*/", "w", "w"),
        P("data", ROAMING + "Claude/", "w", "w"), P("data", LOCAL + "Claude-Data/*/", "w", "w"), P("data", LOCAL + "Claude-3p/", "w", "w"),
        P("data", LOCAL + "Packages/Claude_*/LocalCache/Roaming/Claude/", "w"), P("data", LOCAL + "Packages/AnthropicPBC.Claude_*/LocalCache/Roaming/Claude/", "w", "w"),
        P("data", SUPPORT + "Claude/", "m", "m"), P("data", SUPPORT + "Claude-3p/", "m", "m"), P("data", "~/.config/Claude/", "l"),
        P("logs", LOCAL + "Claude/logs/", "w", "w"), P("logs", "/ProgramData/Claude/Logs/", "w", "w"), P("logs", "~/Library/Logs/Claude/", "m", "m"))),
    App("Codex", "OpenAI", (
        P("program", LOCAL + "Programs/OpenAI/Codex/bin/", "w", "w"), P("program", "~/.local/bin/codex", "ml", "m"),
        P("program", "~/.codex/packages/standalone/releases/*/", "wml", "wm"), P("program", "ANYWHERE/node_modules/@openai/codex/"),
        P("data", "~/.codex/", "wml", "wml"),
        P("sessions", "~/.codex/sessions/*/*/*/rollout-*", "wml", "wm"), P("sessions", "~/.codex/archived_sessions/*", "wml", "wm"),
        P("sessions", "~/.codex/thread_history_*.sqlite", "wml", "wm"), P("sessions", "~/.codex/state_*.sqlite", "wml", "wm"),
        P("prompts", "~/.codex/history.jsonl", "wml", "wm"),
        P("copies", "~/.codex/turn-diff-snapshots/", "wml", "wm"),
        P("settings", "~/.codex/config.toml", "wml", "wm"), P("settings", "~/.codex/hooks.json"),
        P("steering", "~/.codex/AGENTS*.md", "wml", "w"), P("steering", "~/.codex/rules/", "wml", "wm"), P("steering", "~/.codex/skills/", "wml", "wm"),
        P("steering", "~/.codex/plugins/", "wml", "wm"),
        P("schedule", "~/.codex/automations/", "w", "w"), P("schedule", "~/.codex/sqlite/codex.db", "wml", "wm"),
        P("policy", "/ProgramData/OpenAI/Codex/", "w"), P("policy", "/etc/codex/", "ml"),
        P("logs", "~/.codex/logs_*.sqlite", "wml", "wm"), P("logs", "~/.codex/.sandbox/*.log", "w", "w"),
        P("keys", "~/.codex/auth.json", "wml", "wm"), P("keys", "~/.codex/.sandbox-secrets/", "w", "w"))),
    App("ChatGPT", "OpenAI", (
        P("program", "/Applications/ChatGPT.app/", "m", "m"), P("program", "/Program Files/WindowsApps/OpenAI.Codex_*/", "w", "w"),
        P("program", "/Program Files/WindowsApps/OpenAI.ChatGPT-Desktop_*/", "w"),
        P("data", LOCAL + "Packages/OpenAI.Codex_*/LocalCache/Roaming/Codex/", "w", "w"), P("data", LOCAL + "Packages/OpenAI.ChatGPT-Desktop_*/", "w"),
        P("data", SUPPORT + "Codex/", "m", "m"), P("data", SUPPORT + "com.openai.chat/", "m", "m"),
        P("logs", LOCAL + "Packages/OpenAI.Codex_*/LocalCache/Local/Codex/Logs/", "w", "w"), P("logs", "~/Library/Logs/com.openai.codex/", "m", "m"))),
    App("Antigravity", "Google", (
        P("program", LOCAL + "Programs/antigravity/", "w", "w"), P("program", LOCAL + "agy/bin/", "w", "w"), P("program", "/Applications/Antigravity.app/", "m", "m"),
        P("program", "~/.local/bin/agy", "ml", "m"), P("program", LOCAL + "Programs/Antigravity IDE/", "w"),
        P("data", "~/.gemini/antigravity*/", "wml", "wm"), P("data", ROAMING + "Antigravity/", "w", "w"), P("data", SUPPORT + "Antigravity/", "m", "m"),
        P("sessions", "~/.gemini/antigravity*/conversations/*", "wml", "wm"), P("sessions", "~/.gemini/antigravity*/conversation_summaries.db", "wml", "wm"),
        P("sessions", "~/.gemini/antigravity*/brain/*/.system_generated/logs/*.jsonl", "wml", "m"),
        P("prompts", "~/.gemini/antigravity-cli/history.jsonl", "wml", "wm"),
        P("settings", "~/.gemini/antigravity-cli/settings.json", "wml", "wm"), P("settings", "~/.gemini/config/config.json", "wml", "wm"),
        P("settings", "~/.gemini/config/mcp_config.json", "w", "w"),
        P("steering", "~/.gemini/GEMINI.md", "wml", "w"), P("steering", "~/.gemini/config/plugins/", "w", "w"),
        P("logs", "~/.gemini/antigravity-cli/log/", "wml", "wm"), P("logs", "~/Library/Logs/Antigravity/", "m", "m"),
        P("keys", "~/.gemini/antigravity*/daemon/", "wml", "wm"), P("keys", "~/.gemini/antigravity/mcp_oauth_tokens.json"))),
    App("Gemini CLI", "Google", (
        P("program", "ANYWHERE/node_modules/@google/gemini-cli/"), P("data", "~/.gemini/tmp/", "wml", "m"),
        P("sessions", "~/.gemini/tmp/*/chats/*", "wml", "m"), P("copies", "~/.gemini/history/", "wml", "m"),
        P("settings", "~/.gemini/settings.json", "wml", "m"), P("policy", "/ProgramData/gemini-cli/", "w"))),
    App("Cursor", "Anysphere", (
        P("program", LOCAL + "Programs/cursor/", "w", "w"), P("program", "/Program Files/cursor/", "w"), P("program", "/Applications/Cursor.app/", "m", "m"),
        P("program", LOCAL + "cursor-agent/versions/*/", "w"), P("program", "~/.local/share/cursor-agent/versions/*/", "ml", "m"),
        P("data", ROAMING + "Cursor/", "w", "w"), P("data", SUPPORT + "Cursor/", "m", "m"), P("data", "~/.config/Cursor/", "l"), P("data", "~/.cursor/", "wml", "wm"),
        P("sessions", ROAMING + "Cursor/User/globalStorage/state.vscdb", "w", "w"), P("sessions", SUPPORT + "Cursor/User/globalStorage/state.vscdb", "m", "m"),
        P("sessions", ROAMING + "Cursor/molten/*.sqlite", "w", "w"), P("sessions", "~/.cursor/chats/", "wml", "m"), P("sessions", "~/.cursor/projects/*/agent-transcripts/", "wml", "m"),
        P("copies", ROAMING + "Cursor/User/History/", "w", "w"), P("copies", SUPPORT + "Cursor/User/History/", "m", "m"),
        P("settings", "~/.cursor/mcp.json", "wml", "w"), P("settings", "~/.cursor/hooks.json"), P("settings", "~/.cursor/cli-config.json", "wml", "wm"),
        P("settings", "~/.cursor/permissions.json"),
        P("steering", "~/.cursor/skills/", "wml", "w"), P("steering", "~/.cursor/plugins/", "wml", "w"), P("steering", "~/.cursor/managed/"),
        P("policy", "/ProgramData/Cursor/hooks.json", "w"),
        P("keys", ROAMING + "Cursor/auth.json", "w"))),
    App("Grok", "xAI", (
        P("program", "~/.grok/bin/", "wml", "wm"), P("program", "~/.grok/downloads/*", "wml", "wm"), P("data", "~/.grok/", "wml", "wm"),
        P("sessions", "~/.grok/sessions/*.sqlite", "wml", "wm"), P("prompts", "~/.grok/sessions/*/prompt_history.jsonl", "wml", "w"),
        P("settings", "~/.grok/config.toml", "wml", "w"), P("steering", "~/.grok/skills/", "wml", "w"), P("steering", "~/.grok/installed-plugins/", "wml", "w"),
        P("logs", "~/.grok/logs/", "wml", "w"), P("keys", "~/.grok/auth.json", "wml", "w"))),
    App("Kimi Code", "Moonshot AI", (
        P("program", "~/.kimi-code/bin/", "wml", "w"), P("program", "/Program Files/Kimi Code/", "w", "w"), P("data", "~/.kimi-code/", "wml", "wm"),
        P("data", ROAMING + "kimi-code-app/", "w", "w"), P("data", SUPPORT + "kimi-code-app/", "m"),
        P("sessions", "~/.kimi-code/sessions/*/*/state.json", "wml", "wm"), P("sessions", "~/.kimi-code/session_index.jsonl", "wml", "wm"),
        P("prompts", "~/.kimi-code/user-history/*.jsonl", "wml", "wm"), P("copies", "~/.kimi-code/file-history/", "wml", "m"),
        P("settings", "~/.kimi-code/config.toml", "wml", "w"), P("settings", "~/.kimi-code/mcp.json"), P("steering", "~/.kimi-code/skills/", "w", "w"),
        P("policy", "/Program Files/Kimi/Code/", "w"), P("logs", "~/.kimi-code/logs/", "wml", "wm"), P("keys", "~/.kimi-code/credentials/", "w", "w"))),
    App("Mistral Vibe", "Mistral AI", (
        P("program", "~/.local/bin/vibe*", "wml", "w"), P("data", "~/.vibe/", "wml", "wm"),
        P("sessions", "~/.vibe/logs/session/*/*/meta.json", "wml", "m"), P("sessions", "~/.vibe/logs/session/*/meta.json"), P("prompts", "~/.vibe/vibehistory", "wml", "m"),
        P("settings", "~/.vibe/config.toml", "wml", "w"), P("steering", "~/.vibe/AGENTS.md", "w", "w"), P("keys", "~/.vibe/.env", "w", "w"))),
    App("Muse Code", "Meta", (
        P("data", "~/.local/share/muse/", "ml", "m"), P("sessions", "~/.local/share/muse/sessions/*/*/*/*/session.jsonl", "ml", "m"),
        P("prompts", "~/.local/share/muse/tui-history.jsonl", "ml", "m"), P("settings", "~/.config/muse/settings.json", "ml", "m"), P("keys", "~/.config/muse/auth.json", "ml", "m"))),
    App("GitHub Copilot", "GitHub", (
        P("data", "~/.copilot/", "wml", "wm"), P("sessions", "~/.copilot/session-state/*/events.jsonl"), P("sessions", "~/.copilot/session-store.db"),
        P("sessions", ROAMING + "Code/User/workspaceStorage/*/chatSessions/*", "w"), P("sessions", SUPPORT + "Code/User/workspaceStorage/*/chatSessions/*", "m", "m"),
        P("sessions", "~/.config/Code/User/workspaceStorage/*/chatSessions/*", "l"), P("sessions", ROAMING + "Code/User/globalStorage/agent-host.db", "w", "w"),
        P("copies", ROAMING + "Code/agentSessionData/*/session.db", "w", "w"),
        P("settings", "~/.copilot/mcp-config.json"), P("settings", "~/.copilot/config.json", "wml", "w"), P("settings", ROAMING + "Code/User/mcp.json", "w", "w"),
        P("steering", "~/.copilot/copilot-instructions.md", "wml", "w"), P("steering", "~/.copilot/skills/", "wml", "w"), P("steering", "~/.copilot/hooks/"),
        P("policy", "/Program Files/GitHubCopilot/", "w"), P("logs", "~/.copilot/logs/", "wml", "wm"), P("keys", "~/.copilot/providers.json"))),
    App("Microsoft Copilot", "Microsoft", (
        P("program", "/Program Files (x86)/Microsoft/Copilot/Application/", "w", "w"), P("data", LOCAL + "Microsoft/Copilot/", "w", "w"))),
    App("Qwen Code", "Alibaba", (
        P("program", LOCAL + "qwen-code/", "w"), P("program", "ANYWHERE/node_modules/@qwen-code/qwen-code/", "wml", "w"), P("data", "~/.qwen/"),
        P("sessions", "~/.qwen/projects/*/chats/*"), P("copies", "~/.qwen/file-history/"), P("settings", "~/.qwen/settings.json"),
        P("schedule", "~/.qwen/tmp/*/scheduled_tasks.json"), P("policy", "/ProgramData/qwen-code/", "w"))),
    App("Qwen", "Alibaba", (P("program", LOCAL + "Programs/Qwen/", "w", "w"),)),
    App("DeepSeek Harness", "DeepSeek", (
        P("program", LOCAL + "Programs/DeepSeek Harness/", "w", "w"), P("data", "~/.dsh/", "wml", "w"), P("data", ROAMING + "@deepseek-ai/dsh-desktop/", "w", "w"),
        P("sessions", "~/.dsh/sessions/*/*/*", "wml", "w"), P("settings", "~/.dsh/profiles/", "wml", "w"), P("keys", "~/.dsh/.credentials.yaml", "w", "w"))),
    App("LM Studio", "Element Labs", (
        P("program", LOCAL + "Programs/LM Studio/", "w"), P("program", "~/.lmstudio/bin/", "wml", "w"), P("data", "~/.lmstudio/", "wml", "w"),
        P("sessions", "~/.lmstudio/conversations/", "wml", "w"), P("settings", "~/.lmstudio/mcp.json", "wml", "w"), P("logs", "~/.lmstudio/server-logs/", "wml", "w"),
        P("keys", "~/.lmstudio/credentials/", "w", "w"))),
    App("Ollama", "Ollama", (
        P("program", LOCAL + "Programs/Ollama/", "w"), P("data", "~/.ollama/"),
        P("sessions", LOCAL + "Ollama/db.sqlite", "w"), P("prompts", "~/.ollama/history"), P("logs", LOCAL + "Ollama/*.log", "w"), P("sessions", SUPPORT + "Ollama/db.sqlite", "m"), P("logs", "~/.ollama/logs/", "m", "m"), P("keys", "~/.ollama/id_ed25519"))),
    App("LM Studio Bionic", "Element Labs", (
        P("program", "/Applications/Bionic.app/", "m", "m"), P("data", "~/.lmstudio/apps/bionic/", "wml", "m"),
        P("sessions", "~/.lmstudio/apps/bionic/.internal/ng-sessions.sqlite", "wml", "m"), P("copies", "~/.lmstudio/.internal/files/", "wml", "m"),
        P("settings", "~/.lmstudio/apps/bionic/settings.json", "wml", "m"), P("settings", "~/.lmstudio/apps/bionic/.internal/ng-mcp.json"),
        P("schedule", "~/.lmstudio/apps/bionic/.internal/bionic.sqlite", "wml", "m"), P("logs", "~/.lmstudio/apps/bionic/server-logs/", "wml", "m"))),
    App("ZCode", "Z.AI", (
        P("data", "~/.zcode/"), P("data", ROAMING + "ZCode/", "w"), P("data", SUPPORT + "ZCode/", "m"),
        P("sessions", "~/.zcode/cli/db/db.sqlite"), P("schedule", "~/.zcode/v2/tasks-index.sqlite"), P("settings", "~/.zcode/cli/config.json"),
        P("settings", "~/.zcode/v2/setting.json"), P("steering", "~/.zcode/AGENTS.md"), P("logs", "~/.zcode/v2/logs/"), P("logs", "~/.zcode/cli/log/"),
        P("keys", "~/.zcode/v2/credentials.json"))),
    App("Cline", "Cline", (
        P("data", "~/.cline/"), P("sessions", "~/.cline/data/db/sessions.db"), P("sessions", "~/.cline/data/sessions/*/*.messages.json"),
        P("sessions", "EDITORS/saoudrizwan.claude-dev/tasks/*/api_conversation_history.json"), P("copies", "EDITORS/saoudrizwan.claude-dev/checkpoints/"),
        P("settings", "~/.cline/data/globalState.json"), P("settings", "~/.cline/data/settings/"), P("schedule", "~/.cline/data/db/cron.db"),
        P("steering", "~/.cline/hooks/"), P("steering", "~/.cline/plugins/"), P("steering", "~/.cline/rules/"), P("steering", "~/Documents/Cline/"),
        P("logs", "~/.cline/data/logs/"), P("keys", "~/.cline/data/secrets.json"))),
    App("Roo Code", "Roo Code", (
        P("data", "EDITORS/rooveterinaryinc.roo-cline/"), P("data", "~/.roo/"),
        P("sessions", "EDITORS/rooveterinaryinc.roo-cline/tasks/*/api_conversation_history.json"), P("settings", "EDITORS/rooveterinaryinc.roo-cline/settings/"))),
    App("OpenClaw", "OpenClaw", (
        P("data", "~/.openclaw*/"), P("data", "~/.clawdbot/"), P("data", "~/.moltbot/"),
        P("sessions", "~/.openclaw*/agents/*/agent/openclaw-agent.sqlite"), P("sessions", "~/.openclaw*/agents/*/sessions/*.jsonl"),
        P("sessions", "~/.openclaw*/state/openclaw.sqlite"), P("settings", "~/.openclaw*/openclaw.json"), P("steering", "~/.openclaw*/workspace*/"),
        P("steering", "~/.openclaw*/hooks/"), P("logs", "~/.openclaw*/logs/"), P("logs", "~/Library/Logs/OpenClaw/", "m"),
        P("keys", "~/.openclaw*/.env"), P("keys", "~/.openclaw*/secrets.json"), P("keys", "~/.openclaw*/credentials/"))),
    App("OpenCode", "Anomaly", (
        P("data", "~/.local/share/opencode/"), P("sessions", "~/.local/share/opencode/opencode*.db"), P("sessions", "~/.local/share/opencode/storage/"),
        P("prompts", "~/.local/state/opencode/prompt-history.jsonl"), P("copies", "~/.local/share/opencode/snapshot/"),
        P("settings", "~/.config/opencode/"), P("steering", "~/.opencode/"), P("logs", "~/.local/share/opencode/log/"),
        P("keys", "~/.local/share/opencode/auth.json"), P("keys", "~/.local/share/opencode/mcp-auth.json"))),
    App("Open WebUI", "Open WebUI", (
        P("data", ROAMING + "open-webui/", "w"), P("data", SUPPORT + "open-webui/", "m"), P("data", "~/.config/open-webui/", "l"),
        P("sessions", ROAMING + "open-webui/data/webui.db", "w"), P("sessions", SUPPORT + "open-webui/data/webui.db", "m"), P("sessions", "~/.config/open-webui/data/webui.db", "l"),
        P("sessions", "/var/lib/docker/volumes/*open-webui*/_data/webui.db", "l"))),
    App("Zed", "Zed Industries", (
        P("data", LOCAL + "Zed/", "w"), P("data", SUPPORT + "Zed/", "m"), P("data", "~/.local/share/zed/", "l"),
        P("sessions", LOCAL + "Zed/threads/threads.db", "w"), P("sessions", SUPPORT + "Zed/threads/threads.db", "m"), P("sessions", "~/.local/share/zed/threads/threads.db", "l"),
        P("settings", ROAMING + "Zed/settings.json", "w"), P("settings", "~/.config/zed/settings.json", "ml"), P("steering", "~/.config/zed/AGENTS.md", "ml"))),
    App("Goose", "Goose", (
        P("data", ROAMING + "Block/goose/", "w"), P("data", "~/.local/share/goose/", "ml"),
        P("sessions", ROAMING + "Block/goose/data/sessions/sessions.db", "w"), P("sessions", "~/.local/share/goose/sessions/sessions.db", "ml"),
        P("settings", ROAMING + "Block/goose/config/config.yaml", "w"), P("settings", "~/.config/goose/config.yaml", "ml"),
        P("logs", "~/.local/state/goose/logs/", "ml"), P("keys", ROAMING + "Block/goose/config/secrets.yaml", "w"), P("keys", "~/.config/goose/secrets.yaml", "ml"))),
    App("Continue", "Continue", (
        P("data", "~/.continue/"), P("sessions", "~/.continue/sessions/*.json"), P("prompts", "~/.continue/input_history.json"),
        P("settings", "~/.continue/config.*"), P("logs", "~/.continue/logs/"), P("logs", "~/.continue/dev_data/"))),
    App("Aider", "Aider", (                         # its history is in each project: found by name, anywhere
        P("data", "~/.aider/"), P("sessions", "ANYWHERE/.aider.chat.history.md"), P("prompts", "ANYWHERE/.aider.input.history"),
        P("settings", "ANYWHERE/.aider.conf.yml"), P("keys", "~/.aider/oauth-keys.env"))),
)
