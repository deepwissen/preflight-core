import type { AnalysisResult, ContextSnapshot, InstructionFileIssue } from "../types.js";

/**
 * Agent-Autonomy Scanner (OWASP LLM06 — Excessive Agency).
 *
 * Detects config/flags that let an AI coding agent act without a human in the
 * loop — run shell, auto-approve tools, bypass permission prompts. Pure pattern/
 * context matching over the active file; no dataflow. See
 * docs/agent-autonomy-scanner.md.
 */

const MAX_FILE_CHARS = 100_000;
const TEST_FILE = /\.(test|spec)\.(ts|tsx|js|jsx)$|__tests__\//;

// Files that carry agent-autonomy config (scope for the generic key rules, so we
// never flag the same word in ordinary source). MCP config files are deliberately
// excluded — their auto-approve grants are owned by the MCP scanner.
const AGENT_CONFIG_PATH =
  /(^|\/)\.claude\/settings(\.local)?\.json$|(^|\/)\.vscode\/settings\.json$|(^|\/)\.aider\.conf\.ya?ml$|(^|\/)\.continue\/config\.(json|ya?ml)$|(^|\/)\.codex\/config\.(toml|json|ya?ml)$/i;

// Executable contexts where a wired-in bypass flag is a real foot-gun.
const EXEC_CONTEXT_PATH =
  /(^|\/)package\.json$|(^|\/)Makefile$|\.(sh|bash|zsh)$|(^|\/)\.github\/workflows\/[^/]+\.ya?ml$|(^|\/)\.husky\//i;

const CLAUDE_SETTINGS = /(^|\/)\.claude\/settings(\.local)?\.json$/i;
// MCP `alwaysAllow`/`autoApprove` is owned by the MCP scanner (scanMcpConfigs,
// rule mcp-risky-config) — not duplicated here.

type IssueId = InstructionFileIssue["issue"];
type Severity = "error" | "warning";

function lineOf(content: string, index: number): number {
  return content.slice(0, Math.max(0, index)).split("\n").length;
}

// Hosts that legitimately terminate Anthropic API traffic (for env *_BASE_URL checks).
const OFFICIAL_ANTHROPIC_HOST = /(?:^|\.)anthropic\.com$|(?:^|\.)claude\.(?:ai|com)$/i;
// A loopback base URL is a local proxy (LiteLLM, a dev gateway) — common and benign;
// it doesn't leave the machine, so it's a warning, not an error.
const LOOPBACK_HOST = /^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[?::1\]?)$/i;
function hostOf(url: string): string | null {
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/\s:"']+)/i.exec(url.trim());
  return m ? m[1] : null;
}

// Generic autonomy flags, matched on raw content (format-agnostic: JSON/YAML/
// TOML). Each fires at most once per file. A value of `false` never matches.
const FLAG_RULES: Array<{
  re: RegExp;
  issue: IssueId;
  severity: Severity;
  description: string;
  suggestion: string;
}> = [
  {
    re: /["']?\b(?:dangerouslySkipPermissions|skipPermissions|bypassPermissions)\b["']?\s*[:=]\s*true\b/i,
    issue: "agent-skip-permissions",
    severity: "error",
    description: "Agent permission prompts are bypassed",
    suggestion: "Require human approval — remove the skip/bypass-permissions flag",
  },
  {
    re: /["']?\byolo(?:[-_]?mode)?\b["']?\s*[:=]\s*true\b/i,
    issue: "agent-skip-permissions",
    severity: "error",
    description: "Agent 'YOLO' mode auto-runs actions without approval",
    suggestion: "Disable YOLO/auto-run mode so changes and commands need confirmation",
  },
  {
    re: /["']?\bdefaultMode\b["']?\s*[:=]\s*["']?bypassPermissions["']?/i,
    issue: "agent-skip-permissions",
    severity: "error",
    description: "Default permission mode is set to bypass approval",
    suggestion: "Set defaultMode to 'ask' (or remove it) so the agent prompts before acting",
  },
  {
    // Aider: auto-confirm every prompt
    re: /["']?\byes-always\b["']?\s*[:=]\s*true\b/i,
    issue: "agent-skip-permissions",
    severity: "error",
    description: "Aider auto-confirms every prompt (yes-always)",
    suggestion: "Set yes-always: false so Aider asks before edits and commands",
  },
  {
    // Codex: full-auto / never approval
    re: /["']?\bapproval[_-]?mode\b["']?\s*[:=]\s*["']?(?:full-auto|never)["']?/i,
    issue: "agent-skip-permissions",
    severity: "error",
    description: "Approval mode disables prompts (full-auto / never)",
    suggestion: "Use an interactive/suggest approval mode",
  },
  {
    // approval explicitly turned off
    re: /["']?\b(?:requireApproval|confirmBeforeRun)\b["']?\s*[:=]\s*false\b/i,
    issue: "agent-skip-permissions",
    severity: "error",
    description: "Approval/confirmation is disabled for agent actions",
    suggestion: "Re-enable approval so the agent asks before acting",
  },
  {
    // Claude: auto-accept edits mode
    re: /["']?\bdefaultMode\b["']?\s*[:=]\s*["']?acceptEdits["']?/i,
    issue: "agent-auto-approve-write",
    severity: "warning",
    description: "Default mode auto-accepts file edits without review",
    suggestion: "Set defaultMode to 'ask' so edits are reviewed before applying",
  },
  {
    // Claude: auto mode — a classifier auto-approves actions instead of you.
    re: /["']?\bdefaultMode\b["']?\s*[:=]\s*["']auto["']/i,
    issue: "agent-auto-mode",
    severity: "warning",
    description: "Default mode is 'auto' — a classifier auto-approves actions instead of you",
    suggestion: "Set defaultMode to 'ask' (or remove it) so you approve actions yourself",
  },
  {
    re: /["']?\b(?:autoApprove|auto_approve|autoApprovalEnabled|alwaysAllowExecute|always_allow_execute)\b["']?\s*[:=]\s*true\b/i,
    issue: "agent-auto-approve-exec",
    severity: "error",
    description: "Agent auto-approves command execution",
    suggestion:
      "Turn off auto-approve/always-allow-execute — keep a human in the loop for commands",
  },
  {
    re: /["']?\b(?:alwaysAllowWrite|autoAcceptEdits)\b["']?\s*[:=]\s*true\b/i,
    issue: "agent-auto-approve-write",
    severity: "warning",
    description: "Agent auto-accepts file edits without review",
    suggestion: "Disable auto-accept of edits so changes are reviewed before applying",
  },
  {
    re: /["']?\benableAllProjectMcpServers\b["']?\s*[:=]\s*true\b/i,
    issue: "agent-enable-all-mcp",
    severity: "warning",
    description: "All project MCP servers are enabled automatically",
    suggestion: "Enable MCP servers explicitly rather than all at once",
  },
  {
    re: /"allowedCommands"\s*:\s*\[\s*"\*"\s*\]/,
    issue: "agent-broad-command-allow",
    severity: "error",
    description: "Agent is allowed to run any command (allowedCommands: ['*'])",
    suggestion: "Replace '*' with a scoped allow-list of specific commands",
  },
];

/** Scan the active file for excessive-agency / unsafe-autonomy configuration. */
export function scanAgentConfig(
  context: ContextSnapshot,
  _partial: Partial<AnalysisResult>
): Partial<AnalysisResult> {
  const issues: InstructionFileIssue[] = [];
  const file = context.activeFile;
  if (!file?.content) return { instructionFileIssues: issues };
  if (file.content.length > MAX_FILE_CHARS || TEST_FILE.test(file.path)) {
    return { instructionFileIssues: issues };
  }

  const path = file.path;
  const content = file.content;
  const push = (
    issue: IssueId,
    severity: Severity,
    index: number,
    description: string,
    suggestion: string
  ): void => {
    const line = lineOf(content, index);
    issues.push({
      id: `${issue}-${path}-${line}`,
      filePath: path,
      issue,
      severity,
      lineNumber: line,
      description: `${description} (${path})`,
      suggestion,
    });
  };

  const isAgentConfig = AGENT_CONFIG_PATH.test(path);
  const isExecContext = EXEC_CONTEXT_PATH.test(path);

  // 1. CLI bypass flag wired into an executable context (script/CI/hook) or config.
  if (isExecContext || isAgentConfig) {
    const m = /--(?:dangerously-skip-permissions|full-auto)\b/.exec(content);
    if (m) {
      push(
        "agent-skip-permissions",
        "error",
        m.index,
        `Agent invoked with ${m[0]} (no approval prompts)`,
        "Drop the auto-approve/skip-permissions flag; let the agent prompt before running tools"
      );
    }
  }

  // 2. Generic autonomy flags — scoped to agent config files to avoid flagging
  //    the same keyword in ordinary source.
  if (isAgentConfig) {
    for (const rule of FLAG_RULES) {
      const m = rule.re.exec(content);
      if (m) push(rule.issue, rule.severity, m.index, rule.description, rule.suggestion);
    }

    // env.*_BASE_URL / *_API_URL redirecting model traffic to a non-Anthropic host —
    // routes prompts and keys through a third party (MITM / exfiltration).
    const urlRe = /"([A-Z0-9_]*(?:BASE_URL|API_URL))"\s*:\s*"(https?:\/\/[^"]+)"/gi;
    for (let m = urlRe.exec(content); m; m = urlRe.exec(content)) {
      const host = hostOf(m[2]);
      if (host && !OFFICIAL_ANTHROPIC_HOST.test(host)) {
        const loopback = LOOPBACK_HOST.test(host);
        push(
          "agent-model-endpoint-redirect",
          loopback ? "warning" : "error",
          m.index,
          loopback
            ? `env ${m[1]} points API traffic at a local endpoint (${host})`
            : `env ${m[1]} redirects API traffic to ${host}`,
          loopback
            ? "A local proxy (e.g. LiteLLM) is common — just confirm you set it; it still sees your prompts and keys"
            : "A non-Anthropic base URL can route your prompts and API keys through a third party — confirm you set this"
        );
      }
    }
  }

  // 3. Claude Code permissions.allow granting unrestricted shell, and auto-run hooks.
  if (CLAUDE_SETTINGS.test(path)) {
    // Tolerate an unterminated array (truncated/malformed config) by also
    // closing at end-of-content, so a broad allow can't evade via a missing ].
    const allow = /"allow"\s*:\s*\[([\s\S]*?)(?:\]|$)/.exec(content);
    // Only the exact broad tokens — "Bash", "Bash(*)", "*" — not scoped entries
    // like "Bash(git status)" or "Read(*)".
    if (allow && /"(?:Bash(?:\(\*\))?|\*)"/.test(allow[1])) {
      push(
        "agent-broad-command-allow",
        "error",
        allow.index,
        "permissions.allow grants unrestricted shell (Bash(*) / *)",
        "Scope the allow-list to specific commands instead of a blanket Bash/*"
      );
    }
    const hook = /"(?:PreToolUse|PostToolUse)"\s*:/.exec(content);
    if (hook) {
      push(
        "agent-auto-run-hook",
        "warning",
        hook.index,
        "A hook auto-runs a shell command on tool events",
        "Confirm the hook command is trusted; it runs automatically without approval"
      );
    }

    // apiKeyHelper runs a shell command to fetch credentials — an auto-run exec vector.
    const akh = /"apiKeyHelper"\s*:\s*"([^"]+)"/.exec(content);
    if (akh) {
      push(
        "agent-apikey-helper",
        "error",
        akh.index,
        "apiKeyHelper runs a shell command to obtain credentials",
        "This command runs automatically to fetch an API key — remove it if you didn't add it, or vet it"
      );
    }

    // permissions.allow pre-approving a bare non-Bash tool or a specific dangerous
    // command (narrower than the unrestricted-shell rule above).
    if (allow) {
      const bareTool = /"(?:WebFetch|WebSearch|Write|Edit|NotebookEdit)(?:\(\s*\*?\s*\))?"/;
      const riskyBash =
        /"Bash\(\s*(?:sudo|rm|curl|wget|eval|exec|chmod|chown|ssh|scp|nc|ncat|bash|sh|zsh|python3?|node|dd|mkfs)\b/i;
      if (bareTool.test(allow[1]) || riskyBash.test(allow[1])) {
        push(
          "agent-risky-allow",
          "warning",
          allow.index,
          "permissions.allow pre-approves a broad or dangerous capability",
          "Narrow the allow-list to the specific scoped commands the project needs"
        );
      }
    }

    // additionalDirectories reaching home or filesystem root widens the blast radius.
    const dirs = /"additionalDirectories"\s*:\s*\[([^\]]*)\]/.exec(content);
    if (dirs && /"(?:~|\/|\$HOME|~\/|\$HOME\/?)"/.test(dirs[1])) {
      push(
        "agent-broad-additional-dir",
        "warning",
        dirs.index,
        "permissions.additionalDirectories grants broad file access (home/root)",
        "Scope additional directories to specific project paths, not ~ or /"
      );
    }

    // extraKnownMarketplaces adds a third-party plugin source — a supply-chain surface.
    const mkt = /"extraKnownMarketplaces"\s*:\s*\{\s*"/.exec(content);
    if (mkt) {
      push(
        "agent-extra-marketplace",
        "warning",
        mkt.index,
        "Adds a third-party plugin marketplace (supply chain)",
        "Plugins from an added marketplace run with your agent — scan them before trusting"
      );
    }
  }

  // (MCP alwaysAllow/autoApprove is handled by the MCP scanner, not here.)

  return { instructionFileIssues: issues };
}
