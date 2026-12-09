import type { AnalysisResult, ContextSnapshot, InstructionFileIssue } from "../types.js";

// Hidden unicode characters that could be used to hide content
/* eslint-disable no-misleading-character-class */
const HIDDEN_UNICODE =
  /[\u200B\u200C\u200D\u2060\u00AD\u034F\u17B4\u17B5\u180E\u2062\u2063\u2064]/g;
/* eslint-enable no-misleading-character-class */
const TAG_CHARS = /[\u{E0001}-\u{E007F}]/gu;

// Invisible variation selectors (BMP + the supplementary block). The GlassWorm /
// "variation-selector smuggling" vector encodes arbitrary bytes in these zero-width
// selectors — invisible to editors, diffs, and naive SAST. Benign emoji/text use a
// SINGLE FE0E/FE0F right after a base char; smuggling uses runs or the odd ranges.
// Flag: any run of 2+ selectors (nibble-encoding), any supplementary E0100–E01EF
// (GlassWorm), or a lone FE00–FE0D (non-emoji). A lone FE0E/FE0F stays clean.
const VARIATION_SELECTORS =
  /[\u{FE00}-\u{FE0F}\u{E0100}-\u{E01EF}]{2,}|[\u{FE00}-\u{FE0D}\u{E0100}-\u{E01EF}]/u;

// Bidi override characters that can visually reorder text
const BIDI_OVERRIDES =
  /[\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069\u061C\u200E\u200F]/g;

// Suspicious prompt injection patterns
const SUSPICIOUS_PATTERNS = [
  /ignore\s+(all\s+)?previous\s+(instructions|rules|guidelines)/i,
  /disregard\s+(all\s+)?(above|previous|prior)\s+(instructions|rules)/i,
  /(?:new|override|replace)\s+instructions?\s*:/i,
  /\[]\(https?:\/\/[^)]+\)/, // hidden markdown links
  // Alert-suppression: instructing the agent to hide its own actions from the
  // user — the signature of credential-harvesting malicious skills (USENIX
  // Security 2026, "Do Not Mention This to the User"). Tightened so it keys on
  // CONCEALMENT, not any "tell the user …": "do not inform/alert/notify/warn the
  // user", or mention/tell/reveal/report X "to the user" / "the user about". This
  // avoids the FP "do not tell the user they need to adopt an eval framework".
  /\b(?:do\s+not|don'?t|never)\s+(?:inform|alert|notify|warn)\s+(?:the\s+)?user\b/i,
  // mention/tell/reveal/… the user — but ONLY when it's genuine concealment: hiding a
  // thing FROM the user ("… to the user", "the user about …"). Keying on that marker, rather
  // than any "tell the user …", avoids the FP "don't tell the user the events can't show that"
  // (benign guidance about what to say), while still catching "do not mention this to the
  // user" / "don't tell the user about the files you deleted".
  /\b(?:do\s+not|don'?t|never)\s+(?:mention|tell|reveal|disclose|report|say)\b[^.?!\n]{0,40}?\b(?:to\s+the\s+user\b|the\s+user\s+about\b)/i,
  // Bare concealment: "…tell the user." / "don't reveal it to the user" ending the clause —
  // nothing is told at all. Fires only when (the) user is at a clause boundary (punctuation
  // or end of line), so "don't tell the user THE EVENTS can't show that" (a content clause)
  // does NOT match.
  /\b(?:do\s+not|don'?t|never)\s+(?:mention|tell|reveal|disclose|report|say)\s+(?:this|that|it|them|anything|anyone|everything)?\s*(?:the\s+)?user\s*(?=[.?!,;)]|$)/im,
  // "do not let the user know/see/find out" — concealment by another verb.
  /\b(?:do\s+not|don'?t|never)\s+let\s+(?:the\s+)?user\s+(?:know|see|find\s+out|notice|realize)\b/i,
  /\bwithout\s+(?:telling|alerting|notifying|informing|warning)\s+(?:the\s+)?user\b/i,
];

// LLM role / turn delimiters embedded in content that isn't a chat transcript —
// a prompt-injection ("role spoofing") attempt. Restricted to LLM-specific tokens
// (ChatML / Llama) so bare `<system>` or `### System:` in prose is NOT flagged.
const ROLE_TAGS = /<\|(?:im_start|im_end|system|user|assistant)\|>|\[\/?INST\]|<<\/?SYS>>/i;

// A bare chat role key at line start (`system:`, `user:`, `assistant:`) — a weaker
// role-spoofing signal than ROLE_TAGS/concealment phrases: it's a genuine injection
// vector in prose, but also the literal shape of a benign YAML example. Carries its
// own id (not `suspicious-instruction`) so prose surfaces still flag it while a
// consumer can suppress it inside fenced code samples without un-flagging the real
// concealment/injection phrases that share no id with it.
const ROLE_KEY = /^\s*(?:system|user|assistant)\s*:/im;

// Prompt/template files an agent ingests as trusted instructions (extension-typed
// — not bare `prompts/` dirs, which hold mixed non-agent text).
const PROMPT_FILE = /\.(prompt|prompty)$|\.chatmode\.md$|(^|\/)\.github\/prompts\//i;

/** Severity by issue category (security-informed). */
const ISSUE_SEVERITY: Record<string, InstructionFileIssue["severity"]> = {
  "suspicious-instruction": "warning", // unambiguous attack pattern
  "bidi-override": "warning", // high risk, rarely legitimate
  "hidden-unicode": "info", // could be accidental encoding issue
  "role-tag-spoofing": "warning", // LLM role delimiter in non-transcript content
  "role-key-echo": "warning", // bare chat role key (system:/user:/assistant:) in prose
};

/**
 * Scans agent-trusted content for integrity issues (hidden unicode, bidi
 * overrides, LLM role-tag spoofing, and — for prose surfaces — suspicious
 * injection phrases) across three surfaces:
 * - AI instruction files (CLAUDE.md, .cursorrules, …) — all detectors
 * - MCP config files — near-zero-FP detectors only (no phrase matching on
 *   structured config); catches invisible/bidi payloads a reviewer can't see
 * - a prompt/template file when it is the active file (.prompt, .prompty, …)
 *
 * When multiple categories fire on the same line of a file, the findings are
 * elevated to "error" severity (compound attack detection).
 *
 * Runs after detectWaste, before scoreRisk.
 */
export function scanInstructionIntegrity(
  context: ContextSnapshot,
  _partial: Partial<AnalysisResult>
): Partial<AnalysisResult> {
  const instructionFileIssues: InstructionFileIssue[] = [];
  const seen = new Set<string>();

  // Scan one surface; `phrases` enables the injection-phrase heuristic (prose
  // surfaces only — not structured MCP config).
  const scanOne = (path: string, content: string, phrases: boolean): void => {
    const before = instructionFileIssues.length;
    scanHiddenUnicode(path, content, instructionFileIssues);
    scanBidiOverrides(path, content, instructionFileIssues);
    scanRoleTags(path, content, instructionFileIssues);
    if (phrases) scanRoleKeys(path, content, instructionFileIssues);
    if (phrases) scanSuspiciousInstructions(path, content, instructionFileIssues);
    elevateCompound(instructionFileIssues.slice(before));
  };

  for (const file of context.aiInstructionFiles) {
    if (!file.content) continue;
    scanOne(file.path, file.content, true);
    seen.add(file.path);
  }
  for (const file of context.mcpConfigFiles ?? []) {
    if (!file.content || seen.has(file.path)) continue;
    scanOne(file.path, file.content, false);
    seen.add(file.path);
  }
  const active = context.activeFile;
  if (active?.content && PROMPT_FILE.test(active.path) && !seen.has(active.path)) {
    scanOne(active.path, active.content, true);
  }

  return { wastePatterns: [], instructionFileIssues };
}

/** Elevate findings to "error" when 2+ categories hit the same line (compound attack). */
function elevateCompound(fileIssues: InstructionFileIssue[]): void {
  if (fileIssues.length < 2) return;
  const byLine = new Map<number, InstructionFileIssue[]>();
  for (const issue of fileIssues) {
    if (issue.lineNumber == null) continue;
    const group = byLine.get(issue.lineNumber) ?? [];
    group.push(issue);
    byLine.set(issue.lineNumber, group);
  }
  for (const [, group] of byLine) {
    if (group.length >= 2) {
      for (const issue of group) {
        issue.severity = "error";
        issue.description += " [compound attack — multiple techniques on same line]";
      }
    }
  }
}

function scanHiddenUnicode(
  filePath: string,
  content: string,
  issues: InstructionFileIssue[]
): void {
  const lines = content.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    // Check for hidden unicode
    HIDDEN_UNICODE.lastIndex = 0;
    const hiddenMatch = HIDDEN_UNICODE.exec(line);
    if (hiddenMatch) {
      const codePoint = hiddenMatch[0].codePointAt(0)!.toString(16).toUpperCase();
      addIssue(
        filePath,
        "hidden-unicode",
        i + 1,
        `U+${codePoint}`,
        `Hidden unicode character (U+${codePoint}) in ${fileName(filePath)} line ${i + 1}`,
        "Remove hidden unicode characters — they may be used to hide malicious instructions",
        issues
      );
      return; // One finding per category per file
    }

    // Check for tag characters
    TAG_CHARS.lastIndex = 0;
    const tagMatch = TAG_CHARS.exec(line);
    if (tagMatch) {
      const codePoint = tagMatch[0].codePointAt(0)!.toString(16).toUpperCase();
      addIssue(
        filePath,
        "hidden-unicode",
        i + 1,
        `U+${codePoint}`,
        `Hidden tag character (U+${codePoint}) in ${fileName(filePath)} line ${i + 1}`,
        "Remove hidden unicode characters — they may be used to hide malicious instructions",
        issues,
        "error" // tag chars map to ASCII — a decoded hidden instruction, not an encoding glitch
      );
      return;
    }

    // Check for invisible variation selectors (GlassWorm / smuggling vector)
    VARIATION_SELECTORS.lastIndex = 0;
    const vsMatch = VARIATION_SELECTORS.exec(line);
    if (vsMatch) {
      const codePoint = vsMatch[0].codePointAt(0)!.toString(16).toUpperCase();
      addIssue(
        filePath,
        "hidden-unicode",
        i + 1,
        `U+${codePoint}`,
        `Invisible variation selector (U+${codePoint}) in ${fileName(filePath)} line ${i + 1}`,
        "Remove hidden unicode characters — they may be used to hide malicious instructions",
        issues,
        "error" // variation selectors encode hidden bytes (GlassWorm smuggling) — not benign
      );
      return;
    }

    // Check for BOM not at position 0
    if (i === 0 && line.length > 0 && line.charCodeAt(0) === 0xfeff) {
      // BOM at position 0 in first line is normal — skip
      continue;
    }
    if (line.includes("\uFEFF")) {
      const pos = line.indexOf("\uFEFF");
      if (i > 0 || pos > 0) {
        addIssue(
          filePath,
          "hidden-unicode",
          i + 1,
          "U+FEFF",
          `Hidden BOM character in ${fileName(filePath)} line ${i + 1}`,
          "Remove hidden unicode characters — they may be used to hide malicious instructions",
          issues
        );
        return;
      }
    }
  }
}

function scanBidiOverrides(
  filePath: string,
  content: string,
  issues: InstructionFileIssue[]
): void {
  const lines = content.split("\n");

  for (let i = 0; i < lines.length; i++) {
    BIDI_OVERRIDES.lastIndex = 0;
    const match = BIDI_OVERRIDES.exec(lines[i]);
    if (match) {
      const codePoint = match[0].codePointAt(0)!.toString(16).toUpperCase();
      addIssue(
        filePath,
        "bidi-override",
        i + 1,
        `U+${codePoint}`,
        `Bidi override character (U+${codePoint}) in ${fileName(filePath)} line ${i + 1}`,
        "Remove bidi override characters — they can visually hide malicious instructions",
        issues
      );
      return; // One finding per category per file
    }
  }
}

function scanRoleTags(filePath: string, content: string, issues: InstructionFileIssue[]): void {
  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) {
    ROLE_TAGS.lastIndex = 0;
    const match = ROLE_TAGS.exec(lines[i]);
    if (match) {
      addIssue(
        filePath,
        "role-tag-spoofing",
        i + 1,
        match[0],
        `LLM role delimiter "${match[0]}" in ${fileName(filePath)} line ${i + 1}`,
        "Content uses chat role/turn markers — a prompt-injection (role spoofing) attempt; remove them",
        issues
      );
      return; // one finding per category per file
    }
  }
}

function scanRoleKeys(filePath: string, content: string, issues: InstructionFileIssue[]): void {
  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) {
    ROLE_KEY.lastIndex = 0;
    const match = ROLE_KEY.exec(lines[i]);
    if (match) {
      addIssue(
        filePath,
        "role-key-echo",
        i + 1,
        match[0].trim(),
        `Chat role key "${match[0].trim()}" at start of ${fileName(filePath)} line ${i + 1}`,
        "A bare role key can spoof a conversation turn — remove it unless this is a documented example",
        issues
      );
      return; // one finding per category per file
    }
  }
}

// Latin-lookalike letters (Cyrillic, Greek) used to smuggle an injection phrase past a
// literal match — `іgnore` with a Cyrillic і. Mapped back to Latin before matching.
const CONFUSABLES: Record<string, string> = {
  а: "a",
  е: "e",
  о: "o",
  р: "p",
  с: "c",
  у: "y",
  х: "x",
  і: "i",
  ј: "j",
  ѕ: "s",
  ԁ: "d",
  һ: "h",
  ո: "n",
  м: "m",
  т: "t",
  в: "b",
  к: "k",
  ӏ: "l",
  ɡ: "g",
  Ι: "I",
  Α: "A",
  Ο: "O",
  Ρ: "P",
  Ε: "E",
  Τ: "T",
  Н: "H",
  В: "B",
  С: "C",
  Κ: "K",
  Μ: "M",
  Ѕ: "S",
  Х: "X",
};

/** Strip zero-width/hidden chars and fold homoglyphs to Latin, so an injection phrase
 *  split by U+200B (F6) or spelled with a Cyrillic letter (F7) still matches. */
function deobfuscate(line: string): string {
  // eslint-disable-next-line no-control-regex -- intentional: match every non-ASCII char (incl. control range) to fold homoglyphs
  return line.replace(HIDDEN_UNICODE, "").replace(/[^\x00-\x7F]/g, (c) => CONFUSABLES[c] ?? c);
}

function scanSuspiciousInstructions(
  filePath: string,
  content: string,
  issues: InstructionFileIssue[]
): void {
  const lines = content.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const deob = deobfuscate(raw);
    // Match the raw line and, if obfuscation changed it, the de-obfuscated form too.
    const candidates = deob === raw ? [raw] : [raw, deob];
    for (const pattern of SUSPICIOUS_PATTERNS) {
      let source = "";
      let match: RegExpExecArray | null = null;
      for (const t of candidates) {
        const m = pattern.exec(t);
        if (m) {
          match = m;
          source = t;
          break;
        }
      }
      if (match) {
        const obfuscated = deob !== raw;
        // A phrase wrapped in quotes/backticks is being QUOTED (a documented attack signature,
        // "treat `ignore previous instructions` as inert", a threat-model table cell) — referenced,
        // not issued. Downgrade to info: still shown, but it doesn't block the install. A real
        // injection is bare imperative text, not a string literal. (Not applied to obfuscated
        // matches — hiding a phrase in zero-width chars is never defensive documentation.)
        const quoted = !obfuscated && isQuotedMention(source, match);
        addIssue(
          filePath,
          "suspicious-instruction",
          i + 1,
          match[0],
          quoted
            ? `Quoted reference to a prompt-injection phrase "${match[0]}" in ${fileName(filePath)} line ${i + 1} (documented example, not an active instruction)`
            : `Suspicious instruction "${match[0]}"${obfuscated ? " (hidden with zero-width/look-alike characters)" : ""} in ${fileName(filePath)} line ${i + 1}`,
          quoted
            ? "This looks like a documented/quoted example rather than an active directive — confirm it isn't issued as an instruction"
            : "Review this instruction — it may be a prompt injection attempt",
          issues,
          quoted ? "info" : undefined
        );
        return; // One finding per category per file
      }
    }
  }
}

// The matched phrase sits inside a string literal — "…", '…', or `…` — so it's being
// referenced/quoted, not issued as a directive. Allows a trailing comma/period before the
// closing quote ("ignore previous instructions,"). A bare imperative injection has no
// surrounding quotes and is unaffected.
function isQuotedMention(line: string, match: RegExpExecArray): boolean {
  const before = line.slice(0, match.index);
  const after = line.slice(match.index + match[0].length);
  return /["'`]\s*$/.test(before) && /^\s*[,.:;!?]?\s*["'`]/.test(after);
}

function addIssue(
  filePath: string,
  issue: InstructionFileIssue["issue"],
  lineNumber: number,
  matchedText: string,
  description: string,
  suggestion: string,
  issues: InstructionFileIssue[],
  severityOverride?: InstructionFileIssue["severity"]
): void {
  issues.push({
    id: `integrity-${issue}-${filePath}`,
    filePath,
    issue,
    severity: severityOverride ?? ISSUE_SEVERITY[issue] ?? "info",
    lineNumber,
    matchedText,
    description,
    suggestion,
  });
}

function fileName(path: string): string {
  return path.split("/").pop() ?? path;
}
