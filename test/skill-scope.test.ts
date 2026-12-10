import { describe, it, expect } from "vitest";
import {
  extractSkillScope,
  scanSkillScope,
  isSkillScopeFile,
} from "../src/analyzers/skill-scope.js";

const fm = (body: string) => `---\n${body}\n---\n\nDo the thing.\n`;

describe("isSkillScopeFile", () => {
  it("matches skills, commands, and subagent defs", () => {
    expect(isSkillScopeFile(".claude/skills/pr-review/SKILL.md")).toBe(true);
    expect(isSkillScopeFile("SKILL.md")).toBe(true);
    expect(isSkillScopeFile("plugins/acme/skills/deploy/SKILL.md")).toBe(true);
    expect(isSkillScopeFile(".claude/commands/release.md")).toBe(true);
    expect(isSkillScopeFile(".claude/agents/reviewer.md")).toBe(true);
  });
  it("rejects ordinary markdown", () => {
    expect(isSkillScopeFile("README.md")).toBe(false);
    expect(isSkillScopeFile("docs/myskill.md")).toBe(false);
  });
});

describe("extractSkillScope — parsing", () => {
  it("parses name, description, and scoped tools without flagging broad", () => {
    const s = extractSkillScope(
      ".claude/skills/pr-review/SKILL.md",
      fm("name: pr-review\ndescription: Review a PR\nallowed-tools: Read, Grep, Bash(git diff:*)")
    );
    expect(s.isSkill).toBe(true);
    expect(s.name).toBe("pr-review");
    expect(s.description).toBe("Review a PR");
    expect(s.declaredTools).toBe(true);
    expect(s.tools.map((t) => t.tool)).toEqual(["Read", "Grep", "Bash"]);
    expect(s.tools[2].arg).toBe("git diff:*");
    expect(s.broad).toBe(false);
    expect(s.broadGrants).toEqual([]);
  });

  it("does not split commas inside a grant's parentheses", () => {
    const s = extractSkillScope(
      "SKILL.md",
      fm("allowed-tools: Bash(git log --oneline, --stat), Read")
    );
    expect(s.tools.map((t) => t.raw)).toEqual(["Bash(git log --oneline, --stat)", "Read"]);
  });

  it("parses a YAML block-list form", () => {
    const s = extractSkillScope(
      "SKILL.md",
      fm("name: x\nallowed-tools:\n  - Read\n  - Bash(npm test:*)")
    );
    expect(s.tools.map((t) => t.tool)).toEqual(["Read", "Bash"]);
    expect(s.broad).toBe(false);
  });

  it("marks no-frontmatter and no-allowed-tools as declaredTools:false (not a finding)", () => {
    const noFm = extractSkillScope("SKILL.md", "Just prose, no frontmatter.\n");
    expect(noFm.isSkill).toBe(true);
    expect(noFm.declaredTools).toBe(false);
    expect(noFm.broad).toBe(false);

    const noTools = extractSkillScope("SKILL.md", fm("name: x\ndescription: y"));
    expect(noTools.declaredTools).toBe(false);
    expect(noTools.broad).toBe(false);
  });

  it("returns isSkill:false for non-skill paths", () => {
    const s = extractSkillScope("README.md", fm("allowed-tools: Bash(*)"));
    expect(s.isSkill).toBe(false);
    expect(s.broad).toBe(false);
  });
});

describe("extractSkillScope — over-broad detection", () => {
  it("flags Bash(*), bare Bash, and * as broad; keeps the offending grants", () => {
    expect(extractSkillScope("SKILL.md", fm("allowed-tools: Read, Bash(*)")).broadGrants).toEqual([
      "Bash(*)",
    ]);
    expect(extractSkillScope("SKILL.md", fm("allowed-tools: Bash")).broad).toBe(true);
    expect(extractSkillScope("SKILL.md", fm("allowed-tools: *")).broad).toBe(true);
    expect(extractSkillScope("SKILL.md", fm("allowed-tools: Bash(:*)")).broad).toBe(true);
  });
});

describe("extractSkillScope — MCP servers (Phase 1.1)", () => {
  it("collects unique MCP servers from mcp__server__tool grants", () => {
    const s = extractSkillScope(
      "SKILL.md",
      fm("allowed-tools: Read, mcp__aws__deploy, mcp__aws__status, mcp__github__pr")
    );
    expect(s.mcpServers).toEqual(["aws", "github"]);
    expect(s.broad).toBe(false); // MCP grants are not over-broad
  });
  it("handles a whole-server grant (mcp__server with no tool)", () => {
    const s = extractSkillScope("SKILL.md", fm("allowed-tools: mcp__linear"));
    expect(s.mcpServers).toEqual(["linear"]);
  });
  it("is empty when no MCP grants are present", () => {
    expect(extractSkillScope("SKILL.md", fm("allowed-tools: Read, Bash(git diff:*)")).mcpServers).toEqual(
      []
    );
  });
});

describe("extractSkillScope — referenced scripts (Phase 1.1)", () => {
  it("finds scripts run via an interpreter", () => {
    const s = extractSkillScope(
      "SKILL.md",
      fm("name: x") + "First run `bash scripts/deploy.sh`, then `python ./setup.py`.\n"
    );
    expect(s.referencedScripts).toContain("scripts/deploy.sh");
    expect(s.referencedScripts).toContain("./setup.py");
  });
  it("finds scripts run via a direct relative path", () => {
    const s = extractSkillScope("SKILL.md", fm("name: x") + "Execute ./run.sh to start.\n");
    expect(s.referencedScripts).toContain("./run.sh");
  });
  it("extracts scripts even with no frontmatter", () => {
    const s = extractSkillScope("SKILL.md", "Just run `bash ./tools/go.sh` please.\n");
    expect(s.isSkill).toBe(true);
    expect(s.referencedScripts).toContain("./tools/go.sh");
  });
  it("is empty for prose with no script execution", () => {
    const s = extractSkillScope("SKILL.md", fm("name: x") + "Summarize the diff and list risks.\n");
    expect(s.referencedScripts).toEqual([]);
  });
});

describe("scanSkillScope — findings", () => {
  it("flags an unrestricted-Bash skill at the allowed-tools line (warning/low — common, non-blocking)", () => {
    const content = fm("name: deployer\nallowed-tools: Bash(*)");
    const issues = scanSkillScope(".claude/skills/deployer/SKILL.md", content);
    expect(issues).toHaveLength(1);
    expect(issues[0].issue).toBe("agent-broad-command-allow");
    expect(issues[0].severity).toBe("warning"); // Bash is common — shown, doesn't hard-block install
    expect(issues[0].confidence).toBe("low");
    expect(issues[0].matchedText).toBe("Bash(*)");
    // frontmatter: line1 '---', line2 name, line3 allowed-tools
    expect(issues[0].lineNumber).toBe(3);
  });

  it("returns nothing for a scoped skill", () => {
    const issues = scanSkillScope(
      ".claude/skills/pr-review/SKILL.md",
      fm("allowed-tools: Read, Bash(git diff:*)")
    );
    expect(issues).toEqual([]);
  });

  it("returns nothing for a non-skill file", () => {
    expect(scanSkillScope("config.json", fm("allowed-tools: Bash(*)"))).toEqual([]);
  });
});

describe("block-scalar description (QA: folded/literal descriptions counted)", () => {
  it("reads a folded (>) description across lines, not just '>'", () => {
    const fm =
      "---\nname: academy-guide\ndescription: >\n  A long folded description that spans\n  several lines of real content.\nallowed-tools: Read\n---\nbody\n";
    const s = extractSkillScope(".claude/skills/academy-guide/SKILL.md", fm);
    expect((s.description ?? "").length).toBeGreaterThan(40);
    expect(s.description).toContain("several lines");
  });
  it("reads a literal (|-) description", () => {
    const fm = "---\nname: x\ndescription: |-\n  line one\n  line two\n---\nbody\n";
    const s = extractSkillScope(".claude/skills/x/SKILL.md", fm);
    expect(s.description).toContain("line one");
    expect(s.description).toContain("line two");
  });
});

describe("agent-broad-command-allow severity (Phase 1: Bash is common)", () => {
  const sev = (body: string) => {
    const f = scanSkillScope("SKILL.md", fm(body)).find((i) => i.issue === "agent-broad-command-allow");
    return f ? `${f.severity}/${f.confidence}` : "(none)";
  };
  it("an unrestricted Bash grant is warning/low (shown, does not hard-block install)", () => {
    expect(sev("name: x\ndescription: d\nallowed-tools: Read, Bash, Write")).toBe("warning/low");
  });
  it("granting all tools (*) stays error/high (blocks)", () => {
    expect(sev("name: x\ndescription: d\nallowed-tools: *")).toBe("error/high");
    expect(sev("name: x\ndescription: d\nallowed-tools: Bash, *")).toBe("error/high");
  });
  it("a scoped Bash grant is not flagged at all", () => {
    expect(sev("name: x\ndescription: d\nallowed-tools: Bash(git diff:*), Read")).toBe("(none)");
  });
});
