import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { existsSync, statSync } from 'fs';
import { randomUUID } from 'crypto';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

// ── Language detection ───────────────────────────────────────────────────────

const EXT_TO_GRAUDIT: Record<string, string> = {
  '.php': 'php', '.php3': 'php', '.php4': 'php', '.php5': 'php',
  '.js': 'js', '.ts': 'js', '.jsx': 'js', '.tsx': 'js', '.mjs': 'js', '.cjs': 'js',
  '.java': 'java',
  '.py': 'python', '.pyw': 'python',
  '.rb': 'ruby',
  '.c': 'c', '.cpp': 'c', '.cc': 'c', '.h': 'c', '.hpp': 'c',
  '.go': 'go',
  '.cs': 'dotnet',
  '.pl': 'perl', '.pm': 'perl',
  '.asp': 'asp', '.aspx': 'asp',
  '.kt': 'android', '.kts': 'android',
};

function grauditDbsFromExtOutput(extCountOutput: string): string {
  const dbs = new Set<string>(['code']); // 'code' = generic patterns, always included
  for (const line of extCountOutput.trim().split('\n').slice(0, 6)) {
    const m = line.trim().match(/^\d+\s+(\.[a-z0-9]+)$/);
    if (m) {
      const db = EXT_TO_GRAUDIT[m[1]];
      if (db) dbs.add(db);
    }
  }
  return Array.from(dbs).join(',');
}

// ── Result types ─────────────────────────────────────────────────────────────

interface SemgrepFinding {
  check_id: string;
  path: string;
  start: { line: number };
  extra: { severity: string; message: string };
}

interface BanditFinding {
  filename: string;
  line_number: number;
  issue_severity: string;
  issue_confidence: string;
  issue_text: string;
  test_id: string;
  test_name: string;
}

interface GitleaksFinding {
  Description: string;
  File: string;
  StartLine: number;
  RuleID: string;
  Secret?: string;
  Match?: string;
}

interface ToolResult<T> {
  count: number;
  findings: T[];
}

function safeParseJson<T>(str: string, fallback: T): T {
  try {
    const trimmed = str.trim();
    // Find first valid JSON object/array
    const start = trimmed.search(/[{[]/);
    return start >= 0 ? JSON.parse(trimmed.slice(start)) as T : fallback;
  } catch {
    return fallback;
  }
}

// ── Report generation ─────────────────────────────────────────────────────────

function buildReport(opts: {
  projectName: string;
  localPath: string;
  timestamp: string;
  version: string;
  toolsRun: string[];
  languages: string;
  semgrep: ToolResult<SemgrepFinding>;
  bandit: ToolResult<BanditFinding> | null;
  gitleaks: ToolResult<GitleaksFinding>;
  grauditOutput: string;
  grauditDbs: string;
}): string {
  const {
    projectName, localPath, timestamp, version, toolsRun, languages,
    semgrep, bandit, gitleaks, grauditOutput, grauditDbs,
  } = opts;

  const lines: string[] = [];
  const totalFindings = semgrep.count + (bandit?.count ?? 0) + gitleaks.count;
  const grauditHits = grauditOutput.split('\n').filter(l => l.trim() && !l.startsWith('#')).length;

  lines.push(`# SAST Security Report`);
  lines.push('');
  lines.push(`| Field | Value |`);
  lines.push(`|-------|-------|`);
  lines.push(`| **Project** | ${projectName} |`);
  lines.push(`| **Version** | ${version} |`);
  lines.push(`| **Scan Date** | ${timestamp} |`);
  lines.push(`| **Source** | ${localPath} |`);
  lines.push(`| **Tools** | ${toolsRun.join(', ')} |`);
  lines.push(`| **Languages Detected** | ${languages || 'unknown'} |`);
  lines.push(`| **Total Findings** | **${totalFindings}** |`);
  lines.push('');

  // Executive Summary table
  lines.push('## Executive Summary');
  lines.push('');
  lines.push('| Tool | Findings | Notes |');
  lines.push('|------|----------|-------|');
  if (toolsRun.includes('semgrep')) {
    lines.push(`| Semgrep | ${semgrep.count} | Multi-language SAST |`);
  }
  if (bandit !== null) {
    lines.push(`| Bandit | ${bandit.count} | Python security linter |`);
  } else if (toolsRun.includes('bandit')) {
    lines.push(`| Bandit | 0 | Skipped — no Python files detected |`);
  }
  if (toolsRun.includes('gitleaks')) {
    lines.push(`| Gitleaks | ${gitleaks.count} | Secrets & credential scanning |`);
  }
  if (toolsRun.includes('graudit')) {
    lines.push(`| Graudit | ${grauditHits} lines | Pattern matching (dbs: ${grauditDbs}) |`);
  }
  lines.push('');

  // ── Semgrep ────────────────────────────────────────────────────────────────
  if (toolsRun.includes('semgrep')) {
    lines.push('---');
    lines.push('');
    lines.push(`## Semgrep (${semgrep.count} findings)`);
    lines.push('');
    if (semgrep.findings.length === 0) {
      lines.push('*No findings.*');
    } else {
      for (const f of semgrep.findings) {
        const sev = (f.extra.severity ?? 'INFO').toUpperCase();
        lines.push(`### [${sev}] \`${f.check_id}\``);
        lines.push(`**Location**: \`${f.path}:${f.start.line}\``);
        lines.push('');
        lines.push(f.extra.message);
        lines.push('');
      }
      if (semgrep.count > semgrep.findings.length) {
        lines.push(`> *${semgrep.count - semgrep.findings.length} additional findings omitted. See full tool output.*`);
        lines.push('');
      }
    }
  }

  // ── Bandit ─────────────────────────────────────────────────────────────────
  if (bandit !== null && toolsRun.includes('bandit')) {
    lines.push('---');
    lines.push('');
    lines.push(`## Bandit — Python Security (${bandit.count} findings)`);
    lines.push('');
    if (bandit.findings.length === 0) {
      lines.push('*No findings.*');
    } else {
      for (const f of bandit.findings) {
        lines.push(`### [${f.issue_severity}/${f.issue_confidence}] ${f.test_id}: ${f.test_name}`);
        lines.push(`**Location**: \`${f.filename}:${f.line_number}\``);
        lines.push('');
        lines.push(f.issue_text);
        lines.push('');
      }
      if (bandit.count > bandit.findings.length) {
        lines.push(`> *${bandit.count - bandit.findings.length} additional findings omitted.*`);
        lines.push('');
      }
    }
  }

  // ── Gitleaks ───────────────────────────────────────────────────────────────
  if (toolsRun.includes('gitleaks')) {
    lines.push('---');
    lines.push('');
    lines.push(`## Gitleaks — Secrets & Credentials (${gitleaks.count} detected)`);
    lines.push('');
    if (gitleaks.findings.length === 0) {
      lines.push('*No secrets detected.*');
    } else {
      for (const f of gitleaks.findings) {
        lines.push(`### [HIGH] ${f.Description}`);
        lines.push(`**File**: \`${f.File}:${f.StartLine}\``);
        lines.push(`**Rule**: \`${f.RuleID}\``);
        if (f.Secret) {
          lines.push(`**Match**: \`${f.Secret.slice(0, 12)}...\` *(truncated)*`);
        }
        lines.push('');
      }
      if (gitleaks.count > gitleaks.findings.length) {
        lines.push(`> *${gitleaks.count - gitleaks.findings.length} additional secrets omitted.*`);
        lines.push('');
      }
    }
  }

  // ── Graudit ────────────────────────────────────────────────────────────────
  if (toolsRun.includes('graudit')) {
    lines.push('---');
    lines.push('');
    lines.push(`## Graudit — Pattern Matching (databases: ${grauditDbs})`);
    lines.push('');
    lines.push('```');
    lines.push(grauditOutput.slice(0, 15_000) || '(no output)');
    lines.push('```');
    lines.push('');
  }

  lines.push('---');
  lines.push('');
  lines.push('*Report generated by kali-mcp. For authorized penetration testing only.*');

  return lines.join('\n');
}

// ── Inline summary (returned to AI assistant) ────────────────────────────────

function buildInlineSummary(opts: {
  projectName: string;
  version: string;
  reportPath: string;
  semgrep: ToolResult<SemgrepFinding>;
  bandit: ToolResult<BanditFinding> | null;
  gitleaks: ToolResult<GitleaksFinding>;
  grauditLines: number;
}): string {
  const { projectName, version, reportPath, semgrep, bandit, gitleaks, grauditLines } = opts;
  const total = semgrep.count + (bandit?.count ?? 0) + gitleaks.count;

  const lines = [
    `## SAST Scan Complete — ${projectName} (${version})`,
    '',
    `| Tool | Findings |`,
    `|------|----------|`,
    `| Semgrep | ${semgrep.count} |`,
    bandit !== null ? `| Bandit | ${bandit.count} |` : `| Bandit | skipped (no .py) |`,
    `| Gitleaks | ${gitleaks.count} secrets |`,
    `| Graudit | ${grauditLines} pattern matches |`,
    `| **Total** | **${total}** |`,
    '',
    `**Full report**: \`${reportPath}\` on Kali`,
    '',
  ];

  const previews: string[] = [];

  for (const f of semgrep.findings.slice(0, 5)) {
    previews.push(`- **[Semgrep ${(f.extra.severity ?? 'INFO').toUpperCase()}]** \`${f.check_id}\` at \`${f.path}:${f.start.line}\``);
  }
  for (const f of (bandit?.findings ?? []).slice(0, 3)) {
    previews.push(`- **[Bandit ${f.issue_severity}]** ${f.test_id}: ${f.test_name} at \`${f.filename}:${f.line_number}\``);
  }
  for (const f of gitleaks.findings.slice(0, 3)) {
    previews.push(`- **[Gitleaks HIGH]** ${f.Description} at \`${f.File}:${f.StartLine}\``);
  }

  if (previews.length > 0) {
    lines.push('### Top Findings Preview');
    lines.push('');
    lines.push(...previews);
  } else {
    lines.push('*No findings across all tools.*');
  }

  return lines.filter((l) => l !== undefined).join('\n');
}

// ── Tool registration ─────────────────────────────────────────────────────────

export function registerSastTool(server: McpServer): void {
  server.tool(
    'sast_scan',
    'Perform Static Application Security Testing (SAST) on a local code directory. ' +
    'Syncs code to Kali Linux via SFTP, runs Semgrep (multi-language), Bandit (Python), ' +
    'Gitleaks (secrets), and Graudit (language-targeted pattern matching) in parallel, ' +
    'then generates a versioned consolidated security report saved to the Kali machine. ' +
    'Uploaded source code is deleted after scanning.',
    {
      local_path: z.string().min(1).describe(
        'Absolute path to the local code directory to scan. Example: "/Users/me/projects/myapp"'
      ),
      project_name: z.string().min(1).regex(/^[a-zA-Z0-9_-]+$/, 'Only alphanumeric, hyphens, underscores').describe(
        'Project name used to organise versioned reports. Example: "myapp" or "backend-api"'
      ),
      tools: z.array(z.enum(['semgrep', 'bandit', 'gitleaks', 'graudit']))
        .default(['semgrep', 'bandit', 'gitleaks', 'graudit'])
        .describe(
          'Which SAST tools to run. Defaults to all four. ' +
          'Bandit is automatically skipped when no Python files are found regardless of this setting.'
        ),
      exclude_patterns: z.array(z.string())
        .default(['node_modules', '.git', 'dist', 'build', '__pycache__', 'venv', '.venv', '*.lock', 'vendor', 'target'])
        .describe('File/directory names to exclude from upload and scanning.'),
    },
    async ({ local_path, project_name, tools, exclude_patterns }) => {
      if (!existsSync(local_path)) return makeErrorResult(`Local path does not exist: ${local_path}`);
      if (!statSync(local_path).isDirectory()) return makeErrorResult(`Not a directory: ${local_path}`);

      const uuid = randomUUID().slice(0, 8);
      const remoteSrc = `/tmp/kali-sast-${uuid}/src`;
      const reportDir = `${config.kaliReportDir}/sast/${project_name}`;
      const now = new Date();
      const datePart = now.toISOString().replace('T', '_').replace(/:/g, '').slice(0, 15);
      const toolsTag = tools.length === 4 ? 'all' : tools.join('+');

      logCommand('sast_scan', `upload+scan ${local_path} [${tools.join(',')}]`, local_path);

      try {
        // 1. Create remote dirs
        await sshClient.exec(`mkdir -p "${remoteSrc}" "${reportDir}"`, 30_000);

        // 2. Determine version number (count existing .md reports + 1)
        const versionRes = await sshClient.exec(
          `count=$(ls -1 "${reportDir}" 2>/dev/null | grep -c '\\.md$' 2>/dev/null || echo 0); printf "%03d" $((count + 1))`,
          15_000
        );
        const version = `v${versionRes.stdout.trim() || '001'}`;
        const reportFile = `${version}_${datePart}_sast_${toolsTag}.md`;
        const reportPath = `${reportDir}/${reportFile}`;

        // 3. Upload local code to Kali
        await sshClient.uploadDirectory(local_path, remoteSrc, exclude_patterns);

        // 4. Language detection (for Bandit Python check + Graudit DB selection)
        const extRes = await sshClient.exec(
          `find "${remoteSrc}" -type f -name '*.*' | grep -oE '\\.[^./]+$' | tr '[:upper:]' '[:lower:]' | sort | uniq -c | sort -rn | head -10`,
          15_000
        );
        const hasPython = /\.py\b/.test(extRes.stdout);
        const grauditDbs = grauditDbsFromExtOutput(extRes.stdout);
        const detectedLangs = [...new Set(
          extRes.stdout.trim().split('\n').slice(0, 5)
            .map(l => { const m = l.trim().match(/^\d+\s+(\.[a-z0-9]+)$/); return m?.[1]; })
            .filter(Boolean)
        )].join(', ');

        // 5. Run tools in parallel
        const runIfEnabled = (name: string, cmd: string, timeout: number) =>
          tools.includes(name as never)
            ? sshClient.exec(cmd, timeout)
            : Promise.resolve({ stdout: '{"count":0,"findings":[]}', stderr: '', exitCode: 0 });

        const PY = `python3 -c`;

        const [semgrepRes, banditRes, gitleaksRes, grauditRes] = await Promise.all([
          // Semgrep — multi-language
          runIfEnabled('semgrep',
            `cd "${remoteSrc}" && (which semgrep >/dev/null 2>&1 && ` +
            `semgrep --config=auto --json . 2>/dev/null | ` +
            `${PY} "import json,sys; d=json.load(sys.stdin); r=d.get('results',[]); ` +
            `sev_order={'ERROR':0,'WARNING':1,'INFO':2}; ` +
            `r.sort(key=lambda x: sev_order.get(x.get('extra',{}).get('severity','INFO'),3)); ` +
            `print(json.dumps({'count':len(r),'findings':r[:25]}))" 2>/dev/null) ` +
            `|| echo '{"count":0,"findings":[]}'`,
            config.timeouts.sast
          ),

          // Bandit — Python only
          (hasPython && tools.includes('bandit'))
            ? sshClient.exec(
                `bandit -r "${remoteSrc}" -f json -q 2>/dev/null | ` +
                `${PY} "import json,sys; d=json.load(sys.stdin); r=d.get('results',[]); ` +
                `sev_order={'HIGH':0,'MEDIUM':1,'LOW':2}; ` +
                `r.sort(key=lambda x: sev_order.get(x.get('issue_severity','LOW'),3)); ` +
                `print(json.dumps({'count':len(r),'findings':r[:25]}))" 2>/dev/null ` +
                `|| echo '{"count":0,"findings":[]}'`,
                config.timeouts.sast
              )
            : Promise.resolve({ stdout: '{"count":0,"findings":[]}', stderr: '', exitCode: 0 }),

          // Gitleaks — secrets
          runIfEnabled('gitleaks',
            `gitleaks detect --source "${remoteSrc}" --no-git ` +
            `--report-format json --report-path /tmp/gl-${uuid}.json 2>/dev/null; ` +
            `${PY} "import json,os; p='/tmp/gl-${uuid}.json'; ` +
            `d=json.load(open(p)) if os.path.exists(p) else []; ` +
            `print(json.dumps({'count':len(d),'findings':d[:25]}))" 2>/dev/null ` +
            `|| echo '{"count":0,"findings":[]}'`,
            config.timeouts.sast
          ),

          // Graudit — language-targeted patterns
          runIfEnabled('graudit',
            `cd "${remoteSrc}" && (which graudit >/dev/null 2>&1 && ` +
            `graudit -d ${grauditDbs} . 2>&1 | head -c 30720) ` +
            `|| echo '(graudit not available on this system)'`,
            config.timeouts.sast
          ),
        ]);

        // 6. Parse results
        const semgrep = safeParseJson<ToolResult<SemgrepFinding>>(
          semgrepRes.stdout, { count: 0, findings: [] }
        );
        const bandit = (hasPython && tools.includes('bandit'))
          ? safeParseJson<ToolResult<BanditFinding>>(banditRes.stdout, { count: 0, findings: [] })
          : null;
        const gitleaks = safeParseJson<ToolResult<GitleaksFinding>>(
          gitleaksRes.stdout, { count: 0, findings: [] }
        );
        const grauditOutput = grauditRes.stdout;
        const grauditLines = grauditOutput.split('\n').filter(l => l.trim() && !l.startsWith('#')).length;

        // 7. Generate and write full report
        const reportContent = buildReport({
          projectName: project_name,
          localPath: local_path,
          timestamp: now.toISOString(),
          version,
          toolsRun: tools,
          languages: detectedLangs,
          semgrep, bandit, gitleaks,
          grauditOutput,
          grauditDbs,
        });
        await sshClient.writeRemoteFile(reportPath, reportContent);

        // 8. Delete uploaded source code (not the report)
        await sshClient.exec(`rm -rf "/tmp/kali-sast-${uuid}"`, 30_000);
        // Clean up gitleaks tmp file
        await sshClient.exec(`rm -f "/tmp/gl-${uuid}.json"`, 10_000).catch(() => {});

        // 9. Return inline summary
        return makeTextResult(buildInlineSummary({
          projectName: project_name, version, reportPath,
          semgrep, bandit, gitleaks, grauditLines,
        }));

      } catch (err) {
        // Best-effort cleanup on error
        await sshClient.exec(`rm -rf "/tmp/kali-sast-${uuid}" "/tmp/gl-${uuid}.json"`, 10_000).catch(() => {});
        return makeErrorResult(err);
      }
    }
  );
}
