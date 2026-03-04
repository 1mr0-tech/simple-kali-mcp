import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { randomUUID } from 'crypto';
import { URL } from 'url';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

// ── ZAP risk/confidence maps ──────────────────────────────────────────────────

const ZAP_RISK: Record<string, string> = {
  '0': 'Informational', '1': 'Low', '2': 'Medium', '3': 'High',
};
const ZAP_CONF: Record<string, string> = {
  '0': 'False Positive', '1': 'Low', '2': 'Medium', '3': 'High', '4': 'Confirmed',
};

// ── ZAP Automation Framework YAML (form-based auth) ───────────────────────────

function generateZapAfYaml(opts: {
  targetUrl: string;
  scanType: 'baseline' | 'full' | 'api';
  loginUrl: string;
  usernameField: string;
  passwordField: string;
  username: string;
  password: string;
  loginSuccessRegex: string;
  ajaxSpider: boolean;
  tempDir: string;
}): string {
  const { targetUrl, scanType, loginUrl, usernameField, passwordField,
          username, password, loginSuccessRegex, ajaxSpider, tempDir } = opts;
  const activeJob = scanType !== 'baseline'
    ? `\n  - type: activeScan\n    parameters:\n      context: context1\n      user: testuser`
    : '';
  const ajaxJob = ajaxSpider
    ? `\n  - type: spiderAjax\n    parameters:\n      context: context1\n      user: testuser\n      maxDuration: 5`
    : '';

  return `---
env:
  contexts:
    - name: context1
      urls:
        - "${targetUrl}"
      includePaths:
        - "${targetUrl}.*"
      authentication:
        method: "form"
        parameters:
          loginPageUrl: "${loginUrl}"
          loginRequestUrl: "${loginUrl}"
          loginRequestBody: "${usernameField}={%username%}&${passwordField}={%password%}"
        verification:
          method: "response"
          loggedInRegex: "${loginSuccessRegex.replace(/"/g, '\\"')}"
          pollFrequency: 60
          pollUnits: "requests"
      sessionManagement:
        method: "cookie"
      users:
        - name: testuser
          credentials:
            username: "${username}"
            password: "${password}"
  parameters:
    failOnError: false
    failOnWarning: false
    continueOnFailure: true
jobs:
  - type: spider
    parameters:
      context: context1
      user: testuser
      maxDuration: 5
      maxDepth: 10${ajaxJob}
  - type: passiveScan-wait
    parameters:
      maxDuration: 10${activeJob}
  - type: report
    parameters:
      template: "traditional-json"
      reportDir: "${tempDir}"
      reportFile: "zap-report"
      reportTitle: "DAST Report — ${targetUrl}"
`;
}

// ── ZAP replacer config file (basic / bearer / cookie auth) ───────────────────

function generateReplacerConfig(authType: string, authConfig: AuthConfig): string {
  let matchStr = 'Authorization';
  let replacement = '';

  if (authType === 'basic') {
    const b64 = Buffer.from(`${authConfig.username}:${authConfig.password}`).toString('base64');
    replacement = `Basic ${b64}`;
  } else if (authType === 'bearer') {
    replacement = `Bearer ${authConfig.token}`;
  } else if (authType === 'cookie') {
    matchStr = 'Cookie';
    replacement = authConfig.cookie_value!;
  }

  return [
    'replacer.full_list(0).description=kali-mcp-auth',
    'replacer.full_list(0).enabled=true',
    'replacer.full_list(0).matchtype=REQ_HEADER_STR',
    `replacer.full_list(0).matchstr=${matchStr}`,
    `replacer.full_list(0).replacement=${replacement}`,
    'replacer.full_list(0).regex=false',
    'replacer.full_list(0).initiators=',
  ].join('\n');
}

// ── ZAP command builder ───────────────────────────────────────────────────────

function buildZapCommand(opts: {
  authType: string;
  authConfig: AuthConfig;
  scanType: 'baseline' | 'full' | 'api';
  targetUrl: string;
  ajaxSpider: boolean;
  tempDir: string;
}): { cmd: string; usesAf: boolean } {
  const { authType, authConfig: _ac, scanType, targetUrl, ajaxSpider, tempDir } = opts;

  if (authType === 'form') {
    // Form auth: ZAP Automation Framework
    const ajaxArg = ajaxSpider ? '' : ''; // ajax configured in YAML
    void ajaxArg;
    return {
      cmd: `zap.sh -cmd -autorun "${tempDir}/zap-config.yaml" 2>&1 | tail -200`,
      usesAf: true,
    };
  }

  // All other auth types: use Python scan scripts with optional -z replacer flag
  const script = scanType === 'full'
    ? 'zap-full-scan.py'
    : scanType === 'api'
    ? 'zap-api-scan.py'
    : 'zap-baseline.py';

  const reportFlag = `-J "${tempDir}/zap-report.json"`;
  const noFail = '-I'; // don't fail on warnings, let us handle exit codes

  let zFlag = '';
  if (authType !== 'none') {
    zFlag = `-z "-configfile '${tempDir}/zap-replacer.properties'"`;
  }

  const ajaxFlag = ajaxSpider && scanType !== 'api' ? '-j' : '';
  const apiSpecFlag = scanType === 'api' && authType === 'none' ? '' : ''; // user may pass API spec via extra_args

  const parts = [script, '-t', `"${targetUrl}"`, reportFlag, noFail, zFlag, ajaxFlag, apiSpecFlag]
    .filter(Boolean).join(' ');

  return { cmd: `${parts} 2>&1 | tail -500`, usesAf: false };
}

// ── Report parsers ────────────────────────────────────────────────────────────

interface ZapAlert {
  name: string;
  riskcode: string;
  confidence: string;
  riskdesc: string;
  desc: string;
  count?: string;
  instances?: Array<{ uri: string; method: string }>;
}

interface NucleiResult {
  'template-id': string;
  info: { name: string; severity: string; tags?: string[] };
  'matched-at': string;
}

function parseZapReport(jsonStr: string): ZapAlert[] {
  try {
    const trimmed = jsonStr.trim();
    const start = trimmed.search(/[{[]/);
    if (start < 0) return [];
    const data = JSON.parse(trimmed.slice(start)) as { site?: Array<{ alerts?: ZapAlert[] }> };
    return data.site?.flatMap(s => s.alerts ?? []) ?? [];
  } catch {
    return [];
  }
}

function parseNucleiReport(jsonlStr: string): NucleiResult[] {
  const results: NucleiResult[] = [];
  for (const line of jsonlStr.split('\n')) {
    const t = line.trim();
    if (!t || t[0] !== '{') continue;
    try { results.push(JSON.parse(t) as NucleiResult); } catch { /* skip */ }
  }
  return results;
}

// ── DAST report builder ───────────────────────────────────────────────────────

function buildDastReport(opts: {
  targetUrl: string;
  host: string;
  version: string;
  timestamp: string;
  scanType: string;
  authType: string;
  zapAlerts: ZapAlert[];
  nucleiResults: NucleiResult[];
  reportPath: string;
}): string {
  const { targetUrl, host, version, timestamp, scanType, authType, zapAlerts, nucleiResults } = opts;

  const riskOrder: Record<string, number> = { '3': 0, '2': 1, '1': 2, '0': 3 };
  const sortedAlerts = [...zapAlerts].sort(
    (a, b) => (riskOrder[a.riskcode] ?? 4) - (riskOrder[b.riskcode] ?? 4)
  );

  const sevOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const sortedNuclei = [...nucleiResults].sort(
    (a, b) => (sevOrder[a.info.severity] ?? 4) - (sevOrder[b.info.severity] ?? 4)
  );

  const zapCounts = { High: 0, Medium: 0, Low: 0, Informational: 0 };
  for (const a of sortedAlerts) {
    const r = ZAP_RISK[a.riskcode] ?? 'Informational';
    if (r in zapCounts) zapCounts[r as keyof typeof zapCounts]++;
  }

  const nucCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const n of sortedNuclei) {
    const s = n.info.severity.toLowerCase();
    if (s in nucCounts) nucCounts[s as keyof typeof nucCounts]++;
  }

  const lines: string[] = [];
  lines.push(`# DAST Security Report`);
  lines.push('');
  lines.push(`| Field | Value |`);
  lines.push(`|-------|-------|`);
  lines.push(`| **Target** | ${targetUrl} |`);
  lines.push(`| **Host** | ${host} |`);
  lines.push(`| **Version** | ${version} |`);
  lines.push(`| **Scan Date** | ${timestamp} |`);
  lines.push(`| **Scan Type** | ${scanType} |`);
  lines.push(`| **Auth Type** | ${authType} |`);
  lines.push('');

  lines.push('## Executive Summary');
  lines.push('');
  lines.push('| Tool | Severity | Count |');
  lines.push('|------|----------|-------|');
  lines.push(`| OWASP ZAP | High | ${zapCounts.High} |`);
  lines.push(`| OWASP ZAP | Medium | ${zapCounts.Medium} |`);
  lines.push(`| OWASP ZAP | Low | ${zapCounts.Low} |`);
  lines.push(`| OWASP ZAP | Informational | ${zapCounts.Informational} |`);
  lines.push(`| Nuclei | Critical | ${nucCounts.critical} |`);
  lines.push(`| Nuclei | High | ${nucCounts.high} |`);
  lines.push(`| Nuclei | Medium | ${nucCounts.medium} |`);
  lines.push('');

  // ZAP Findings
  lines.push('---');
  lines.push('');
  lines.push(`## OWASP ZAP Findings (${sortedAlerts.length} total)`);
  lines.push('');
  if (sortedAlerts.length === 0) {
    lines.push('*No alerts found.*');
  } else {
    for (const a of sortedAlerts.slice(0, 30)) {
      const risk = ZAP_RISK[a.riskcode] ?? 'Unknown';
      const conf = ZAP_CONF[a.confidence] ?? 'Unknown';
      lines.push(`### [${risk}/${conf}] ${a.name}`);
      lines.push('');
      lines.push(a.desc.replace(/<[^>]+>/g, '').trim());
      if (a.instances && a.instances.length > 0) {
        lines.push('');
        lines.push('**Affected URLs:**');
        for (const inst of a.instances.slice(0, 5)) {
          lines.push(`- \`${inst.method} ${inst.uri}\``);
        }
        if (a.instances.length > 5) lines.push(`- *...and ${a.instances.length - 5} more*`);
      }
      lines.push('');
    }
    if (sortedAlerts.length > 30) {
      lines.push(`> *${sortedAlerts.length - 30} additional alerts omitted. See full report.*`);
      lines.push('');
    }
  }

  // Nuclei Findings
  lines.push('---');
  lines.push('');
  lines.push(`## Nuclei CVE / Template Findings (${sortedNuclei.length} total)`);
  lines.push('');
  if (sortedNuclei.length === 0) {
    lines.push('*No template matches found.*');
  } else {
    for (const n of sortedNuclei.slice(0, 30)) {
      const sev = n.info.severity.toUpperCase();
      const tags = n.info.tags?.join(', ') ?? '';
      lines.push(`### [${sev}] ${n.info.name}`);
      lines.push(`**Template**: \`${n['template-id']}\``);
      lines.push(`**Matched At**: \`${n['matched-at']}\``);
      if (tags) lines.push(`**Tags**: ${tags}`);
      lines.push('');
    }
    if (sortedNuclei.length > 30) {
      lines.push(`> *${sortedNuclei.length - 30} additional results omitted.*`);
      lines.push('');
    }
  }

  lines.push('---');
  lines.push('');
  lines.push('*Report generated by kali-mcp. For authorized penetration testing only.*');
  return lines.join('\n');
}

function buildDastSummary(opts: {
  targetUrl: string;
  version: string;
  reportPath: string;
  zapAlerts: ZapAlert[];
  nucleiResults: NucleiResult[];
}): string {
  const { targetUrl, version, reportPath, zapAlerts, nucleiResults } = opts;

  const zapHigh = zapAlerts.filter(a => a.riskcode === '3').length;
  const zapMed  = zapAlerts.filter(a => a.riskcode === '2').length;
  const zapLow  = zapAlerts.filter(a => a.riskcode === '1').length;
  const nucCrit = nucleiResults.filter(n => n.info.severity === 'critical').length;
  const nucHigh = nucleiResults.filter(n => n.info.severity === 'high').length;

  const lines = [
    `## DAST Scan Complete — ${targetUrl} (${version})`,
    '',
    '### ZAP Results',
    `| Risk | Count |`,
    `|------|-------|`,
    `| High | ${zapHigh} |`,
    `| Medium | ${zapMed} |`,
    `| Low | ${zapLow} |`,
    `| Informational | ${zapAlerts.length - zapHigh - zapMed - zapLow} |`,
    '',
    '### Nuclei Results',
    `| Severity | Count |`,
    `|----------|-------|`,
    `| Critical | ${nucCrit} |`,
    `| High | ${nucHigh} |`,
    `| Medium | ${nucleiResults.filter(n => n.info.severity === 'medium').length} |`,
    '',
    `**Full report**: \`${reportPath}\` on Kali`,
  ];

  // Top critical findings
  const topFindings = [
    ...zapAlerts.filter(a => a.riskcode === '3').slice(0, 3).map(a => `- **[ZAP High]** ${a.name}`),
    ...nucleiResults.filter(n => ['critical', 'high'].includes(n.info.severity)).slice(0, 3)
      .map(n => `- **[Nuclei ${n.info.severity.toUpperCase()}]** ${n.info.name} at \`${n['matched-at']}\``),
  ];

  if (topFindings.length > 0) {
    lines.push('');
    lines.push('### Critical/High Preview');
    lines.push(...topFindings);
  }

  return lines.join('\n');
}

// ── AuthConfig type ───────────────────────────────────────────────────────────

type AuthConfig = {
  username?: string;
  password?: string;
  token?: string;
  cookie_value?: string;
  login_url?: string;
  username_field?: string;
  password_field?: string;
  login_success_regex?: string;
};

// ── Tool registration ─────────────────────────────────────────────────────────

export function registerDastTool(server: McpServer): void {
  server.tool(
    'dast_scan',
    'Perform Dynamic Application Security Testing (DAST) against a running web application. ' +
    'Runs OWASP ZAP (spider + passive/active scan) and Nuclei (CVE/template detection) in parallel on the Kali machine. ' +
    'Supports unauthenticated and authenticated scans (HTTP Basic, Bearer token, Cookie injection, Form-based login). ' +
    'Generates a versioned consolidated report saved on Kali.',
    {
      target_url: z.string().url().describe(
        'Target web application URL. Example: "http://192.168.1.10" or "https://app.example.com"'
      ),
      scan_type: z.enum(['baseline', 'full', 'api']).default('baseline').describe(
        '"baseline" = passive spider + passive scan (fast, non-intrusive). ' +
        '"full" = full active scan with attack payloads (thorough, slower). ' +
        '"api" = API-focused scan (uses zap-api-scan.py)'
      ),
      auth_type: z.enum(['none', 'basic', 'bearer', 'cookie', 'form']).default('none').describe(
        '"none" = unauthenticated. ' +
        '"basic" = HTTP Basic/Digest (username + password). ' +
        '"bearer" = Authorization: Bearer <token>. ' +
        '"cookie" = Cookie header injection. ' +
        '"form" = form-based login via ZAP Automation Framework.'
      ),
      // Auth credential fields (required based on auth_type)
      username: z.string().optional().describe('Username for basic or form auth'),
      password: z.string().optional().describe('Password for basic or form auth'),
      token: z.string().optional().describe('Bearer token (auth_type=bearer)'),
      cookie_value: z.string().optional().describe(
        'Full Cookie header value, e.g. "sessionid=abc123; csrftoken=xyz" (auth_type=cookie)'
      ),
      login_url: z.string().url().optional().describe('Login page URL (auth_type=form)'),
      username_field: z.string().optional().describe('Form field name for username (auth_type=form). Default: "username"'),
      password_field: z.string().optional().describe('Form field name for password (auth_type=form). Default: "password"'),
      login_success_regex: z.string().optional().describe(
        'Regex to detect successful login in response body (auth_type=form). Default: "logout"'
      ),
      ajax_spider: z.boolean().default(false).describe(
        'Enable AJAX spider for Single Page Applications (React, Angular, Vue). Slower but finds more endpoints.'
      ),
      run_nuclei: z.boolean().default(true).describe(
        'Run Nuclei for CVE and template-based detection in parallel with ZAP.'
      ),
    },
    async ({
      target_url, scan_type, auth_type,
      username, password, token, cookie_value,
      login_url, username_field, password_field, login_success_regex,
      ajax_spider, run_nuclei,
    }) => {
      // Validate auth params
      if (auth_type === 'basic' && (!username || !password)) {
        return makeErrorResult('auth_type=basic requires username and password');
      }
      if (auth_type === 'bearer' && !token) {
        return makeErrorResult('auth_type=bearer requires token');
      }
      if (auth_type === 'cookie' && !cookie_value) {
        return makeErrorResult('auth_type=cookie requires cookie_value');
      }
      if (auth_type === 'form' && (!login_url || !username || !password)) {
        return makeErrorResult('auth_type=form requires login_url, username, and password');
      }

      const authConfig: AuthConfig = {
        username, password, token, cookie_value, login_url,
        username_field: username_field ?? 'username',
        password_field: password_field ?? 'password',
        login_success_regex: login_success_regex ?? 'logout',
      };

      let host: string;
      try { host = new URL(target_url).hostname; }
      catch { host = target_url.replace(/[^a-zA-Z0-9.-]/g, '_'); }
      const safeHost = host.replace(/[^a-zA-Z0-9._-]/g, '_');

      const uuid = randomUUID().slice(0, 8);
      const tempDir = `/tmp/kali-dast-${uuid}`;
      const reportDir = `${config.kaliReportDir}/dast/${safeHost}`;
      const now = new Date();
      const datePart = now.toISOString().replace('T', '_').replace(/:/g, '').slice(0, 15);
      const authTag = auth_type === 'none' ? 'unauth' : `${auth_type}-auth`;
      const scanTag = `${scan_type}_${authTag}`;

      logCommand('dast_scan', `ZAP+Nuclei ${scan_type} scan [${auth_type}] → ${target_url}`, target_url);

      try {
        // 1. Create dirs
        await sshClient.exec(`mkdir -p "${tempDir}" "${reportDir}"`, 30_000);

        // 2. Determine version number
        const versionRes = await sshClient.exec(
          `count=$(ls -1 "${reportDir}" 2>/dev/null | grep -c '\\.md$' 2>/dev/null || echo 0); printf "%03d" $((count + 1))`,
          15_000
        );
        const version = `v${versionRes.stdout.trim() || '001'}`;
        const reportFile = `${version}_${datePart}_dast_${scanTag}.md`;
        const reportPath = `${reportDir}/${reportFile}`;

        // 3. Write auth config files if needed
        if (auth_type === 'form') {
          const yaml = generateZapAfYaml({
            targetUrl: target_url,
            scanType: scan_type,
            loginUrl: login_url!,
            usernameField: authConfig.username_field!,
            passwordField: authConfig.password_field!,
            username: username!,
            password: password!,
            loginSuccessRegex: authConfig.login_success_regex!,
            ajaxSpider: ajax_spider,
            tempDir,
          });
          await sshClient.writeRemoteFile(`${tempDir}/zap-config.yaml`, yaml);
        } else if (auth_type !== 'none') {
          const replacerCfg = generateReplacerConfig(auth_type, authConfig);
          await sshClient.writeRemoteFile(`${tempDir}/zap-replacer.properties`, replacerCfg);
        }

        // 4. Build ZAP command
        const { cmd: zapCmd, usesAf } = buildZapCommand({
          authType: auth_type,
          authConfig,
          scanType: scan_type,
          targetUrl: target_url,
          ajaxSpider: ajax_spider,
          tempDir,
        });

        // 5. Run ZAP + Nuclei in parallel
        const nucleiCmd = `nuclei -u "${target_url}" -severity critical,high,medium ` +
          `-json -o "${tempDir}/nuclei.jsonl" -silent 2>/dev/null; ` +
          `cat "${tempDir}/nuclei.jsonl" 2>/dev/null || echo ''`;

        const [zapRes, nucleiRes] = await Promise.all([
          sshClient.exec(zapCmd, config.timeouts.dast),
          run_nuclei
            ? sshClient.exec(nucleiCmd, config.timeouts.dast)
            : Promise.resolve({ stdout: '', stderr: '', exitCode: 0 }),
        ]);

        // 6. Read ZAP JSON report (file-based for AF mode)
        let zapJsonStr = '';
        if (usesAf) {
          const zapReportRes = await sshClient.exec(
            `cat "${tempDir}/zap-report.json" 2>/dev/null | head -c 524288 || echo '{}'`,
            30_000
          );
          zapJsonStr = zapReportRes.stdout;
        } else {
          // For Python scripts, the -J flag writes the file
          const zapReportRes = await sshClient.exec(
            `cat "${tempDir}/zap-report.json" 2>/dev/null | head -c 524288 || echo '{}'`,
            30_000
          );
          zapJsonStr = zapReportRes.stdout || zapRes.stdout;
        }

        // 7. Parse results
        const zapAlerts = parseZapReport(zapJsonStr);
        const nucleiResults = run_nuclei ? parseNucleiReport(nucleiRes.stdout) : [];

        // 8. Generate and write report
        const reportContent = buildDastReport({
          targetUrl: target_url, host: safeHost, version,
          timestamp: now.toISOString(),
          scanType: scan_type, authType: auth_type,
          zapAlerts, nucleiResults, reportPath,
        });
        await sshClient.writeRemoteFile(reportPath, reportContent);

        // 9. Cleanup temp dir
        await sshClient.exec(`rm -rf "${tempDir}"`, 30_000).catch(() => {});

        // 10. Return summary
        return makeTextResult(buildDastSummary({ targetUrl: target_url, version, reportPath, zapAlerts, nucleiResults }));

      } catch (err) {
        await sshClient.exec(`rm -rf "${tempDir}"`, 10_000).catch(() => {});
        return makeErrorResult(err);
      }
    }
  );
}
