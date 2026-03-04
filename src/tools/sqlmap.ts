import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

export function registerSqlmapTool(server: McpServer): void {
  server.tool(
    'sqlmap_scan',
    'Run sqlmap SQL injection testing against a target URL on the remote Kali machine. ' +
    'Detects and exploits SQL injection vulnerabilities in web applications.',
    {
      url: z.string().url().describe(
        'Target URL to test. Example: "http://target.example.com/page?id=1"'
      ),
      data: z.string().optional().describe(
        'POST data string for testing POST parameters. Example: "username=test&password=test"'
      ),
      level: z.number().int().min(1).max(5).default(1).describe(
        'Test level (1-5). Higher levels test more payloads and parameters. Default: 1'
      ),
      risk: z.number().int().min(1).max(3).default(1).describe(
        'Risk level (1-3). Higher risks include more dangerous tests (e.g., time-based). Default: 1'
      ),
      dbms: z.enum(['mysql', 'postgresql', 'mssql', 'oracle', 'sqlite', 'access']).optional().describe(
        'Force testing against a specific DBMS to speed up detection'
      ),
      dump: z.boolean().default(false).describe(
        'Attempt to dump database tables after finding injectable parameters'
      ),
    },
    async ({ url, data, level, risk, dbms, dump }) => {
      const dataArg = data ? `--data="${data}"` : '';
      const dbmsArg = dbms ? `--dbms=${dbms}` : '';
      const dumpArg = dump ? '--dump' : '';
      const cmd = [
        'sqlmap', '-u', url,
        dataArg, `--level=${level}`, `--risk=${risk}`,
        dbmsArg, dumpArg, '--batch', '--output-dir=/tmp/sqlmap-output',
      ].filter(Boolean).join(' ');
      logCommand('sqlmap_scan', cmd, url);
      try {
        const result = await sshClient.exec(cmd, config.timeouts.sqlmap);
        const output = result.stdout || result.stderr || '(no output)';
        return makeTextResult(output + `\n[Exit code: ${result.exitCode}]`);
      } catch (err) {
        return makeErrorResult(err);
      }
    }
  );
}
