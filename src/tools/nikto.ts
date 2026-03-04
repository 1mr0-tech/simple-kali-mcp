import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

export function registerNiktoTool(server: McpServer): void {
  server.tool(
    'nikto_scan',
    'Run a Nikto web server vulnerability scan against a target URL on the remote Kali machine. ' +
    'Detects dangerous files, outdated software, and common web server misconfigurations.',
    {
      url: z.string().url().describe(
        'Target URL including scheme. Example: "http://192.168.1.10" or "https://target.example.com"'
      ),
      port: z.number().int().min(1).max(65535).optional().describe(
        'Override the default port derived from the URL scheme (80/443)'
      ),
      ssl: z.boolean().optional().describe(
        'Force SSL/TLS even on non-443 ports'
      ),
      extra_args: z.string().optional().describe(
        'Additional nikto flags. Example: "-Tuning 1" to limit tests. No shell metacharacters.'
      ),
    },
    async ({ url, port, ssl, extra_args }) => {
      const extra = extra_args ?? '';
      if (extra && /[;&|`$(){}]/.test(extra)) {
        return makeErrorResult('extra_args contains disallowed characters');
      }
      const portArg = port ? `-p ${port}` : '';
      const sslArg = ssl ? '-ssl' : '';
      const cmd = `nikto -h ${url} ${portArg} ${sslArg} ${extra}`.replace(/\s+/g, ' ').trim();
      logCommand('nikto_scan', cmd, url);
      try {
        const result = await sshClient.exec(cmd, config.timeouts.default);
        const output = result.stdout || result.stderr || '(no output)';
        return makeTextResult(output + `\n[Exit code: ${result.exitCode}]`);
      } catch (err) {
        return makeErrorResult(err);
      }
    }
  );
}
