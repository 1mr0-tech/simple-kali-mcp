import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

const DEFAULT_WORDLIST = '/usr/share/wordlists/dirb/common.txt';

export function registerGobusterTool(server: McpServer): void {
  server.tool(
    'gobuster_scan',
    'Run Gobuster directory/file/subdomain enumeration against a target on the remote Kali machine. ' +
    'Discovers hidden paths, files, and virtual hosts through brute-force enumeration.',
    {
      url: z.string().url().describe(
        'Target URL for dir/file mode, or base domain for DNS mode. Example: "http://target.example.com"'
      ),
      mode: z.enum(['dir', 'dns', 'vhost']).default('dir').describe(
        '"dir" = directory/file brute-force, "dns" = subdomain enumeration, "vhost" = virtual host discovery'
      ),
      wordlist: z.string().default(DEFAULT_WORDLIST).describe(
        `Path to wordlist on Kali machine. Default: ${DEFAULT_WORDLIST}`
      ),
      extensions: z.string().optional().describe(
        'File extensions to search for (dir mode only). Example: "php,html,txt"'
      ),
      threads: z.number().int().min(1).max(200).default(10).describe(
        'Number of concurrent threads. Default: 10'
      ),
      status_codes: z.string().optional().describe(
        'Comma-separated HTTP status codes to show. Default shows all non-404. Example: "200,301,302"'
      ),
    },
    async ({ url, mode, wordlist, extensions, threads, status_codes }) => {
      const extArg = extensions && mode === 'dir' ? `-x ${extensions}` : '';
      const statusArg = status_codes ? `-s ${status_codes}` : '';
      const cmd = [
        'gobuster', mode,
        '-u', url,
        '-w', wordlist,
        '-t', String(threads),
        extArg, statusArg,
        '--no-progress',
      ].filter(Boolean).join(' ');
      logCommand('gobuster_scan', cmd, url);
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
