import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

const DEFAULT_PASSLIST = '/usr/share/wordlists/rockyou.txt';

export function registerHydraTool(server: McpServer): void {
  server.tool(
    'hydra_attack',
    'Run Hydra password brute-force/dictionary attack against a target service on the remote Kali machine. ' +
    'Supports SSH, FTP, HTTP, SMB, and many other protocols.',
    {
      target: z.string().min(1).describe(
        'Target IP address or hostname. Example: "192.168.1.10"'
      ),
      service: z.enum([
        'ssh', 'ftp', 'telnet', 'smtp', 'pop3', 'imap',
        'http-get', 'http-post-form', 'https-get', 'https-post-form',
        'smb', 'rdp', 'vnc', 'mysql', 'postgres', 'mssql',
      ]).describe('Target service/protocol to attack'),
      username: z.string().optional().describe(
        'Single username to try. Mutually exclusive with username_list.'
      ),
      username_list: z.string().optional().describe(
        'Path to username wordlist on Kali machine. Example: "/usr/share/wordlists/usernames.txt"'
      ),
      password: z.string().optional().describe(
        'Single password to try. Mutually exclusive with password_list.'
      ),
      password_list: z.string().default(DEFAULT_PASSLIST).describe(
        `Path to password wordlist on Kali machine. Default: ${DEFAULT_PASSLIST}`
      ),
      port: z.number().int().min(1).max(65535).optional().describe(
        'Override the default port for the service'
      ),
      threads: z.number().int().min(1).max(64).default(16).describe(
        'Number of parallel attack threads. Default: 16'
      ),
      http_form_params: z.string().optional().describe(
        'For http-post-form: form path and parameters. Example: "/login.php:user=^USER^&pass=^PASS^:Invalid"'
      ),
    },
    async ({ target, service, username, username_list, password, password_list, port, threads, http_form_params }) => {
      // Must have at least one username source
      if (!username && !username_list) {
        return makeErrorResult('Either username or username_list must be provided');
      }

      const userArg = username ? `-l ${username}` : `-L ${username_list}`;
      const passArg = password ? `-p ${password}` : `-P ${password_list}`;
      const portArg = port ? `-s ${port}` : '';

      // For form-based HTTP attacks
      const serviceTarget = http_form_params
        ? `${service} "${http_form_params}"`
        : service;

      const cmd = [
        'hydra', userArg, passArg,
        portArg, '-t', String(threads),
        '-V', target, serviceTarget,
      ].filter(Boolean).join(' ');

      logCommand('hydra_attack', cmd, target);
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
