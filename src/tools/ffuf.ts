import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

const DEFAULT_WORDLIST = '/usr/share/wordlists/dirb/common.txt';

export function registerFfufTool(server: McpServer): void {
  server.tool(
    'ffuf_fuzz',
    'Run ffuf web fuzzer against a target URL on the remote Kali machine. ' +
    'Place the keyword FUZZ anywhere in the URL, headers, or body to mark the injection point. ' +
    'Useful for directory discovery, parameter fuzzing, and virtual host enumeration.',
    {
      url: z.string().min(1).describe(
        'Target URL with FUZZ keyword marking the injection point. ' +
        'Example: "http://target.example.com/FUZZ" or "http://target.example.com/page?id=FUZZ"'
      ),
      wordlist: z.string().default(DEFAULT_WORDLIST).describe(
        `Path to wordlist on Kali machine. Default: ${DEFAULT_WORDLIST}`
      ),
      filter_codes: z.string().optional().describe(
        'Comma-separated HTTP status codes to hide from results. Example: "404,400"'
      ),
      filter_size: z.number().int().positive().optional().describe(
        'Hide responses with this exact response size (bytes)'
      ),
      threads: z.number().int().min(1).max(200).default(40).describe(
        'Number of concurrent threads. Default: 40'
      ),
      method: z.enum(['GET', 'POST', 'PUT', 'DELETE', 'HEAD']).default('GET').describe(
        'HTTP method to use for requests'
      ),
      data: z.string().optional().describe(
        'POST body data (use with method="POST"). Can include FUZZ. Example: "username=FUZZ&password=test"'
      ),
    },
    async ({ url, wordlist, filter_codes, filter_size, threads, method, data }) => {
      if (!url.includes('FUZZ')) {
        return makeErrorResult('URL must contain the keyword FUZZ to mark the injection point');
      }
      const fcArg = filter_codes ? `-fc ${filter_codes}` : '';
      const fsArg = filter_size ? `-fs ${filter_size}` : '';
      const dataArg = data ? `-d "${data}"` : '';
      const cmd = [
        'ffuf',
        '-u', url,
        '-w', wordlist,
        '-t', String(threads),
        '-X', method,
        fcArg, fsArg, dataArg,
        '-v',
      ].filter(Boolean).join(' ');
      logCommand('ffuf_fuzz', cmd, url);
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
