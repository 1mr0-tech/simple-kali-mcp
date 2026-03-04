import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

export function registerWhatwebTool(server: McpServer): void {
  server.tool(
    'whatweb_fingerprint',
    'Run WhatWeb web technology fingerprinting against a target URL on the remote Kali machine. ' +
    'Identifies web technologies, CMS, frameworks, server software, and plugin versions.',
    {
      url: z.string().url().describe(
        'Target URL to fingerprint. Example: "http://target.example.com"'
      ),
      aggression: z.number().int().min(1).max(4).default(1).describe(
        'Aggression level: 1=stealthy (single request), 2=unused, 3=aggressive (try many paths), 4=heavy. Default: 1'
      ),
    },
    async ({ url, aggression }) => {
      const cmd = `whatweb -a ${aggression} ${url}`;
      logCommand('whatweb_fingerprint', cmd, url);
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
