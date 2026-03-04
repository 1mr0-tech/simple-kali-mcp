import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

export function registerShellTool(server: McpServer): void {
  server.tool(
    'shell_exec',
    'Execute an arbitrary shell command on the remote Kali Linux machine. ' +
    'WARNING: This is an escape hatch for advanced scenarios — prefer specific tools. ' +
    'Only use for commands not covered by dedicated tools.',
    {
      command: z.string().min(1).describe(
        'The exact shell command to execute on the Kali machine. ' +
        'Example: "cat /etc/os-release" or "which python3"'
      ),
      timeout_ms: z.number().int().positive().optional().describe(
        'Override the default timeout in milliseconds (default: 300000)'
      ),
    },
    async ({ command, timeout_ms }) => {
      logCommand('shell_exec', command, 'remote-kali');
      try {
        const result = await sshClient.exec(command, timeout_ms ?? config.timeouts.default);
        const output = [
          result.stdout,
          result.stderr ? `\n[STDERR]\n${result.stderr}` : '',
          `\n[Exit code: ${result.exitCode}]`,
        ].join('');
        return makeTextResult(output);
      } catch (err) {
        return makeErrorResult(err);
      }
    }
  );
}
