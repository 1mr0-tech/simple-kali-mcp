import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

export function registerMetasploitTool(server: McpServer): void {
  server.tool(
    'metasploit_exec',
    'Execute a Metasploit Framework module non-interactively on the remote Kali machine via msfconsole. ' +
    'Runs a single module with provided options and exits cleanly. ' +
    'Only for authorized penetration testing engagements.',
    {
      module: z.string().min(1).describe(
        'Full module path. Example: "exploit/multi/handler" or "auxiliary/scanner/portscan/tcp"'
      ),
      options: z.record(z.string()).describe(
        'Module options as key-value pairs. Example: {"RHOSTS": "192.168.1.10", "RPORT": "445"}'
      ),
      payload: z.string().optional().describe(
        'Payload to use with exploit modules. Example: "windows/x64/meterpreter/reverse_tcp"'
      ),
      run_command: z.enum(['run', 'exploit', 'check']).default('run').describe(
        '"run" or "exploit" executes the module, "check" only tests if the target is vulnerable'
      ),
    },
    async ({ module, options, payload, run_command }) => {
      // Build msfconsole -x command string
      const setCommands = Object.entries(options)
        .map(([k, v]) => {
          // Sanitize keys: alphanumeric and underscore only
          if (!/^[A-Z0-9_]+$/i.test(k)) {
            throw new Error(`Invalid option key: ${k}`);
          }
          return `set ${k} ${v}`;
        })
        .join('; ');

      const payloadCmd = payload ? `set PAYLOAD ${payload}; ` : '';
      const commands = `use ${module}; ${setCommands}; ${payloadCmd}${run_command}; exit -y`;

      const cmd = `msfconsole -q -x "${commands}"`;
      logCommand('metasploit_exec', cmd, options['RHOSTS'] ?? options['RHOST'] ?? 'unknown');

      try {
        // Metasploit can be slow — use default timeout
        const result = await sshClient.exec(cmd, config.timeouts.default);
        const output = result.stdout || result.stderr || '(no output)';
        return makeTextResult(output + `\n[Exit code: ${result.exitCode}]`);
      } catch (err) {
        return makeErrorResult(err);
      }
    }
  );
}
