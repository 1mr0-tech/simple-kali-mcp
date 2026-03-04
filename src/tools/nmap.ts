import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { sshClient } from '../ssh/client.js';
import { logCommand } from '../logger.js';
import { config } from '../config.js';
import { makeErrorResult, makeTextResult } from './utils.js';

const SCAN_TYPE_FLAGS: Record<string, string> = {
  quick: '-T4 -F',
  service: '-sV -T4',
  os: '-O -T4',
  full: '-p- -T4',
  stealth: '-sS -T4',
  udp: '-sU -T4',
};

export function registerNmapTool(server: McpServer): void {
  server.tool(
    'nmap_scan',
    'Run an nmap port scan against a target host or network on the remote Kali machine. ' +
    'Use for reconnaissance: discovering open ports, running services, and OS detection.',
    {
      target: z.string().min(1).describe(
        'Target IP address, hostname, or CIDR range. Example: "192.168.1.1" or "10.0.0.0/24"'
      ),
      scan_type: z.enum(['quick', 'service', 'os', 'full', 'stealth', 'udp']).default('quick').describe(
        'Scan profile: ' +
        '"quick" (fast top-100 ports), ' +
        '"service" (service/version detection), ' +
        '"os" (OS fingerprinting), ' +
        '"full" (all 65535 ports), ' +
        '"stealth" (SYN scan, less noisy), ' +
        '"udp" (UDP scan)'
      ),
      ports: z.string().optional().describe(
        'Port specification to override scan_type defaults. Example: "80,443" or "1-1024"'
      ),
      extra_args: z.string().optional().describe(
        'Additional nmap flags. Example: "--script vuln" or "-sC". Must not include target or port flags.'
      ),
    },
    async ({ target, scan_type, ports, extra_args }) => {
      const flags = SCAN_TYPE_FLAGS[scan_type];
      const portArg = ports ? `-p ${ports}` : '';
      const extra = extra_args ?? '';
      // Validate extra_args doesn't contain shell injection characters
      if (extra && /[;&|`$(){}]/.test(extra)) {
        return makeErrorResult('extra_args contains disallowed characters');
      }
      const cmd = `nmap ${flags} ${portArg} ${extra} ${target}`.replace(/\s+/g, ' ').trim();
      logCommand('nmap_scan', cmd, target);
      try {
        const result = await sshClient.exec(cmd, config.timeouts.nmap);
        const output = result.stdout || result.stderr || '(no output)';
        return makeTextResult(output + `\n[Exit code: ${result.exitCode}]`);
      } catch (err) {
        return makeErrorResult(err);
      }
    }
  );
}
