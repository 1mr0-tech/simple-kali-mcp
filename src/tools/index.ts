import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerShellTool } from './shell.js';
import { registerNmapTool } from './nmap.js';
import { registerNiktoTool } from './nikto.js';
import { registerSqlmapTool } from './sqlmap.js';
import { registerGobusterTool } from './gobuster.js';
import { registerFfufTool } from './ffuf.js';
import { registerWhatwebTool } from './whatweb.js';
import { registerHydraTool } from './hydra.js';
import { registerMetasploitTool } from './metasploit.js';
import { registerSastTool } from './sast.js';
import { registerDastTool } from './dast.js';

export function registerAllTools(server: McpServer): void {
  registerShellTool(server);
  registerNmapTool(server);
  registerNiktoTool(server);
  registerSqlmapTool(server);
  registerGobusterTool(server);
  registerFfufTool(server);
  registerWhatwebTool(server);
  registerHydraTool(server);
  registerMetasploitTool(server);
  registerSastTool(server);
  registerDastTool(server);
}
