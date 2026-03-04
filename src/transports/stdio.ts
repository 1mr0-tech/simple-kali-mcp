import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createMcpServer } from '../server.js';
import { logger } from '../logger.js';

export async function startStdio(): Promise<void> {
  logger.info('Starting kali-mcp in stdio mode (Claude Desktop)');
  const server = createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  logger.info('kali-mcp stdio transport connected');
}
