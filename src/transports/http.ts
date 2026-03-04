import express, { Request, Response, NextFunction } from 'express';
import { randomUUID } from 'crypto';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { createMcpServer } from '../server.js';
import { config } from '../config.js';
import { logger } from '../logger.js';
import { readFileSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

// Session management for Streamable HTTP
interface Session {
  server: McpServer;
  transport: StreamableHTTPServerTransport;
}
const sessions = new Map<string, Session>();

// Legacy SSE sessions
const sseSessions = new Map<string, SSEServerTransport>();

function apiKeyMiddleware(req: Request, res: Response, next: NextFunction): void {
  if (!config.http.apiKey) return next();
  const provided = req.headers['x-api-key'];
  if (!provided || provided !== config.http.apiKey) {
    res.status(401).json({ error: 'Unauthorized: invalid or missing x-api-key header' });
    return;
  }
  next();
}

export async function startHttp(): Promise<void> {
  const app = express();
  app.use(express.json());

  // API key guard on all MCP endpoints
  app.use('/mcp', apiKeyMiddleware);
  app.use('/sse', apiKeyMiddleware);
  app.use('/messages', apiKeyMiddleware);

  // ── Streamable HTTP (/mcp) ──────────────────────────────────────────────

  app.post('/mcp', async (req: Request, res: Response) => {
    const sessionId = req.headers['mcp-session-id'] as string | undefined;

    if (sessionId && sessions.has(sessionId)) {
      // Route to existing session
      const { transport } = sessions.get(sessionId)!;
      await transport.handleRequest(req, res, req.body);
      return;
    }

    // New session
    const newSessionId = randomUUID();
    const server = createMcpServer();
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => newSessionId,
      onsessioninitialized: (id) => {
        logger.info('MCP session initialized', { sessionId: id });
      },
    });

    transport.onclose = () => {
      sessions.delete(newSessionId);
      logger.info('MCP session closed', { sessionId: newSessionId });
    };

    sessions.set(newSessionId, { server, transport });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });

  app.get('/mcp', async (req: Request, res: Response) => {
    const sessionId = req.headers['mcp-session-id'] as string | undefined;
    if (!sessionId || !sessions.has(sessionId)) {
      res.status(400).json({ error: 'Missing or invalid Mcp-Session-Id header' });
      return;
    }
    const { transport } = sessions.get(sessionId)!;
    await transport.handleRequest(req, res);
  });

  app.delete('/mcp', async (req: Request, res: Response) => {
    const sessionId = req.headers['mcp-session-id'] as string | undefined;
    if (!sessionId || !sessions.has(sessionId)) {
      res.status(400).json({ error: 'Missing or invalid Mcp-Session-Id header' });
      return;
    }
    const { transport } = sessions.get(sessionId)!;
    await transport.handleRequest(req, res);
    sessions.delete(sessionId);
    res.status(200).json({ message: 'Session terminated' });
  });

  // ── Legacy SSE (/sse + /messages) ──────────────────────────────────────

  app.get('/sse', async (req: Request, res: Response) => {
    const sessionId = randomUUID();
    const server = createMcpServer();
    const transport = new SSEServerTransport('/messages', res);

    sseSessions.set(sessionId, transport);
    res.on('close', () => {
      sseSessions.delete(sessionId);
      logger.info('SSE session closed', { sessionId });
    });

    logger.info('SSE session started', { sessionId });
    await server.connect(transport);
  });

  app.post('/messages', async (req: Request, res: Response) => {
    const sessionId = req.query['sessionId'] as string | undefined;
    if (!sessionId || !sseSessions.has(sessionId)) {
      res.status(400).json({ error: 'Missing or unknown sessionId query parameter' });
      return;
    }
    const transport = sseSessions.get(sessionId)!;
    await transport.handlePostMessage(req, res, req.body);
  });

  // ── Health check ────────────────────────────────────────────────────────

  app.get('/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      activeSessions: sessions.size,
      activeSseSessions: sseSessions.size,
    });
  });

  // ── OpenAPI spec ────────────────────────────────────────────────────────

  app.get('/openapi.yaml', (_req: Request, res: Response) => {
    const specPath = resolve(__dirname, '../../openapi.yaml');
    if (existsSync(specPath)) {
      res.setHeader('Content-Type', 'application/yaml');
      res.send(readFileSync(specPath, 'utf8'));
    } else {
      res.status(404).json({ error: 'openapi.yaml not found' });
    }
  });

  // ── Start server ────────────────────────────────────────────────────────

  app.listen(config.http.port, config.http.host, () => {
    logger.info(`kali-mcp HTTP server listening`, {
      host: config.http.host,
      port: config.http.port,
      endpoints: {
        mcp: `http://${config.http.host}:${config.http.port}/mcp`,
        sse: `http://${config.http.host}:${config.http.port}/sse`,
        health: `http://${config.http.host}:${config.http.port}/health`,
        openapi: `http://${config.http.host}:${config.http.port}/openapi.yaml`,
      },
      apiKeyEnabled: !!config.http.apiKey,
    });
  });
}
