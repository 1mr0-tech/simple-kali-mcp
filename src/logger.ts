import { createLogger, format, transports } from 'winston';
import { config } from './config.js';
import { mkdirSync, existsSync } from 'fs';
import { dirname } from 'path';

// Ensure log directory exists
const logDir = dirname(config.auditLogPath);
if (!existsSync(logDir)) {
  mkdirSync(logDir, { recursive: true });
}

export const logger = createLogger({
  level: 'info',
  format: format.combine(
    format.timestamp({ format: 'YYYY-MM-DD HH:mm:ss' }),
    format.json()
  ),
  transports: [
    new transports.File({
      filename: config.auditLogPath,
      maxsize: 50 * 1024 * 1024, // 50MB
      maxFiles: 5,
      tailable: true,
    }),
    new transports.Console({
      format: format.combine(
        format.colorize(),
        format.printf(({ timestamp, level, message, ...meta }) => {
          const metaStr = Object.keys(meta).length ? ' ' + JSON.stringify(meta) : '';
          return `${timestamp} [${level}] ${message}${metaStr}`;
        })
      ),
    }),
  ],
});

export function logCommand(tool: string, command: string, target: string): void {
  logger.info('COMMAND_EXECUTED', { tool, command, target });
}
