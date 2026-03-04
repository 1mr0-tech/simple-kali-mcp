import 'dotenv/config';
import { z } from 'zod';
import { readFileSync } from 'fs';
import { homedir } from 'os';
import { resolve } from 'path';

function expandHome(p: string): string {
  return p.startsWith('~') ? resolve(homedir(), p.slice(2)) : p;
}

const schema = z.object({
  // SSH
  SSH_HOST: z.string().min(1, 'SSH_HOST is required'),
  SSH_PORT: z.coerce.number().int().min(1).max(65535).default(22),
  SSH_USER: z.string().min(1, 'SSH_USER is required'),
  SSH_PASSWORD: z.string().optional(),
  SSH_PRIVATE_KEY_PATH: z.string().optional(),
  SSH_PASSPHRASE: z.string().optional(),

  // HTTP
  HTTP_PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  HTTP_HOST: z.string().default('0.0.0.0'),
  HTTP_API_KEY: z.string().optional(),

  // Timeouts
  DEFAULT_TIMEOUT_MS: z.coerce.number().positive().default(300_000),
  NMAP_TIMEOUT_MS: z.coerce.number().positive().default(600_000),
  SQLMAP_TIMEOUT_MS: z.coerce.number().positive().default(900_000),
  SAST_TIMEOUT_MS: z.coerce.number().positive().default(900_000),
  DAST_TIMEOUT_MS: z.coerce.number().positive().default(1_800_000),

  // Logging
  AUDIT_LOG_PATH: z.string().default('./logs/audit.log'),

  // Reports
  KALI_REPORT_DIR: z.string().default('~/kali-mcp-reports'),
});

const parsed = schema.safeParse(process.env);

if (!parsed.success) {
  console.error('Configuration error:\n' + parsed.error.issues.map(i => `  ${i.path.join('.')}: ${i.message}`).join('\n'));
  process.exit(1);
}

const raw = parsed.data;

// Validate SSH auth: must have password or key path
if (!raw.SSH_PASSWORD && !raw.SSH_PRIVATE_KEY_PATH) {
  console.error('Configuration error: Either SSH_PASSWORD or SSH_PRIVATE_KEY_PATH must be set');
  process.exit(1);
}

function loadPrivateKey(): Buffer | undefined {
  if (!raw.SSH_PRIVATE_KEY_PATH) return undefined;
  const keyPath = expandHome(raw.SSH_PRIVATE_KEY_PATH);
  try {
    return readFileSync(keyPath);
  } catch (err) {
    console.error(`Configuration error: Cannot read SSH private key at ${keyPath}: ${(err as Error).message}`);
    process.exit(1);
  }
}

export const config = {
  ssh: {
    host: raw.SSH_HOST,
    port: raw.SSH_PORT,
    user: raw.SSH_USER,
    password: raw.SSH_PASSWORD,
    privateKey: loadPrivateKey(),
    passphrase: raw.SSH_PASSPHRASE,
  },
  http: {
    port: raw.HTTP_PORT,
    host: raw.HTTP_HOST,
    apiKey: raw.HTTP_API_KEY,
  },
  timeouts: {
    default: raw.DEFAULT_TIMEOUT_MS,
    nmap: raw.NMAP_TIMEOUT_MS,
    sqlmap: raw.SQLMAP_TIMEOUT_MS,
    sast: raw.SAST_TIMEOUT_MS,
    dast: raw.DAST_TIMEOUT_MS,
  },
  auditLogPath: raw.AUDIT_LOG_PATH,
  kaliReportDir: raw.KALI_REPORT_DIR,
} as const;

export type Config = typeof config;
