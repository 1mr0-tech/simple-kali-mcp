import { Client, ConnectConfig, SFTPWrapper } from 'ssh2';
import { readdirSync, statSync } from 'fs';
import { join } from 'path';
import { config } from '../config.js';
import { logger } from '../logger.js';

const MAX_OUTPUT_BYTES = 100 * 1024; // 100KB
const TRUNCATION_NOTICE = '\n[OUTPUT TRUNCATED — exceeded 100KB limit]';

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

class SSHClient {
  private client: Client | null = null;
  private connecting = false;
  private readonly connectConfig: ConnectConfig;

  constructor() {
    this.connectConfig = {
      host: config.ssh.host,
      port: config.ssh.port,
      username: config.ssh.user,
      keepaliveInterval: 30_000,
      keepaliveCountMax: 3,
      readyTimeout: 20_000,
      ...(config.ssh.privateKey
        ? { privateKey: config.ssh.privateKey, passphrase: config.ssh.passphrase }
        : { password: config.ssh.password }),
    };
  }

  async ensureConnected(): Promise<void> {
    if (this.client) return;
    if (this.connecting) {
      // Wait for the in-progress connection
      await new Promise<void>((resolve, reject) => {
        const interval = setInterval(() => {
          if (this.client) {
            clearInterval(interval);
            resolve();
          }
        }, 100);
        setTimeout(() => {
          clearInterval(interval);
          reject(new Error('Connection timeout waiting for in-progress connect'));
        }, 30_000);
      });
      return;
    }

    await this._connectWithRetry(3);
  }

  private _connectWithRetry(retries: number): Promise<void> {
    return new Promise((resolve, reject) => {
      this.connecting = true;
      const attempt = (remaining: number) => {
        const c = new Client();

        c.on('ready', () => {
          logger.info('SSH connection established', { host: config.ssh.host });
          this.client = c;
          this.connecting = false;
          resolve();
        });

        c.on('error', (err) => {
          logger.warn('SSH connection error', { error: err.message, remaining });
          c.destroy();
          if (remaining > 0) {
            const delay = 2 ** (3 - remaining) * 1000; // 1s, 2s, 4s
            setTimeout(() => attempt(remaining - 1), delay);
          } else {
            this.connecting = false;
            reject(new Error(`SSH connection failed after retries: ${err.message}`));
          }
        });

        c.on('close', () => {
          if (this.client === c) {
            logger.warn('SSH connection closed unexpectedly');
            this.client = null;
          }
        });

        c.connect(this.connectConfig);
      };
      attempt(retries);
    });
  }

  async exec(cmd: string, timeoutMs: number = config.timeouts.default): Promise<ExecResult> {
    await this.ensureConnected();
    const client = this.client!;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Command timed out after ${timeoutMs}ms: ${cmd.slice(0, 80)}`));
      }, timeoutMs);

      client.exec(cmd, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          return reject(err);
        }

        let stdout = '';
        let stderr = '';
        let stdoutBytes = 0;
        let stderrBytes = 0;

        stream.on('data', (chunk: Buffer) => {
          const chunkStr = chunk.toString('utf8');
          if (stdoutBytes + chunkStr.length <= MAX_OUTPUT_BYTES) {
            stdout += chunkStr;
            stdoutBytes += chunkStr.length;
          } else if (stdoutBytes < MAX_OUTPUT_BYTES) {
            const remaining = MAX_OUTPUT_BYTES - stdoutBytes;
            stdout += chunkStr.slice(0, remaining) + TRUNCATION_NOTICE;
            stdoutBytes = MAX_OUTPUT_BYTES;
          }
        });

        stream.stderr.on('data', (chunk: Buffer) => {
          const chunkStr = chunk.toString('utf8');
          if (stderrBytes + chunkStr.length <= MAX_OUTPUT_BYTES) {
            stderr += chunkStr;
            stderrBytes += chunkStr.length;
          } else if (stderrBytes < MAX_OUTPUT_BYTES) {
            const remaining = MAX_OUTPUT_BYTES - stderrBytes;
            stderr += chunkStr.slice(0, remaining) + TRUNCATION_NOTICE;
            stderrBytes = MAX_OUTPUT_BYTES;
          }
        });

        stream.on('close', (code: number | null) => {
          clearTimeout(timer);
          resolve({ stdout, stderr, exitCode: code ?? -1 });
        });

        stream.on('error', (err: Error) => {
          clearTimeout(timer);
          reject(err);
        });
      });
    });
  }

  async execStream(
    cmd: string,
    timeoutMs: number = config.timeouts.default,
    onData: (chunk: string) => void
  ): Promise<ExecResult> {
    await this.ensureConnected();
    const client = this.client!;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Command timed out after ${timeoutMs}ms: ${cmd.slice(0, 80)}`));
      }, timeoutMs);

      client.exec(cmd, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          return reject(err);
        }

        let stdout = '';
        let stderr = '';
        let totalBytes = 0;
        let truncated = false;

        stream.on('data', (chunk: Buffer) => {
          const chunkStr = chunk.toString('utf8');
          if (!truncated) {
            if (totalBytes + chunkStr.length <= MAX_OUTPUT_BYTES) {
              stdout += chunkStr;
              totalBytes += chunkStr.length;
              onData(chunkStr);
            } else {
              const remaining = MAX_OUTPUT_BYTES - totalBytes;
              const partial = chunkStr.slice(0, remaining);
              stdout += partial + TRUNCATION_NOTICE;
              onData(partial + TRUNCATION_NOTICE);
              totalBytes = MAX_OUTPUT_BYTES;
              truncated = true;
            }
          }
        });

        stream.stderr.on('data', (chunk: Buffer) => {
          stderr += chunk.toString('utf8');
        });

        stream.on('close', (code: number | null) => {
          clearTimeout(timer);
          resolve({ stdout, stderr, exitCode: code ?? -1 });
        });

        stream.on('error', (err: Error) => {
          clearTimeout(timer);
          reject(err);
        });
      });
    });
  }

  disconnect(): void {
    if (this.client) {
      this.client.end();
      this.client = null;
    }
  }

  // ── SFTP ────────────────────────────────────────────────────────────────

  private async getSftp(): Promise<SFTPWrapper> {
    await this.ensureConnected();
    return new Promise((resolve, reject) => {
      this.client!.sftp((err, sftp) => (err ? reject(err) : resolve(sftp)));
    });
  }

  private async sftpMkdirP(sftp: SFTPWrapper, remotePath: string): Promise<void> {
    const parts = remotePath.replace(/\/+$/, '').split('/').filter(Boolean);
    let current = '';
    for (const part of parts) {
      current += '/' + part;
      await new Promise<void>((resolve) => {
        sftp.mkdir(current, () => resolve()); // ignore errors — dir may already exist
      });
    }
  }

  /** Recursively upload a local directory to a remote path via SFTP.
   *  Files matching any exclude pattern (exact name or *.ext glob) are skipped. */
  async uploadDirectory(
    localPath: string,
    remotePath: string,
    exclude: string[] = []
  ): Promise<void> {
    const sftp = await this.getSftp();
    await this.sftpMkdirP(sftp, remotePath);
    await this._uploadDirRecursive(sftp, localPath, remotePath, exclude);
    logger.info('SFTP upload complete', { localPath, remotePath });
  }

  private async _uploadDirRecursive(
    sftp: SFTPWrapper,
    localDir: string,
    remoteDir: string,
    exclude: string[]
  ): Promise<void> {
    const CONCURRENCY = 8;
    const entries = readdirSync(localDir, { withFileTypes: true });

    const filesToUpload: Array<{ local: string; remote: string }> = [];

    for (const entry of entries) {
      if (this._isExcluded(entry.name, exclude)) continue;
      const localEntry = join(localDir, entry.name);
      const remoteEntry = `${remoteDir}/${entry.name}`;

      if (entry.isDirectory()) {
        await new Promise<void>((resolve) => sftp.mkdir(remoteEntry, () => resolve()));
        await this._uploadDirRecursive(sftp, localEntry, remoteEntry, exclude);
      } else if (entry.isFile()) {
        filesToUpload.push({ local: localEntry, remote: remoteEntry });
      }
      // Skip symlinks to avoid dangling references on Kali
    }

    // Upload files in concurrent batches
    for (let i = 0; i < filesToUpload.length; i += CONCURRENCY) {
      const batch = filesToUpload.slice(i, i + CONCURRENCY);
      await Promise.all(
        batch.map(({ local, remote }) =>
          new Promise<void>((resolve, reject) =>
            sftp.fastPut(local, remote, (err) => (err ? reject(err) : resolve()))
          )
        )
      );
    }
  }

  private _isExcluded(name: string, patterns: string[]): boolean {
    for (const pattern of patterns) {
      if (pattern.startsWith('*.')) {
        if (name.endsWith(pattern.slice(1))) return true;
      } else {
        if (name === pattern) return true;
      }
    }
    return false;
  }

  /** Write a string as a file on the remote machine via SFTP. */
  async writeRemoteFile(remotePath: string, content: string): Promise<void> {
    const sftp = await this.getSftp();
    await new Promise<void>((resolve, reject) => {
      const stream = sftp.createWriteStream(remotePath);
      stream.on('close', resolve);
      stream.on('error', reject);
      stream.end(Buffer.from(content, 'utf8'));
    });
  }
}

export const sshClient = new SSHClient();
