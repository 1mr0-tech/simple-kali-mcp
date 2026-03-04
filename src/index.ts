import { startStdio } from './transports/stdio.js';
import { startHttp } from './transports/http.js';

const args = process.argv.slice(2);
const isStdioFlag = args.includes('--stdio');
const isHttpFlag = args.includes('--http');

// Stdio mode: explicit flag OR stdin is piped (not a TTY)
const useStdio = isStdioFlag || (!isHttpFlag && !process.stdin.isTTY);

if (useStdio) {
  startStdio().catch((err) => {
    console.error('Fatal error in stdio transport:', err);
    process.exit(1);
  });
} else {
  startHttp().catch((err) => {
    console.error('Fatal error in HTTP transport:', err);
    process.exit(1);
  });
}
