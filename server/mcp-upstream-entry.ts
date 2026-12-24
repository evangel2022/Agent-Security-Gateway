/**
 * Standalone entrypoint for the isolated local notes MCP server.
 *
 * The gateway lifecycle (`server/server.ts`) may spawn this file as a separate
 * process when ASG_ENABLE_LOCAL_MCP=true, or embed `startLocalMcpServer`
 * directly. It reads the normal gateway configuration when available and falls
 * back to the MCP-specific environment variables so it can also be run on its
 * own for diagnostics:
 *
 *   ASG_LOCAL_MCP_PORT   loopback port (default 8093; 0 = ephemeral)
 *   ASG_DATA_DIR         data directory for mcp-notes.json (default ./data)
 *   ASG_LOCAL_MCP_TOKEN  optional loopback bearer token (>= 16 chars). When set,
 *                        the gateway's mcp-local-notes row must carry the same
 *                        token as its encrypted auth token.
 */
import path from 'node:path';
import { loadConfig } from './config';
import { startLocalMcpServer } from './mcp-upstream-server';

interface EntryOptions {
  port: number;
  dataDir: string;
  authToken?: string;
}

function intEnv(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  return Number.isFinite(value) && value >= 0 && Number.isInteger(value) ? value : fallback;
}

function readEntryOptions(): EntryOptions {
  const token = process.env.ASG_LOCAL_MCP_TOKEN?.trim() || undefined;
  try {
    const config = loadConfig(process.env);
    return { port: config.localMcpPort, dataDir: config.dataDir, ...(token ? { authToken: token } : {}) };
  } catch {
    // Standalone/diagnostic mode: the full app secrets are not required just to serve notes.
    return {
      port: intEnv(process.env.ASG_LOCAL_MCP_PORT, 8093),
      dataDir: path.resolve(process.env.ASG_DATA_DIR ?? './data'),
      ...(token ? { authToken: token } : {}),
    };
  }
}

async function main(): Promise<void> {
  const options = readEntryOptions();
  const server = await startLocalMcpServer(options);
  console.log(`Local Notes MCP server listening on ${server.endpoint} (loopback only, dataDir=${path.resolve(options.dataDir)}).`);
  console.log(`Health: ${server.baseUrl}/health`);
  console.log(`Bearer auth: ${options.authToken ? 'required' : 'not configured (loopback only)'}`);
  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`\nLocal Notes MCP received ${signal}; closing.`);
    try {
      await server.close();
    } finally {
      process.exit(0);
    }
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((error) => {
  console.error(`Local Notes MCP failed to start: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
