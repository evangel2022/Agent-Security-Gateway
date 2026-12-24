import { loadConfig } from './config';
import { startServer } from './server';

async function main(): Promise<void> {
  const config = loadConfig();
  const started = await startServer(config);
console.log('Agent Security Gateway V1.1 Enterprise RC — single-node local runtime');
  console.log(`Console / API: ${started.baseUrl}`);
  console.log(`Health:        ${started.baseUrl}/health`);
  console.log(`MCP endpoint:  ${started.baseUrl}/mcp (Streamable HTTP, agent API key required)`);
  console.log(`OpenAI relay:  ${started.baseUrl}/v1/chat/completions (agent API key required)`);
  console.log(`Upstream:      ${started.config.enableMockUpstream ? 'built-in mock upstream (local fixture, no external AI)' : 'configured OpenAI-compatible upstream'}`);
  console.log(`Data file:     ${started.config.dbPath}`);
  console.log(`Runtime audit integrity: ${started.app.services.audit.verifyChain().verified ? 'verified' : 'pending review'}`);
  console.log('Operator credentials are in the local .env file (ASG_ADMIN_USERNAME / ASG_ADMIN_PASSWORD).');
  const shutdown = async (signal: string): Promise<void> => {
    console.log(`\nReceived ${signal}; shutting down.`);
    await started.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((error) => {
  console.error(`Gateway failed to start: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
