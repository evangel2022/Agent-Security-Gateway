import 'dotenv/config';

const base = (process.env.ASG_BASE_URL ?? `http://${process.env.ASG_HOST ?? '127.0.0.1'}:${process.env.ASG_PORT ?? '8787'}`).replace(/\/$/, '');
let failed = false;
for (const endpoint of ['/health', '/health/ready']) {
  try {
    const response = await fetch(`${base}${endpoint}`, { signal: AbortSignal.timeout(4000) });
    const body = await response.json();
    console.log(`${endpoint} → HTTP ${response.status} ${JSON.stringify(body)}`);
    if (!response.ok) failed = true;
  } catch (error) {
    failed = true;
    console.error(`${endpoint} → unreachable: ${error instanceof Error ? error.message : String(error)}`);
  }
}
process.exit(failed ? 1 : 0);
