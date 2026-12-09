import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const raw = await readFile(new URL('./zephyr-fly-real-finality-lab.mjs', import.meta.url), 'utf8');
const { runZephyrFlyFinality } = await import(
  'data:text/javascript;base64,' + Buffer.from(raw).toString('base64')
);
const trusted = () => ({
  id: 'zephyr-fly-real-v2-finality-dec09a',
  app_name: 'zephyr-v2-lab-finality-dec09a',
  repo_branch: 'feature/zephyr-fly-real-finality-20261209',
  source_sha: 'a'.repeat(40), nonce: 'b'.repeat(32),
  hostname: 'zephyr-temporary.trycloudflare.com',
  server_peer_id: '12D3KooW' + '3'.repeat(44),
  run_id: 48400000000, expires_ms: Date.now() + 590_000,
  state: 'QUEUED', trial_count: 0, region: 'iad',
  memory_mb: 2048, max_run_seconds: 420,
  started_ms: null,
});
function fixture(row, activeSourceVMs = 0) {
  return {
    JOBS_DB: {
      prepare(sql) {
        const first = async () => {
          if (sql.includes('COUNT(*) AS n')) return { n: activeSourceVMs };
          return { ...row };
        };
        return {
          first,
          bind() { return { first }; },
        };
      },
    },
    FLY_READONLY_TOKEN: 'FlyV1 fm2_' + 'a'.repeat(100),
  };
}
async function noProviderCall(row, expected, activeSourceVMs = 0) {
  const prior = globalThis.fetch;
  globalThis.fetch = () => { throw new Error('an inadmissible Fly job reached provider API'); };
  try { assert.equal((await runZephyrFlyFinality(fixture(row, activeSourceVMs))).state, expected); }
  finally { globalThis.fetch = prior; }
}
test('a PREPARED finality job cannot create an app or VM', async () => {
  await noProviderCall({ ...trusted(), state: 'PREPARED' }, 'PREPARED');
});
test('refuse forged WSS DNS and noncanonical SHA/nonce/PeerID', async () => {
  for (const update of [
    { hostname: 'evil.example.com' },
    { hostname: 'zephyr-temporary.trycloudflare.com.evil.example.com' },
    { hostname: 'CLOUD.trycloudflare.com' },
    { source_sha: 'g'.repeat(40) },
    { source_sha: 'a'.repeat(39) },
    { nonce: 'b'.repeat(31) },
    { server_peer_id: 'invalid' },
    { run_id: 0 },
  ]) await noProviderCall({ ...trusted(), ...update }, 'SOURCE_OR_RENDEZVOUS_CONTRACT_DENIED');
});
test('do not launch a Fly VM if ephemeral GitHub WSS will expire during source build', async () => {
  await noProviderCall({ ...trusted(), expires_ms: Date.now() + 90_000 },
    'RENDEZVOUS_TOO_CLOSE_TO_EXPIRY_NO_LAUNCH');
});
test('do not launch Fly finality while isolated source-test VM has not been cleaned', async () => {
  await noProviderCall(trusted(), 'WAIT_ZEPHYR_SOURCE_APP_CLEANUP', 1);
});
test('concurrent DO alarm cannot delete Fly app during machine creation POST', async () => {
  await noProviderCall({ ...trusted(), state: 'APP_CREATED',
    trial_count: 1, started_ms: Date.now() - 1500 }, 'MACHINE_POST_IN_FLIGHT');
});
