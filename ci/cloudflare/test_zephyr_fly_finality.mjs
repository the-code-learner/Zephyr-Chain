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
  memory_mb: 4096, max_run_seconds: 420,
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

test('valid source/run/peer creates ONLY a dedicated Fly V2 lab VM with nonlogin Go PATH', async () => {
  const row = trusted();
  let vm = null;
  let deleteCount = 0;
  const env = {
    FLY_READONLY_TOKEN: 'FlyV1 fm2_' + 'a'.repeat(100),
    JOBS_DB: {
      prepare(sql) {
        const first = async () => {
          if (sql.includes('COUNT(*) AS n')) return { n: 0 };
          if (sql.includes('SELECT create_app_http')) return { create_app_http: row.create_app_http };
          return { ...row };
        };
        return {
          first,
          bind(...args) {
            return {
              first,
              async run() {
                if (sql.includes("SET state='CREATING_APP'")) {
                  assert.equal(row.state, 'QUEUED');
                  row.state = 'CREATING_APP';
                  row.trial_count = 1;
                  row.started_ms = args[0];
                  row.last_checked_ms = args[1];
                  return { meta: { changes: 1 } };
                }
                const assignments = sql.match(/^UPDATE compute_zephyr_fly_finality_v1 SET (.*?) WHERE /)?.[1];
                assert.ok(assignments, 'unexpected D1 write');
                const keys = assignments.split(',').map(a => a.trim().replace(/=\?$/, ''));
                assert.equal(args.at(-3), row.id);
                assert.equal(args.at(-2), row.source_sha);
                assert.equal(args.at(-1), row.app_name);
                for (const [i, key] of keys.entries()) row[key] = args[i];
                return { meta: { changes: 1 } };
              },
            };
          },
        };
      },
    },
  };
  const old = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    if (opts.method === 'POST' && url === 'https://api.machines.dev/v1/apps') {
      assert.deepEqual(JSON.parse(opts.body),
        { name: row.app_name, org_slug: 'personal' });
      return { status: 201, ok: true, text: async () => '' };
    }
    if (opts.method === 'POST' && url.endsWith('/' + row.app_name + '/machines')) {
      vm = JSON.parse(opts.body);
      return { status: 200, ok: true,
        text: async () => JSON.stringify({ id: '800dedb6316d78' }) };
    }
    if (opts.method === 'DELETE') {
      deleteCount += 1;
      throw new Error('an approved application was unexpectedly deleted');
    }
    throw new Error('unexpected Fly action: ' + opts.method + ' ' + url);
  };
  try {
    assert.equal((await runZephyrFlyFinality(env)).state, 'RUNNING');
    assert.equal(row.state, 'RUNNING');
    assert.equal(row.machine_id, '800dedb6316d78');
    assert.equal(deleteCount, 0);
    assert.ok(vm);
    assert.deepEqual(vm.config.init.exec.slice(0, 4),
      ['/usr/bin/timeout', '360', '/bin/sh', '-c']);
    assert.ok(vm.config.init.exec[4].includes('export PATH=/usr/local/go/bin:$PATH'));
    assert.ok(vm.config.init.exec[4].includes('git rev-parse HEAD'));
    assert.ok(vm.config.init.exec[4].includes(row.source_sha));
    assert.ok(vm.config.init.exec[4].includes(row.hostname));
    assert.ok(vm.config.init.exec[4].includes(row.server_peer_id));
    assert.ok(vm.config.init.exec[4].includes('./cmd/v2-cross-provider-fly-finality'));
    assert.deepEqual(vm.config.services, []);
    assert.deepEqual(vm.config.guest, {cpu_kind:'shared', cpus:4, memory_mb:4096});
    assert.equal(vm.config.restart.policy,'no');
  } finally { globalThis.fetch = old; }
});
