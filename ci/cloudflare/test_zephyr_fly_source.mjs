import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = await readFile(new URL('./zephyr-fly-source-lab.mjs', import.meta.url), 'utf8');
const { runZephyrFlyLab } = await import(
  'data:text/javascript;base64,' + Buffer.from(source).toString('base64')
);
const Z_ID = 'zephyr-fly-source-smoke-20261209c';
const Z_APP = 'zephyr-v2-lab-srccheck-dec09c';
const Z_SHA = '904f3a07e4d61cba3f4bdd72bf4f46c74d961dad';
const TOKEN = 'FlyV1 fm2_' + 'a'.repeat(100);

function fixture() {
  const row = {
    id: Z_ID, app_name: Z_APP, source_sha: Z_SHA,
    repo_branch: 'feature/251-fly-isolated-wss-lab-20261209',
    state: 'QUEUED', trial_count: 0, region: 'iad',
    memory_mb: 2048, max_run_seconds: 360, started_ms: null,
    create_app_http: null, create_machine_http: null, machine_id: null,
    exit_code: null,
  };
  const db = {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            async first() {
              if (sql.includes('SELECT create_app_http')) {
                return { create_app_http: row.create_app_http };
              }
              return { ...row };
            },
            async run() {
              if (sql.includes("SET state='CREATING_APP'")) {
                if (row.state !== 'QUEUED' || row.trial_count !== 0) {
                  return { meta: { changes: 0 } };
                }
                row.state = 'CREATING_APP';
                row.trial_count = 1;
                row.started_ms = args[0];
                row.last_checked_ms = args[1];
                return { meta: { changes: 1 } };
              }
              const fields = sql.match(/^UPDATE compute_zephyr_fly_lab_v1 SET (.*?) WHERE /)?.[1];
              assert.ok(fields, 'unexpected D1 UPDATE');
              const keys = fields.split(',').map(x => x.trim().replace(/=\?$/, ''));
              assert.equal(args.at(-3), Z_ID);
              assert.equal(args.at(-2), Z_SHA);
              assert.equal(args.at(-1), Z_APP);
              keys.forEach((name, i) => { row[name] = args[i]; });
              return { meta: { changes: 1 } };
            },
          };
        },
      };
    },
  };
  return { row, env: { JOBS_DB: db, FLY_READONLY_TOKEN: TOKEN } };
}

function mockResponse(status, value) {
  return { status, async text() { return value === undefined ? '' : JSON.stringify(value); } };
}

test('two Durable Object schedulers cannot delete while a VM POST is in flight', async () => {
  const { row, env } = fixture();
  const original = globalThis.fetch;
  let collisionResult = null;
  let deletes = 0;
  let machineConfig = null;
  globalThis.fetch = async (url, opts) => {
    if (opts.method === 'POST' && url.endsWith('/apps')) {
      assert.equal(JSON.parse(opts.body).name, Z_APP);
      return mockResponse(201);
    }
    if (opts.method === 'POST' && url.endsWith('/machines')) {
      machineConfig = JSON.parse(opts.body);
      collisionResult = await runZephyrFlyLab(env);
      return mockResponse(200, { id: '185722d6f2e538' });
    }
    if (opts.method === 'GET' && url.endsWith('/machines/185722d6f2e538')) {
      return mockResponse(200, { state: 'started', events: [] });
    }
    if (opts.method === 'DELETE') {
      deletes++;
      return mockResponse(202);
    }
    throw new Error('unexpected provider call ' + opts.method + ' ' + url);
  };
  try {
    assert.equal((await runZephyrFlyLab(env)).state, 'RUNNING');
    assert.equal(collisionResult.state, 'APP_MACHINE_POST_IN_FLIGHT');
    assert.equal(deletes, 0, 'a concurrent alarm deleted the still-starting Fly VM');
    assert.equal(row.state, 'RUNNING');
    assert.equal(row.machine_id, '185722d6f2e538');
    assert.equal(machineConfig.config.guest.cpus, 1);
    assert.equal(machineConfig.config.guest.memory_mb, 2048);
    assert.equal(machineConfig.config.restart.policy, 'no');
    assert.deepEqual(machineConfig.config.services, []);
    assert.ok(machineConfig.config.init.exec.join(' ').includes(Z_SHA));
    assert.deepEqual(machineConfig.config.init.exec.slice(0, 4), ['/usr/bin/timeout', '300', '/bin/sh', '-c']);
    assert.ok(machineConfig.config.init.exec[4].includes('export PATH=/usr/local/go/bin:$PATH'),
      'Fly Go bootstrap must not lose PATH in login shell');
    assert.equal((await runZephyrFlyLab(env)).state, 'RUNNING');
    assert.equal(deletes, 0);
  } finally { globalThis.fetch = original; }
});

test('terminal exit event preserved and cleanup only exact owned Zephyr app', async () => {
  const { row, env } = fixture();
  Object.assign(row, { state: 'RUNNING', trial_count: 1, create_app_http: 201,
    started_ms: Date.now() - 150_000, machine_id: '185722d6f2e538' });
  const original = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, opts) => {
    calls.push([opts.method, url]);
    assert.ok(url.includes('/apps/' + Z_APP), 'Fly API called unrelated app');
    if (opts.method === 'GET' && url.endsWith('/machines/185722d6f2e538')) {
      return mockResponse(200, { state: 'stopped',
        events: [{ request: { exit_event: { exit_code: 0 } } }] });
    }
    if (opts.method === 'DELETE') return mockResponse(202);
    if (opts.method === 'GET' && url.endsWith('/' + Z_APP)) return mockResponse(404);
    throw new Error('unexpected call ' + url);
  };
  try {
    assert.equal((await runZephyrFlyLab(env)).state, 'CLEANED');
    assert.equal(row.exit_code, 0);
    assert.equal(row.cleanup_check_http, 404);
    assert.equal(row.state, 'CLEANED');
    assert.equal(calls.filter(([m]) => m === 'DELETE').length, 1);
  } finally { globalThis.fetch = original; }
});

test('preexisting app collision never deletes or creates a foreign machine', async () => {
  const { row, env } = fixture();
  const original = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async (url, opts) => {
    calls++;
    assert.equal(opts.method, 'POST');
    assert.ok(url.endsWith('/apps'));
    return mockResponse(409);
  };
  try {
    assert.equal((await runZephyrFlyLab(env)).state, 'CREATE_DENIED_NO_UNRELATED_DELETE');
    assert.equal(row.state, 'CREATE_APP_CONFLICT');
    assert.equal(calls, 1);
  } finally { globalThis.fetch = original; }
});

test('non-secret preparatory or completed rows never invoke Fly API', async () => {
  for (const state of ['PREPARED', 'CLEANED', 'FAILED_CLEANED']) {
    const { row, env } = fixture();
    row.state = state;
    const original = globalThis.fetch;
    globalThis.fetch = () => { throw new Error('unexpected network call'); };
    try { assert.equal((await runZephyrFlyLab(env)).state, state); }
    finally { globalThis.fetch = original; }
  }
});
