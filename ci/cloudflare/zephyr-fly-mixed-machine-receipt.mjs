// Zephyr-only Cloudflare Worker module, NOT deployed by GitHub Actions.
// Reads Fly Machine state with the Worker-bound non-exportable Fly API secret.
// Never writes to CORTEX, Fly, or even D1; does not launch a Fly Machine.
// Intended for additive use in postmaster-v10-kaggle-autolaunch after exact
// Worker version+module preservation, isolated D1 job creation and audit.
const JOB_RE = /^zephyr-v2-mixed-[a-f0-9]{16}$/;
const APP_RE = /^zephyr-v2-mixed-[a-z0-9-]{5,46}$/;
const MACHINE_RE = /^[a-f0-9]{10,36}$/;
const HEX40 = /^[a-f0-9]{40}$/;
const HEX32 = /^[a-f0-9]{32}$/;
const VERSION_RE = /^[a-f0-9]{8}-[a-f0-9-]{27,36}$/;
const FLY_API = 'https://api.machines.dev/v1/apps';
const TABLE = 'compute_zephyr_fly_mixed_v1';

function deny(reason) {
  // Fixed error class: never leak Fly API response, token, app/tenant detail.
  return {state:reason, providerMachineOriginCryptographicallyAttested:false,
    crossProviderSignedQCVerified:false, operatorIndependenceProven:false,
    mainnetGO:false};
}

async function flyGet(token,url,fetcher) {
  let res;
  try {
    res = await fetcher(url,{
      method:'GET', redirect:'manual',
      headers:{'Authorization':token,'Accept':'application/json'},
      signal:AbortSignal.timeout(8000),
    });
  } catch {
    return null;
  }
  if (res.status !== 200 || res.redirected) return null;
  const length = res.headers.get('content-length');
  if (length && (+length > 65536 || !/^[0-9]+$/.test(length))) return null;
  let raw;
  try { raw = await res.text(); } catch { return null; }
  if (!raw || raw.length > 65536) return null;
  try {
    const obj = JSON.parse(raw);
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : null;
  } catch {
    return null;
  }
}

/**
 * An API-backed machine identity RECEIPT for the public 3GH +1Fly roster.
 * This only verifies a live Fly Machine against a Zephyr-owned D1 lease.
 * It does NOT prove independent administration or verify V2 signatures.
 *
 * The caller must be trusted Worker code; never expose this directly as a
 * public fetch handler or allow callers to choose arbitrary app names.
 */
export async function inspectZephyrFlyMixedMachine(env, jobId, options={}) {
  if(typeof jobId!=='string' || !JOB_RE.test(jobId))
    return deny('MIXED_FLY_JOB_ID_DENIED');
  if(!env?.JOBS_DB?.prepare)
    return deny('MIXED_FLY_D1_UNAVAILABLE');
  const token = env.FLY_READONLY_TOKEN;
  if(typeof token!=='string' || !token.startsWith('FlyV1 fm2_') ||
     token.length<30 || token.length>2048)
    return deny('MIXED_FLY_SECRET_UNAVAILABLE');

  let row;
  try {
    row=await env.JOBS_DB.prepare(
      'SELECT * FROM '+TABLE+' WHERE id=?').bind(jobId).first();
  } catch {
    return deny('MIXED_FLY_D1_READ_FAILED');
  }
  if(!row || row.id !== jobId || row.state!=='RUNNING' ||
     row.trial_count!==1 || row.create_app_http!==201 ||
     ![200,201].includes(row.create_machine_http) ||
     !HEX40.test(row.source_sha||'') ||
     !HEX32.test(row.nonce||'') ||
     !APP_RE.test(row.app_name||'') ||
     !MACHINE_RE.test(row.machine_id||'') ||
     !VERSION_RE.test(row.worker_version||'') ||
     !Number.isSafeInteger(row.run_id) || row.run_id<=0 ||
     !Number.isSafeInteger(row.run_attempt) || row.run_attempt<=0 ||
     !Number.isSafeInteger(row.expires_ms) ||
     !Number.isSafeInteger(row.started_ms) ||
     !/^[a-z]{3}$/.test(row.region||''))
    return deny('MIXED_FLY_CONTROL_PLANE_ROW_DENIED');
  const now=options.now??Date.now();
  if(!Number.isSafeInteger(now) || row.started_ms > now + 30000 ||
     row.started_ms < now - 20*60*1000 || row.expires_ms <= now ||
     row.expires_ms > now + 20*60*1000)
    return deny('MIXED_FLY_LEASE_EXPIRED_OR_INVALID');
  // Explicitly check the app and machine via the real provider API.
  // Never infer that a recorded Machine ID still exists or is started.
  const fetcher=options.fetcher||fetch;
  const base=FLY_API+'/'+row.app_name;
  const app=await flyGet(token,base,fetcher);
  if(!app || app.name !== row.app_name)
    return deny('MIXED_FLY_APP_NOT_CONFIRMED');
  const vm=await flyGet(token,base+'/machines/'+row.machine_id,fetcher);
  if(!vm || vm.id !== row.machine_id || vm.region!==row.region ||
     vm.state!=='started')
    return deny('MIXED_FLY_MACHINE_NOT_LIVE_AND_MATCHING');

  // A concurrent cleanup Worker might change the lease after provider GETs.
  // Read D1 AGAIN: never certify a Machine from a revoked/stale source/run lease.
  let current;
  try {
    current=await env.JOBS_DB.prepare(
      'SELECT * FROM '+TABLE+' WHERE id=?').bind(jobId).first();
  } catch {
    return deny('MIXED_FLY_D1_SECOND_READ_FAILED');
  }
  const bound=['id','state','trial_count','create_app_http','create_machine_http',
    'source_sha','nonce','run_id','run_attempt','app_name','machine_id',
    'region','worker_version','started_ms','expires_ms'];
  if(!current || bound.some(field=>current[field]!==row[field]))
    return deny('MIXED_FLY_LEASE_CHANGED_DURING_PROVIDER_QUERY');

  return {
    kind:'zephyr-cloudflare-fly-machine-control-plane-receipt-v1',
    sourceSHA:row.source_sha,
    runID:String(row.run_id),
    runAttempt:String(row.run_attempt),
    nonce:row.nonce,
    appName:row.app_name,
    machineID:row.machine_id,
    region:row.region,
    workerVersion:row.worker_version,
    appCreatedHTTP:201,
    machineCreatedHTTP:row.create_machine_http,
    machineState:'started',
  };
}
