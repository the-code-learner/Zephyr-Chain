// Administrative research adapter ONLY. No route, provider calls, or
// permission grant. The caller must independently authenticate original
// workflow and private service-binding origin. Dedicated Zephyr DB only.
import {exactPrivate6PNPlan} from './zephyr-v3-fly-6pn-private-contract.mjs';

const TABLE='zephyr_v3_fly_wg_peer_leases';
const PARENT='zephyr_v3_fly_jobs';
const KEY=/^[A-Za-z0-9+/]{43}=$/;
function validKey(k){
  try{return typeof k==='string'&&KEY.test(k)&&atob(k).length===32&&
    btoa(atob(k))===k&&atob(k)!=='\0'.repeat(32);}catch{return false;}
}
function identityOf(i){
  if(!i||Object.keys(i).sort().join(',')!==
    'appName,clientPublicKey,network,nonce,peerName,runAttempt,runID,sourceSHA'||!validKey(i.clientPublicKey))
    throw Error('PEER_IDENTITY');
  const p=exactPrivate6PNPlan({sourceSHA:i.sourceSHA,runID:i.runID,runAttempt:i.runAttempt,nonce:i.nonce});
  if(i.appName!==p.appName||i.network!==p.network||i.peerName!==p.peerName)throw Error('PEER_SCOPE');
  return Object.freeze({...i,id:i.runID+'-'+i.runAttempt+'-'+i.nonce.slice(0,16)});
}
function nowOf(clock){
  const n=clock();
  if(!Number.isSafeInteger(n)||n<=0)throw Error('CLOCK');
  return n;
}
const where='lease_id=? AND app_job_id=? AND source_sha=? AND run_id=? AND run_attempt=? AND nonce=? AND client_pubkey=? AND network=? AND peer_name=?';
const parent='EXISTS (SELECT 1 FROM '+PARENT+' p WHERE p.id='+TABLE+'.app_job_id AND p.source_sha='+TABLE+'.source_sha AND p.run_id='+TABLE+'.run_id AND p.attempt='+TABLE+'.run_attempt AND p.nonce='+TABLE+'.nonce AND p.app_name=? AND p.state=\'RUNNING\' AND p.lab_role=\'wan-floor\' AND p.create_app_http=201 AND p.create_machine_http IN (200,201) AND length(p.machine_id) BETWEEN 10 AND 36 AND p.machine_id NOT GLOB \'*[^0-9a-f]*\')';
const args=i=>[i.id,i.id,i.sourceSHA,i.runID,i.runAttempt,i.nonce,i.clientPublicKey,i.network,i.peerName];
async function changed(db,sql,params){
  const r=await db.prepare(sql).bind(...params).run();
  // Missing/ambiguous acknowledgement burns the attempt.
  if(r?.success!==true||r?.meta?.changes!==1)return false;
  return true;
}
// Reserve exactly once. No UPSERT, recovery or lease recreation. SQL
// triggers enforce single global non-revoked lease and exact parent.
export async function reserveOriginalRunPeerLease(db,input,{clock=Date.now}={}){
  const i=identityOf(input),n=nowOf(clock);
  return changed(db,`INSERT INTO ${TABLE}
    (lease_id,app_job_id,source_sha,run_id,run_attempt,nonce,client_pubkey,network,peer_name,state,revision,created_ms,deadline_ms,last_phase_ms)
    SELECT ?,?,?,?,?,?,?,?,?,'RESERVED',1,?,MIN(p.deadline_ms,?+720000),?
    FROM ${PARENT} p WHERE p.id=? AND p.source_sha=? AND p.run_id=? AND p.attempt=? AND p.nonce=? AND p.app_name=?
    AND p.state='RUNNING' AND p.lab_role='wan-floor' AND p.create_app_http=201 AND p.create_machine_http IN (200,201)
    AND length(p.machine_id) BETWEEN 10 AND 36 AND p.machine_id NOT GLOB '*[^0-9a-f]*' AND p.created_ms<=? AND p.deadline_ms>?`,
    [...args(i),n,n,n,i.id,i.sourceSHA,i.runID,i.runAttempt,i.nonce,i.appName,n,n]);
}
// Per-operation authority: confirmation requires a positive claim by
// this very instance; a new authority may claim only from RESERVED or
// ACTIVE, never resume an uncertain mutation. No generic SQL surface.
export function createOriginalRunPeerLeaseAuthority(db,input,{clock=Date.now}={}){
  const i=identityOf(input);
  let add=false,remove=false,reconcile=false,addStarted=false,removeStarted=false;
  function same(x){const j=identityOf(x);return Object.keys(i).every(k=>i[k]===j[k]);}
  async function move(from,revision,to,extra='',values=[],admission=false){
    const n=nowOf(clock);
    const sql=`UPDATE ${TABLE} SET state=?,revision=revision+1,last_phase_ms=?${extra}
      WHERE ${where} AND state=? AND revision=? AND last_phase_ms<=? AND ${parent}${admission?' AND deadline_ms>=?':''}`;
    return changed(db,sql,[to,n,...values.map(v=>v===null?n:v),...args(i),from,revision,n,i.appName,...(admission?[n]:[])]);
  }
  return Object.freeze({
    async claimAdd(x){
      if(!same(x)||addStarted)return false;
      addStarted=true;
      add=await move('RESERVED',1,'ADD_UNCERTAIN','',[],true);
      return add;
    },
    async confirmActive(x,gateway){
      if(!same(x)||!add||!validKey(gateway)||gateway===i.clientPublicKey)return false;
      add=false;
      return move('ADD_UNCERTAIN',2,'ACTIVE',',gateway_pubkey=?,active_readback_ms=?',[gateway,null],true);
    },
    async claimActiveRevoke(x){
      if(!same(x)||removeStarted)return false;
      removeStarted=true;
      remove=await move('ACTIVE',3,'REVOKE_PENDING');
      return remove;
    },
    async confirmRevoked(x){
      if(!same(x)||!remove)return false;
      remove=false;
      return move('REVOKE_PENDING',4,'REVOKED',',removed_readback_ms=?',[null]);
    },
    // An ACTIVE-origin pending removal has revision 4 and immutable
    // positive add readback evidence. Ambiguous ADD (or RESERVED) is
    // deliberately NOT eligible, even if a provider list looks empty.
    async inspectActiveRevocation(x){
      reconcile=false;
      if(!same(x))return false;
      const row=await db.prepare(`SELECT 'wan-floor' AS lab_role,state FROM ${TABLE}
        WHERE ${where} AND state='REVOKE_PENDING' AND revision=4
        AND gateway_pubkey IS NOT NULL AND active_readback_ms IS NOT NULL
        AND removed_readback_ms IS NULL AND ${parent}`)
        .bind(...args(i),i.appName).first();
      reconcile=row?.lab_role==='wan-floor'&&row?.state==='REVOKE_PENDING';
      return reconcile;
    },
    async confirmReconciledActiveRevocation(x){
      if(!same(x)||!reconcile)return false;
      reconcile=false;
      // State/revision and immutable active evidence cannot change
      // between the prior inspection and this conditional update.
      return move('REVOKE_PENDING',4,'REVOKED',',removed_readback_ms=?',[null]);
    }
  });
}
