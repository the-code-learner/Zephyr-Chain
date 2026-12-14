// Source-only provider-owned challenge ledger. No HTTP route or Fly call.
// The factory scope must come from independently authenticated provider
// configuration, NOT a public request. A candidate is NOT a trust pin.
import {verifyBRequesterEnrollment,verifyLabBRequesterEnrollment} from './zephyr-v3-h2-requester-enrollment.mjs';
export const ISSUE_SQL=`INSERT INTO zephyr_v3_b_challenges
 (challenge,sha,run,attempt,issued_unix,expires_unix)
 VALUES (?,?,?,?,unixepoch(),unixepoch()+300) ON CONFLICT DO NOTHING`;
export const READ_SQL=`SELECT challenge,sha,run,attempt,issued_unix,expires_unix
 FROM zephyr_v3_b_challenges WHERE sha=? AND run=? AND attempt=?`;
export const CONSUME_SQL=`INSERT INTO zephyr_v3_b_challenge_consumptions
 (challenge,requester_sha256,consumed_unix,oidc_expires_unix)
 SELECT challenge,?,unixepoch(),? FROM zephyr_v3_b_challenges
 WHERE challenge=? AND sha=? AND run=? AND attempt=?
 AND unixepoch()>=issued_unix AND unixepoch()<expires_unix
 AND unixepoch()<CAST(? AS INTEGER) ON CONFLICT DO NOTHING`;
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&x!=='0'.repeat(64);
const scopeOK=x=>plain(x)&&Object.keys(x).sort().join(',')==='attempt,run,sha'&&
 typeof x.sha==='string'&&/^[a-f0-9]{40}$/.test(x.sha)&&
 ['run','attempt'].every(k=>typeof x[k]==='string'&&/^[1-9][0-9]{0,17}$/.test(x[k]));
const unix=x=>Number.isSafeInteger(x)&&x>0;
const result=(state,extra={})=>({state,...extra,trust_pin_approved:false,
 fly_launch_authorized:false,mainnet_authorized:false});
function oneChange(r){return r?.success===true&&r?.meta?.changes===1;}
function boundedClock(clock){
 let prior=null,started=null;
 return ()=>{
  const n=clock();
  if(!unix(n)||(prior!==null&&n<prior)||(started!==null&&n-started>30))
    throw Error('uncertain provider clock');
  if(started===null)started=n;
  prior=n;
  return n;
 };
}
function labScopeOK(e){
 return plain(e)&&Object.keys(e).sort().join(',')==='attempt,ref,run,sha,workflowSHA'&&
 scopeOK({sha:e.sha,run:e.run,attempt:e.attempt})&&
 typeof e.ref==='string'&&/^refs\/pull\/[1-9][0-9]*\/merge$/.test(e.ref)&&
 typeof e.workflowSHA==='string'&&/^[a-f0-9]{40}$/.test(e.workflowSHA);
}
// The lab namespace cannot write to the candidate tables. The same SQL
// and implementation execute in both modes, but the lab has its own tables
// and accepts ONLY the dedicated PR issuer policy.
const labSQL=s=>s.replaceAll('zephyr_v3_b_','zephyr_v3_lab_b_');
function createLedger({db,expectedScope,
 fetcher=fetch,clock=()=>Math.floor(Date.now()/1000)}={},lab){
 if(!db||typeof db.prepare!=='function'||!(lab?labScopeOK(expectedScope):scopeOK(expectedScope))||
    typeof fetcher!=='function'||typeof clock!=='function')
  throw Error('ZEPHYR_V3_B_NO_PROVIDER_SCOPE');
 const scope=Object.freeze({...expectedScope});
 const args=[scope.sha,scope.run,scope.attempt];
 const statement=s=>lab?labSQL(s):s;
 const verifier=lab?verifyLabBRequesterEnrollment:verifyBRequesterEnrollment;
 return Object.freeze({
  // Only an authenticated provider administrator may invoke issuance.
  // Random challenge is generated here and never selected by a requester.
  async issue(){
   try{
    const challenge=Array.from(crypto.getRandomValues(new Uint8Array(32)),
      b=>b.toString(16).padStart(2,'0')).join('');
    if(!hash(challenge))return result('NO_GO_CHALLENGE_RANDOMNESS');
    const r=await db.prepare(statement(ISSUE_SQL)).bind(challenge,...args).run();
    if(!oneChange(r))return result('NO_GO_CHALLENGE_NOT_ISSUED');
    return result('CHALLENGE_ISSUED',{...scope,challenge});
   }catch{return result('NO_GO_CHALLENGE_DB_UNCERTAIN');}
  },
  async consume(input){
   try{
    const sample=boundedClock(clock);
    sample();
    const row=await db.prepare(statement(READ_SQL)).bind(...args).first();
    const now=sample();
    if(!plain(row)||row.sha!==scope.sha||row.run!==scope.run||
      row.attempt!==scope.attempt||!hash(row.challenge)||
      !unix(row.issued_unix)||!unix(row.expires_unix)||
      row.expires_unix-row.issued_unix!==300||
      now<row.issued_unix||now>=row.expires_unix)
      return result('NO_GO_NO_FRESH_PROVIDER_CHALLENGE');
    const expected=Object.freeze({...scope,challenge:row.challenge});
    // Real verifier, no caller-supplied crypto callback or claimed pin.
    const verified=await verifier(input,expected,{fetcher,clock:sample});
    const end=sample();
    if(!verified||verified.labOnly!==lab||!hash(verified.requesterSHA256)||
      end>=row.expires_unix||end>=verified.expiresAtUnix)
      return result('NO_GO_REQUESTER_PROOF');
    // SQL rechecks time using the DATABASE clock in the atomic statement.
    // No JWT or private seed is stored, only public key fingerprint.
    const r=await db.prepare(statement(CONSUME_SQL)).bind(verified.requesterSHA256,
      verified.expiresAtUnix,row.challenge,...args,verified.expiresAtUnix).run();
    if(!oneChange(r))return result('NO_GO_CHALLENGE_NOT_CONSUMED');
    // A DB ack can be delayed; deny late/uncertain acknowledgements too.
    const ack=sample();
    if(ack>=row.expires_unix||ack>=verified.expiresAtUnix)
      return result('NO_GO_CHALLENGE_LATE_ACK');
    return result(lab?'LAB_CANDIDATE_RECORDED_NO_TRUST_APPROVAL':'CANDIDATE_RECORDED_NO_TRUST_APPROVAL',{
      ...scope,requesterSHA256:verified.requesterSHA256});
   }catch{return result('NO_GO_CHALLENGE_DB_OR_CLOCK_UNCERTAIN');}
  }
 });
}

export function createResearchOnlyBChallengeLedger(options){
 return createLedger(options,false);
}
// Explicitly separate PR-only laboratory. Caller must provision a disposable
// DB using lab-prefixed table names; never bind a production database.
export function createResearchOnlyLabBChallengeLedger(options){
 return createLedger(options,true);
}
