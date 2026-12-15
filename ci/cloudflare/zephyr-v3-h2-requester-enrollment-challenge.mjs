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
// Lab and protected-main records MUST NOT share persistent identities.
// Derive identical statement shapes for the separate lab-only schema.
const labSQL=s=>s.replaceAll('zephyr_v3_b_','zephyr_v3_b_lab_');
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
export function createResearchOnlyBChallengeLedger(options={}){
 return createLedger(options,false);
}
// Separate test-only entry point: only the dedicated PR workflow/audience
// is accepted, and the result can NEVER be a production candidate.
export function createResearchOnlyLabBChallengeLedger(options={}){
 return createLedger(options,true);
}
function createLedger({db,expectedScope,fetcher=fetch,
 clock=()=>Math.floor(Date.now()/1000)}={},lab){
 const validLab=lab&&plain(expectedScope)&&
  Object.keys(expectedScope).sort().join(',')==='attempt,ref,run,sha,workflowSHA'&&
  typeof expectedScope.ref==='string'&&/^refs\/pull\/[1-9][0-9]*\/merge$/.test(expectedScope.ref)&&
  typeof expectedScope.workflowSHA==='string'&&/^[a-f0-9]{40}$/.test(expectedScope.workflowSHA);
 const exactScope=lab&&validLab?{sha:expectedScope.sha,run:expectedScope.run,attempt:expectedScope.attempt}:expectedScope;
 if(!db||typeof db.prepare!=='function'||!scopeOK(exactScope)||(lab&&!validLab)||
    typeof fetcher!=='function'||typeof clock!=='function')
  throw Error('ZEPHYR_V3_B_NO_PROVIDER_SCOPE');
 const scope=Object.freeze({...exactScope});
 const labIdentity=lab?Object.freeze({ref:expectedScope.ref,workflowSHA:expectedScope.workflowSHA}):{};
 const args=[scope.sha,scope.run,scope.attempt];
 const statement=s=>db.prepare(lab?labSQL(s):s);
 return Object.freeze({
  // Only an authenticated provider administrator may invoke issuance.
  // Random challenge is generated here and never selected by a requester.
  async issue(){
   try{
    const challenge=Array.from(crypto.getRandomValues(new Uint8Array(32)),
      b=>b.toString(16).padStart(2,'0')).join('');
    if(!hash(challenge))return result('NO_GO_CHALLENGE_RANDOMNESS');
    const r=await statement(ISSUE_SQL).bind(challenge,...args).run();
    if(!oneChange(r))return result('NO_GO_CHALLENGE_NOT_ISSUED');
    return result('CHALLENGE_ISSUED',{...scope,challenge});
   }catch{return result('NO_GO_CHALLENGE_DB_UNCERTAIN');}
  },
  async consume(input){
   try{
    const sample=boundedClock(clock);
    sample();
    const row=await statement(READ_SQL).bind(...args).first();
    const now=sample();
    if(!plain(row)||row.sha!==scope.sha||row.run!==scope.run||
      row.attempt!==scope.attempt||!hash(row.challenge)||
      !unix(row.issued_unix)||!unix(row.expires_unix)||
      row.expires_unix-row.issued_unix!==300||
      now<row.issued_unix||now>=row.expires_unix)
      return result('NO_GO_NO_FRESH_PROVIDER_CHALLENGE');
    const expected=Object.freeze({...scope,...labIdentity,challenge:row.challenge});
    // Real verifier, no caller-supplied crypto callback or claimed pin.
    const verified=await (lab?verifyLabBRequesterEnrollment:verifyBRequesterEnrollment)(input,expected,{fetcher,clock:sample});
    const end=sample();
    if(!verified||verified.labOnly!==lab||!hash(verified.requesterSHA256)||
      end>=row.expires_unix||end>=verified.expiresAtUnix)
      return result('NO_GO_REQUESTER_PROOF');
    // SQL rechecks time using the DATABASE clock in the atomic statement.
    // No JWT or private seed is stored, only public key fingerprint.
    const r=await statement(CONSUME_SQL).bind(verified.requesterSHA256,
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
