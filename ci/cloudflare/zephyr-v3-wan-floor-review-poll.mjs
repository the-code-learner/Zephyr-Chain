// Original runner review-only polling. Dependencies are injected so the
// exact policy is exercised offline. No launch, peer or provider operations.
import {proposeOriginalWANMaterial,prepareOriginalWANLaunch} from './zephyr-v3-wan-floor-runner-contract.mjs';

const common=['direct_peer_hybrid_tls_verified','executed_bft_finality_verified','fly_signer_authenticated','independent_operators_verified','mainnet_authorized'];
const baseKeys=['state','protocol','source_only',...common];
const successKeys=[...baseKeys,'independent_review_pin_matched','launch_authorized','provider_access_attempted','private_rpc_invoked','fly_resources_created'];
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===keys.slice().sort().join(',');
const commonOK=o=>o?.protocol==='zephyr/v3/fly/source-only'&&o.source_only===true&&common.every(k=>o[k]===false);

export async function awaitOriginalWANReview(context,material,{request,clock=()=>performance.now(),sleep=ms=>new Promise(r=>setTimeout(r,ms)),budgetMs=180000}={}){
  if(typeof request!=='function'||typeof clock!=='function'||typeof sleep!=='function'||
     !Number.isSafeInteger(budgetMs)||budgetMs<1000||budgetMs>180000)throw Error('WAN_REVIEW_CONFIGURATION');
  const candidate=await proposeOriginalWANMaterial(context,material);
  const body=Object.freeze({sourceSHA:candidate.sourceSHA,runID:candidate.runID,runAttempt:candidate.runAttempt,nonce:candidate.nonce,materialDigest:candidate.materialDigest});
  const started=clock();
  if(!Number.isFinite(started)||started<0)throw Error('WAN_REVIEW_CLOCK');
  let previous=started;
  const remaining=()=>{
    const now=clock();
    if(!Number.isFinite(now)||now<previous)throw Error('WAN_REVIEW_CLOCK');
    previous=now;
    return budgetMs-(now-started);
  };
  // No retry on ambiguous I/O, authorization failure, malformed reply or
  // any status except the exact no-side-effect pending state.
  for(let i=0;i<18;i++){
    const left=remaining();
    if(left<=0)throw Error('WAN_REVIEW_TIMEOUT');
    const r=await request(body,Math.min(10000,Math.floor(left)));
    if(remaining()<=0)throw Error('WAN_REVIEW_TIMEOUT');
    const p=r?.packet;
    if(r?.status===200&&exact(p,successKeys)&&commonOK(p)&&p.state==='WAN_REVIEW_PIN_MATCHED'&&
       p.independent_review_pin_matched===true&&['launch_authorized','provider_access_attempted','private_rpc_invoked','fly_resources_created'].every(k=>p[k]===false)){
      // Controller confirms its configured digest, NOT shared launcher
      // authority. The caller must not treat this as provider admission.
      const launchBody=await prepareOriginalWANLaunch(context,material,{sourceSHA:body.sourceSHA,materialDigest:body.materialDigest});
      if(remaining()<=0)throw Error('WAN_REVIEW_TIMEOUT');
      return Object.freeze({reviewPinMatched:true,launchAuthorized:false,actualTunnelVerified:false,mainnetAuthorized:false,launchBody});
    }
    if(r?.status!==409||!exact(p,baseKeys)||!commonOK(p)||p.state!=='WAN_REVIEW_NOT_CONFIRMED')throw Error('WAN_REVIEW_REFUSED');
    if(i===17||remaining()<=10000)throw Error('WAN_REVIEW_TIMEOUT');
    await sleep(10000);
  }
  throw Error('WAN_REVIEW_TIMEOUT');
}
