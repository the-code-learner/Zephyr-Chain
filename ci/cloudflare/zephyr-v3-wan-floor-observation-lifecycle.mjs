// Explicit launch/observation-window/cleanup vertical slice.
// No peer, proof issuance, provider credential or claimed remote readiness.
import {proposeOriginalWANMaterial,prepareOriginalWANLaunch} from './zephyr-v3-wan-floor-runner-contract.mjs';

const refuse=()=>{throw Error('WAN_FLOOR_OBSERVATION_REFUSED');};
const keys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
const flags=o=>o?.actualTunnelVerified===false&&o?.mainnetAuthorized===false;
const WINDOW_MS=180000;
export async function runReviewedFloorObservation({context,material,review,transport,signal,
  hold=ms=>new Promise(r=>setTimeout(r,ms)),event=()=>{}}={}){
  if(typeof review!=='function'||typeof transport?.launch!=='function'||typeof transport?.cleanup!=='function'||
     typeof hold!=='function'||typeof event!=='function'||signal?.aborted)refuse();
  // Freeze exact original public inputs before the asynchronous review.
  const c=Object.freeze({...context}),m=Object.freeze({...material});
  const candidate=await proposeOriginalWANMaterial(c,m);
  const approved=await review(c,m);
  if(!keys(approved,'actualTunnelVerified,launchAuthorized,launchBody,mainnetAuthorized,reviewPinMatched')||
     !flags(approved)||approved.reviewPinMatched!==true||approved.launchAuthorized!==false||signal?.aborted)refuse();
  const pin=Object.freeze({sourceSHA:candidate.sourceSHA,materialDigest:candidate.materialDigest});
  const body=await prepareOriginalWANLaunch(c,m,pin);
  if(JSON.stringify(approved.launchBody)!==JSON.stringify(body)||signal?.aborted)refuse();
  // The status match alone never grants admission: launch is explicit
  // in this mode and the private broker independently pins the digest.
  let confirmed=false,windowComplete=false,clean=false,failed=false,reconciled=false;
  try{
    const receipt=await transport.launch(m,pin);
    if(!keys(receipt,'actualTunnelVerified,guestReadyVerified,machineConfigConfirmed,mainnetAuthorized')||
       !flags(receipt)||receipt.machineConfigConfirmed!==true||receipt.guestReadyVerified!==false)refuse();
    confirmed=true;
    event('WAN_FLOOR_CONFIG_CONFIRMED_OBSERVATION_WINDOW_OPEN');
    if(signal?.aborted)refuse();
    await hold(WINDOW_MS,signal);
    if(signal?.aborted)refuse();
    windowComplete=true;
  }catch{failed=true;}
  finally{
    // Even an ambiguous launch may have reached the broker. Never
    // repeat it. Cleanup is separately fenced by server-side CAS.
    try{
      const r=await transport.cleanup();
      clean=keys(r,'actualTunnelVerified,appDeletedVerified,exactPeerAbsent,mainnetAuthorized')&&flags(r)&&r.appDeletedVerified===true&&r.exactPeerAbsent===true;
    }catch{}
    if(!clean){
      try{
        const r=await transport.cleanup({reconcile:true});
        clean=keys(r,'actualTunnelVerified,appDeletedVerified,exactPeerAbsent,mainnetAuthorized')&&flags(r)&&r.appDeletedVerified===true&&r.exactPeerAbsent===true;
        reconciled=clean;
      }catch{}
    }
    event(clean?'WAN_FLOOR_CLEANUP_CONFIRMED':'WAN_FLOOR_CLEANUP_UNVERIFIED_P0');
  }
  if(!clean)throw Error('WAN_FLOOR_CLEANUP_UNVERIFIED_P0');
  if(failed||!confirmed||!windowComplete)throw Error('WAN_FLOOR_OBSERVATION_INCOMPLETE_CLEANED');
  return Object.freeze({machineConfigConfirmed:true,observationWindowCompleted:true,guestIdentityVerified:false,
    appDeletedVerified:true,exactPeerAbsent:true,reconciledReadOnly:reconciled,
    actualTunnelVerified:false,executedBFTFinalityVerified:false,mainnetAuthorized:false});
}
