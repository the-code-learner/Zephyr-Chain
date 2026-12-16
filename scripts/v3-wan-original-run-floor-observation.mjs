// Manual original-run observation mode only. No automatic peer creation.
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {readPublicLabFile} from './v3-wan-original-run-material-review.mjs';
import {createOriginalWANReviewTransport} from '../ci/cloudflare/zephyr-v3-wan-floor-review-https.mjs';
import {awaitOriginalWANReview} from '../ci/cloudflare/zephyr-v3-wan-floor-review-poll.mjs';
import {createOriginalWANMutationTransport} from '../ci/cloudflare/zephyr-v3-wan-floor-mutation-https.mjs';
import {proposeOriginalWANMaterial} from '../ci/cloudflare/zephyr-v3-wan-floor-runner-contract.mjs';
import {runReviewedFloorObservation} from '../ci/cloudflare/zephyr-v3-wan-floor-observation-lifecycle.mjs';

const signaler=new AbortController();
process.once('SIGINT',()=>signaler.abort());
process.once('SIGTERM',()=>signaler.abort());
try{
 if(process.argv.length!==3||process.argv[2]!==join(process.env.RUNNER_TEMP,'zephyr-wan-valid-review','public'))throw Error('SCOPE');
 const dir=process.argv[2];
 const canonical=(name,max)=>{
  const raw=readPublicLabFile(dir,name,max),value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  if(raw.toString()!==JSON.stringify(value)&&raw.toString()!==JSON.stringify(value)+'\n')throw Error('PUBLIC_INPUT');
  return value;
 };
 const context=canonical('context.json',512),material=canonical('material.json',150000);
 const candidate=await proposeOriginalWANMaterial(context,material);
 if(JSON.stringify(candidate)!==JSON.stringify(canonical('candidate.json',2048)))throw Error('CANDIDATE');
 const checkoutSHA=execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim();
 const request=createOriginalWANReviewTransport({context,checkoutSHA});
 const transport=createOriginalWANMutationTransport({context,checkoutSHA,
  diagnostic:reason=>console.log('WAN_FLOOR_LAUNCH_FAILURE_REASON '+reason)});
 const result=await runReviewedFloorObservation({context,material,transport,signal:signaler.signal,
  review:(c,m)=>awaitOriginalWANReview(c,m,{request:async(body,timeout)=>{
    if(signaler.signal.aborted)throw Error('CANCELLED');
    const r=await request(body,timeout);
    if(r.status===409&&r.packet?.state==='WAN_REVIEW_NOT_CONFIRMED')console.log('WAN_FLOOR_OBSERVATION_REVIEW_PENDING');
    return r;
  }}),
  hold:(ms,signal)=>delay(ms,undefined,{signal}),event:x=>console.log(x)});
 if(result.appDeletedVerified!==true||result.exactPeerAbsent!==true||result.guestIdentityVerified!==false||
    result.actualTunnelVerified!==false||result.mainnetAuthorized!==false)throw Error('RECEIPT');
 console.log('ZEPHYR_V3_WAN_FLOOR_LAUNCH_OBSERVATION_WINDOW_CLEANED; NO PEER OR MAINNET');
}catch(e){
 console.error(e?.message==='WAN_FLOOR_CLEANUP_UNVERIFIED_P0'?'P0: floor cleanup unverified; operator incident review required':'NO-GO: floor observation incomplete or refused');
 process.exitCode=1;
}
