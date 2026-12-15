// Live review-only synthetic control. Deliberately invalid genesis material;
// no key generation, provider route, launch call or launch-body publication.
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {createOriginalWANReviewTransport} from '../ci/cloudflare/zephyr-v3-wan-floor-review-https.mjs';
import {awaitOriginalWANReview} from '../ci/cloudflare/zephyr-v3-wan-floor-review-poll.mjs';
import {proposeOriginalWANMaterial} from '../ci/cloudflare/zephyr-v3-wan-floor-runner-contract.mjs';

try{
  if(process.argv.length!==2)throw Error('PROBE_ARGUMENTS');
  const sourceSHA=process.env.GITHUB_SHA,runID=process.env.GITHUB_RUN_ID,runAttempt=process.env.GITHUB_RUN_ATTEMPT;
  // Public synthetic-only deterministic nonce permits independent
  // reproduction from the Actions run metadata while the job is alive.
  // Actual enrollment MUST use fresh random nonce and valid pinned genesis.
  const nonce=createHash('sha256').update('zephyr/v3/review-probe/1:'+sourceSHA+':'+runID+':'+runAttempt).digest('hex').slice(0,32);
  const context={sourceSHA,runID,runAttempt,nonce};
  const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,5).toString('base64')};
  const checkoutSHA=execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim();
  const request=createOriginalWANReviewTransport({context,checkoutSHA});
  const candidate=await proposeOriginalWANMaterial(context,material);
  console.log('WAN_SYNTHETIC_REVIEW_CANDIDATE '+JSON.stringify(candidate));
  let pending=false;
  const result=await awaitOriginalWANReview(context,material,{request:async(body,timeout)=>{
    const r=await request(body,timeout);
    if(r.status===409&&r.packet?.state==='WAN_REVIEW_NOT_CONFIRMED'){
      pending=true;
      console.log('WAN_SYNTHETIC_REVIEW_PENDING');
    }
    return r;
  }});
  if(!pending||result.reviewPinMatched!==true||result.launchAuthorized!==false||result.mainnetAuthorized!==false||result.actualTunnelVerified!==false)
    throw Error('PROBE_TRANSITION_NOT_PROVEN');
  console.log('ZEPHYR_V3_WAN_SYNTHETIC_REVIEW_PENDING_TO_MATCHED_PASS; NO FLY PROVIDER ACCESS; NO MAINNET');
}catch{
  console.error('NO-GO: synthetic original-run live review not verified');
  process.exitCode=1;
}
