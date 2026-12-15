// Original-run valid LAB material publication and review-only polling.
// No provider route. Public artifact files are explicitly allowlisted.
import {randomBytes} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,lstatSync,readdirSync} from 'node:fs';
import {join} from 'node:path';
import {createOriginalWANReviewTransport} from '../ci/cloudflare/zephyr-v3-wan-floor-review-https.mjs';
import {awaitOriginalWANReview} from '../ci/cloudflare/zephyr-v3-wan-floor-review-poll.mjs';
import {proposeOriginalWANMaterial} from '../ci/cloudflare/zephyr-v3-wan-floor-runner-contract.mjs';

const refuse=()=>{throw Error('LAB_REVIEW_REFUSED');};
const names=['candidate.json','context.json','genesis.json','material.json','voter.pub'];
function read(dir,name,max){
  const p=join(dir,name),s=lstatSync(p);
  if(!s.isFile()||s.size<1||s.size>max||s.nlink!==1)refuse();
  const raw=readFileSync(p);
  if(raw.length!==s.size)refuse();
  return raw;
}
function json(raw){
  const v=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  if(raw.toString()!==JSON.stringify(v)&&raw.toString()!==JSON.stringify(v)+'\n')refuse();
  return v;
}
function original(context){
  const checkoutSHA=execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim();
  return createOriginalWANReviewTransport({context,checkoutSHA});
}
try{
  const [mode,pub,fixture,local]=process.argv.slice(2);
  if(!pub||!lstatSync(pub).isDirectory()||lstatSync(pub).mode%512!==448)refuse();
  if(mode==='publish'&&process.argv.length===6){
    if(readdirSync(pub).length!==0)refuse();
    const context={sourceSHA:process.env.GITHUB_SHA,runID:process.env.GITHUB_RUN_ID,
      runAttempt:process.env.GITHUB_RUN_ATTEMPT,nonce:randomBytes(16).toString('hex')};
    original(context); // original workflow and checkout guard before export
    const raw=read(local,'material.json',150000),material=json(raw);
    const voter=read(fixture,'voter.pub',1952);
    if(voter.length!==1952||!voter.equals(read(local,'voter.pub',1952)))refuse();
    if(!read(local,'client.pub',1952).equals(Buffer.from(material.clientPublicB64,'base64'))||
       !read(local,'initial.zar3',18000).equals(Buffer.from(material.initialB64,'base64'))||
       !read(fixture,'history.json',90000).equals(Buffer.from(material.historyB64,'base64')))refuse();
    const candidate=await proposeOriginalWANMaterial(context,material);
    const files={'candidate.json':JSON.stringify(candidate)+'\n','context.json':JSON.stringify(context)+'\n',
      'genesis.json':read(fixture,'genesis.json',16384),'material.json':raw,'voter.pub':voter};
    for(const n of names)writeFileSync(join(pub,n),files[n],{mode:0o600,flag:'wx'});
    console.log('WAN_VALID_LAB_REVIEW_CANDIDATE '+JSON.stringify(candidate));
  }else if(mode==='poll'&&process.argv.length===4){
    if(readdirSync(pub).sort().join(',')!==names.join(','))refuse();
    const context=json(read(pub,'context.json',512)),material=json(read(pub,'material.json',150000));
    const candidate=await proposeOriginalWANMaterial(context,material);
    if(JSON.stringify(candidate)!==JSON.stringify(json(read(pub,'candidate.json',2048))))refuse();
    const request=original(context);
    let pending=false;
    const r=await awaitOriginalWANReview(context,material,{request:async(body,timeout)=>{
      const p=await request(body,timeout);
      if(p.status===409&&p.packet?.state==='WAN_REVIEW_NOT_CONFIRMED'){
        pending=true;console.log('WAN_VALID_LAB_REVIEW_PENDING');
      }
      return p;
    }});
    if(!pending||r.reviewPinMatched!==true||r.launchAuthorized!==false||r.actualTunnelVerified!==false||r.mainnetAuthorized!==false)refuse();
    console.log('ZEPHYR_V3_WAN_VALID_LAB_MATERIAL_REVIEW_PASS; NO FLY PROVIDER ACCESS; NO MAINNET');
  }else refuse();
}catch{console.error('NO-GO: valid lab material review refused');process.exitCode=1;}
