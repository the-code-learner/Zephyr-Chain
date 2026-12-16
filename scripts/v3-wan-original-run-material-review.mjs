// Original-run valid LAB material publication and review-only polling.
// No provider route. Public artifact files are explicitly allowlisted.
import {randomBytes} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {openSync,fstatSync,readSync,closeSync,constants,writeFileSync,lstatSync,readdirSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {join} from 'node:path';
import {createOriginalWANReviewTransport} from '../ci/cloudflare/zephyr-v3-wan-floor-review-https.mjs';
import {awaitOriginalWANReview} from '../ci/cloudflare/zephyr-v3-wan-floor-review-poll.mjs';
import {proposeOriginalWANMaterial} from '../ci/cloudflare/zephyr-v3-wan-floor-runner-contract.mjs';

const refuse=()=>{throw Error('LAB_REVIEW_REFUSED');};
const names=['candidate.json','context.json','genesis.json','material.json','voter.pub'];
// Inspect and read the SAME descriptor, never re-open a checked path.
export function readPublicLabFile(dir,name,max){
  if(!['candidate.json','context.json','genesis.json','material.json','voter.pub','client.pub','initial.zar3','history.json'].includes(name)||
     !Number.isSafeInteger(max)||max<1||max>150000)refuse();
  const fd=openSync(join(dir,name),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const before=fstatSync(fd);
    if(!before.isFile()||before.size<1||before.size>max||before.nlink!==1||
       (before.mode&0o777)!==0o600||before.uid!==process.getuid())refuse();
    const raw=Buffer.alloc(before.size);
    let offset=0;
    while(offset<raw.length){
      const n=readSync(fd,raw,offset,raw.length-offset,null);
      if(n===0)refuse();
      offset+=n;
    }
    const extra=Buffer.alloc(1);
    if(readSync(fd,extra,0,1,null)!==0)refuse();
    const after=fstatSync(fd);
    if(after.size!==before.size||after.nlink!==1||after.mode!==before.mode||after.uid!==before.uid||
       after.mtimeMs!==before.mtimeMs||after.ctimeMs!==before.ctimeMs)refuse();
    return raw;
  }finally{closeSync(fd);}
}
const read=readPublicLabFile;
function json(raw){
  const v=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  if(raw.toString()!==JSON.stringify(v)&&raw.toString()!==JSON.stringify(v)+'\n')refuse();
  return v;
}
function original(context){
  const checkoutSHA=execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim();
  return createOriginalWANReviewTransport({context,checkoutSHA});
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)try{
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
