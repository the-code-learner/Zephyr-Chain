// Offline operator-side material verification. No secret inputs, provider
// call, approval installation or network access. Independent public pins
// must be retained by the operator, not derived from the candidate.
import {readFileSync,openSync,fstatSync,closeSync,constants,mkdtempSync,writeFileSync,rmSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {proposeOriginalWANMaterial} from '../ci/cloudflare/zephyr-v3-wan-floor-runner-contract.mjs';

const refuse=()=>{throw Error('WAN_PUBLIC_MATERIAL_REVIEW_REFUSED');};
function read(path,max){
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const st=fstatSync(fd);
    if(!st.isFile()||st.size<1||st.size>max)refuse();
    const raw=readFileSync(fd);
    if(raw.length!==st.size||raw.length>max)refuse();
    return raw;
  }finally{closeSync(fd);}
}
function canonical(raw){
  const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  const encoded=Buffer.from(JSON.stringify(value));
  if(!raw.equals(encoded)&&!raw.equals(Buffer.concat([encoded,Buffer.from('\n')])))refuse();
  return value;
}
export async function reviewPublicWANMaterial({enroll,contextPath,materialPath,genesisPinPath,voterPublicPath,expectedDigest}){
  if(typeof expectedDigest!=='string'||! /^[a-f0-9]{64}$/.test(expectedDigest))refuse();
  const context=canonical(read(contextPath,512));
  const material=canonical(read(materialPath,150000));
  const candidate=await proposeOriginalWANMaterial(context,material);
  if(candidate.materialDigest!==expectedDigest)refuse();
  const pin=read(genesisPinPath,16384),voter=read(voterPublicPath,1952);
  if(voter.length!==1952||!statSync(enroll).isFile())refuse();
  const dir=mkdtempSync(join(tmpdir(),'zephyr-wan-public-review-'));
  try{
    const write=(name,raw)=>{const p=join(dir,name);writeFileSync(p,raw,{mode:0o600,flag:'wx'});return p;};
    const p=write('genesis-pin.json',pin),v=write('voter.pub',voter);
    const h=write('history.json',Buffer.from(material.historyB64,'base64'));
    const c=write('client.pub',Buffer.from(material.clientPublicB64,'base64'));
    const reconstructed=execFileSync(enroll,['-operation','prepare-wan-material','-genesis-pin',p,'-history',h,'-voter-public',v,'-wan-client-public',c],
      {timeout:15000,maxBuffer:160000,stdio:['ignore','pipe','ignore']});
    const exact=Buffer.from(JSON.stringify({initialB64:material.initialB64,historyB64:material.historyB64,clientPublicB64:material.clientPublicB64})+'\n');
    if(!reconstructed.equals(exact))refuse();
    return Object.freeze({...candidate,publicMaterialReconstructed:true,operatorApprovalInstalled:false,launchAuthorized:false});
  }finally{rmSync(dir,{recursive:true,force:true});}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  try{
    if(process.argv.length!==8)refuse();
    const [enroll,contextPath,materialPath,genesisPinPath,voterPublicPath,expectedDigest]=process.argv.slice(2);
    console.log(JSON.stringify(await reviewPublicWANMaterial({enroll,contextPath,materialPath,genesisPinPath,voterPublicPath,expectedDigest})));
  }catch{console.error('NO-GO: public WAN material review refused');process.exitCode=1;}
}
