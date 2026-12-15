import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {reviewPublicWANMaterial} from '../../scripts/v3-wan-review-public-material.mjs';
import {wanFloorMaterialDigest} from './zephyr-v3-wan-floor-machine-contract.mjs';

test('offline reviewer requires exact original digest and exact reconstructed public bytes',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'zephyr-review-test-'));
 try{
  const write=(n,v,mode=0o600)=>{const p=join(dir,n);writeFileSync(p,v,{mode});return p;};
  const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
  const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,5).toString('base64')};
  const raw=JSON.stringify(material)+'\n';
  // Test double for the reviewed public-only executable, not crypto proof.
  const enroll=write('enroll','#!/bin/sh\ncat '+JSON.stringify(join(dir,'expected.json'))+'\n',0o700);
  const expected=write('expected.json',raw);
  const input={enroll,contextPath:write('context.json',JSON.stringify(context)),materialPath:write('material.json',raw),
    genesisPinPath:write('pin.json','{}'),voterPublicPath:write('voter.pub',Buffer.alloc(1952,3)),expectedDigest:await wanFloorMaterialDigest(context,material)};
  const r=await reviewPublicWANMaterial(input);
  assert.equal(r.publicMaterialReconstructed,true);assert.equal(r.operatorApprovalInstalled,false);
  assert.equal(r.launchAuthorized,false);assert.equal(r.mainnetAuthorized,false);
  await assert.rejects(()=>reviewPublicWANMaterial({...input,expectedDigest:'f'.repeat(64)}));
  writeFileSync(expected,JSON.stringify({...material,initialB64:'Yg=='})+'\n');
  await assert.rejects(()=>reviewPublicWANMaterial(input));
  writeFileSync(expected,raw);writeFileSync(input.materialPath,raw.replace('"initialB64":','"initialB64":"Yg==","initialB64":'));
  await assert.rejects(()=>reviewPublicWANMaterial(input));
 }finally{rmSync(dir,{recursive:true,force:true});}
});
