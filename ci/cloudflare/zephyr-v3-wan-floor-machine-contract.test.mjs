import {test} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {exactWanFloorMachinePayload,wanFloorMaterialDigest} from './zephyr-v3-wan-floor-machine-contract.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
const material={initialB64:Buffer.from('public fixture').toString('base64'),
 historyB64:Buffer.from('{}').toString('base64'),clientPublicB64:Buffer.alloc(1952,7).toString('base64')};
test('fixed private floor payload is bounded and pinned to reviewed public material and exact original run',async()=>{
 const review={sourceSHA:context.sourceSHA,materialDigest:await wanFloorMaterialDigest(context,material)};
 const p=await exactWanFloorMachinePayload(context,material,review);
 assert.equal(p.skip_service_registration,true);
 assert.deepEqual(p.config.services,[]);
 assert.equal(p.config.restart.policy,'no');
 assert.deepEqual(p.config.init.exec.slice(0,4),['/usr/bin/timeout','480','/bin/sh','-c']);
 assert.match(p.config.init.exec[4],/FLY_PRIVATE_IP/);
 assert.match(p.config.init.exec[4],/zephyr-v3-wan-floor-bootstrap\.sh/);
 assert.deepEqual(Object.keys(p.config.env).sort(),['ZEPHYR_WAN_CLIENT_PUBLIC_B64','ZEPHYR_WAN_HISTORY_B64','ZEPHYR_WAN_INITIAL_B64']);
 for(const m of [{...material,historyB64:'e30'}, {...material,voterSeed:'secret'},
  {...material,clientPublicB64:'YQ=='},{...material,initialB64:Buffer.alloc(20000).toString('base64')}])
  await assert.rejects(()=>exactWanFloorMachinePayload(context,m,review));
 await assert.rejects(()=>exactWanFloorMachinePayload({...context,runAttempt:'2'},material,review));
 await assert.rejects(()=>exactWanFloorMachinePayload(context,material,{...review,materialDigest:'0'.repeat(64)}));
});
