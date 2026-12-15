import {test} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {wanFloorMaterialDigest} from './zephyr-v3-wan-floor-machine-contract.mjs';
import {proposeOriginalWANMaterial,prepareOriginalWANLaunch,exactOriginalWANPeerRoute} from './zephyr-v3-wan-floor-runner-contract.mjs';
const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
const scope={SourceSHA:context.sourceSHA,RunID:context.runID,RunAttempt:context.runAttempt,Nonce:context.nonce,Address:'[fdaa:1:2::3]:19473'};
const key=Buffer.alloc(32,7).toString('base64'),gateway=Buffer.alloc(32,9).toString('base64');
const parameters={clientAssignedIPv6:'fdaa:1:2:0:0:0:0:4/120',allowedIPs:'fdaa:1:2::/48',
 gatewayWireGuardPublicKey:gateway,gatewayEndpoint:'example.gateway.6pn.dev:51820',independentPeerReadbackVerified:true};
const packet={state:'PEER_ACTIVE_CONFIRMED',protocol:'zephyr/v3/fly/source-only',source_only:true,
 fly_signer_authenticated:false,independent_operators_verified:false,direct_peer_hybrid_tls_verified:false,
 executed_bft_finality_verified:false,mainnet_authorized:false,parameters};
test('exact independent public launch material digest and original scope',async()=>{
 if(!globalThis.crypto)globalThis.crypto=webcrypto;
 const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,5).toString('base64')};
 const pin={sourceSHA:context.sourceSHA,materialDigest:await wanFloorMaterialDigest(context,material)};
 assert.deepEqual(await prepareOriginalWANLaunch(context,material,pin),{...context,material});
 for(const [c,m,p] of [[{...context,runAttempt:'2'},material,pin],[context,{...material,historyB64:'YQ=='},pin],
 [context,{...material,seed:'no'},pin],[context,material,{...pin,materialDigest:'0'.repeat(64)}],[context,material,{...pin,extra:true}]]){
  await assert.rejects(()=>prepareOriginalWANLaunch(c,m,p));
 }
});
test('original runner narrows exact provider scope to sole independently pinned IPv6 floor',()=>{
 const route=exactOriginalWANPeerRoute(context,scope,key,packet);
 assert.equal(route.allowedIPs,'fdaa:1:2::3/128');assert.equal(route.actualTunnelVerified,false);
 for(const s of [{...scope,RunAttempt:'2'},{...scope,Address:'[fdaa:1:3::3]:19473'},{...scope,Address:'[fdaa:1:2::4]:19473'},
  {...scope,Address:'[fdaa:1:2:::3]:19473'},{...scope,Address:'[fdaa:1:2::3]:443'},{...scope,extra:true}]){
  assert.throws(()=>exactOriginalWANPeerRoute(context,s,key,packet));
 }
 for(const p of [{...parameters,allowedIPs:'::/0'},{...parameters,clientAssignedIPv6:'fdaa:1:2:0:0:0:0:4/64'},
  {...parameters,gatewayWireGuardPublicKey:key},{...parameters,gatewayEndpoint:'evil.invalid:51820'},
  {...parameters,independentPeerReadbackVerified:false},{...parameters,extra:true}]){
  assert.throws(()=>exactOriginalWANPeerRoute(context,scope,key,{...packet,parameters:p}));
 }
 assert.throws(()=>exactOriginalWANPeerRoute(context,scope,key,{...packet,mainnet_authorized:true}));
 assert.throws(()=>exactOriginalWANPeerRoute(context,scope,key,{...packet,raw:'never accept'}));
});

test('candidate digest is not an independent authorization',async()=>{
 if(!globalThis.crypto)globalThis.crypto=webcrypto;
 const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,5).toString('base64')};
 const candidate=await proposeOriginalWANMaterial(context,material);
 assert.equal(candidate.materialDigest,await wanFloorMaterialDigest(context,material));
 assert.equal(candidate.independentReviewRequired,true);
 assert.equal(candidate.mainnetAuthorized,false);
 await assert.rejects(()=>prepareOriginalWANLaunch(context,material,candidate));
 assert.notEqual((await proposeOriginalWANMaterial({...context,runAttempt:'2'},material)).materialDigest,candidate.materialDigest);
 await assert.rejects(()=>proposeOriginalWANMaterial(context,{...material,seed:'never'}));
});
