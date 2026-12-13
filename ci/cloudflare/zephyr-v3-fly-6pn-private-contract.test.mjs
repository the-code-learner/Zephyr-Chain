import {test} from 'node:test';
import assert from 'node:assert/strict';
import {
  exactPrivate6PNPlan,exactPrivateAppCreateBody,
  verifyExactPrivate6PNInventory,exactPrivatePeerMutationSpec,
  verifyPrivatePeerReceipt,exactPrivatePeerClientWireGuardParameters,
  verifyIndependentPrivate6PNPeerInventory,verifyIndependentPrivate6PNTeardown,
  exactPrivatePeerRemovalSpec,verifyPrivatePeerRemovalReceipt,
  verifyIndependentPrivate6PNPeerRevocation,
  FIXED_6PN_PEER_MUTATION,FIXED_6PN_PEER_REMOVE_MUTATION
} from './zephyr-v3-fly-6pn-private-contract.mjs';

import {appName as deployedFlyAppName,exactRunPrivateNetwork as deployedFlyNetwork} from './zephyr-v3-fly-controller.mjs';

const original={sourceSHA:'a'.repeat(40),runID:'987654321',runAttempt:'1',nonce:'f'.repeat(32)};
const plan=()=>exactPrivate6PNPlan(original);
const input=()=>exactPrivateAppCreateBody(plan());
const publicKey=()=>btoa(String.fromCharCode(...Uint8Array.from({length:32},(_,i)=>i+1)));
const unrelated={name:'cortex-production',network:'default',id:'unrelated'};
const before=()=>({total_apps:1,apps:[unrelated]});
const after=()=>({total_apps:2,apps:[unrelated,{name:plan().appName,network:plan().network}]});
const noGo=fn=>assert.throws(fn,/V3_6PN_NO_GO_/);

test('derived app, peer, and custom 6PN names are exact source/run/nonce pinned and unrelated to default network',()=>{
  const p=plan(),a=input();
  const controllerRun={sha:original.sourceSHA,run:original.runID,attempt:original.runAttempt};
  assert.equal(p.appName,deployedFlyAppName(controllerRun,original.nonce));
  assert.equal(p.network,deployedFlyNetwork(controllerRun,original.nonce));
  assert.equal(p.peerName,'zephyr-v3-wg-'+p.network.slice('zephyr-v3-6pn-'.length));
  assert.equal(p.appName,'zephyr-v3-fly-987654321-ffffffff');
  assert.equal(p.network,'zephyr-v3-6pn-aaaaaaaaaaaa-987654321-1-ffffffffffffffff');
  assert.equal(p.peerName,'zephyr-v3-wg-aaaaaaaaaaaa-987654321-1-ffffffffffffffff');
  assert.deepEqual(a,{name:p.appName,org_slug:'personal',network:p.network});
  assert.deepEqual(Object.keys(a).sort(),['name','network','org_slug']);
  assert.equal(Object.hasOwn(a,'app_name'),false);
  assert.equal(a.name,p.appName);
  assert.notEqual(a.network,'default');
  assert.equal(a.network==='default',false);
  assert.equal(p.mainnetAuthorized,false);
  assert.equal(p.sourceOnly,true);
  assert.equal(Object.isFrozen(p),true);
  assert.equal(Object.isFrozen(a),true);
  assert.equal(a.network.includes('cortex'),false);
});
test('Fly app name matches original live D1 controller; source revision and attempt still scope 6PN network+peer',()=>{
  const base=plan();
  const cases=[
    {...original,sourceSHA:'b'+original.sourceSHA.slice(1)},
    {...original,runID:'987654322'},
    {...original,runAttempt:'2'},
    {...original,nonce:'e'+original.nonce.slice(1)}
  ];
  for(const changed of cases){
    const next=exactPrivate6PNPlan(changed);
    // The deployed controller's historical app name is intentionally
    // independent of source SHA/attempt for backwards-compatible cleanup.
    if(next.runID!==base.runID||next.nonce.slice(0,8)!==base.nonce.slice(0,8))
      assert.notEqual(next.appName,base.appName);
    else assert.equal(next.appName,base.appName);
    assert.notEqual(next.network,base.network);
    assert.notEqual(next.peerName,base.peerName);
    assert.ok(next.appName.length<=63);
    assert.ok(next.network.length<=63);
    assert.ok(next.peerName.length<=63);
  }
  const max=exactPrivate6PNPlan({sourceSHA:'b'.repeat(40),
    runID:'9'.repeat(18),runAttempt:'8'.repeat(18),nonce:'e'.repeat(32)});
  for(const name of [max.appName,max.network,max.peerName])assert.ok(name.length<=63);
});
test('reject invalid, extra, missing or forged source/run/attempt/nonce before provider contact',()=>{
  const invalid=[
    {},null,[],{...original,extra:'v2'},{...original,mode:'direct'},
    {...original,sourceSHA:'0'.repeat(39)},
    {...original,sourceSHA:'g'.repeat(40)},
    {...original,nonce:'0'.repeat(31)},
    {...original,nonce:'Z'.repeat(32)},
    {...original,runID:'0'},
    {...original,runID:'1234567890123456789'},
    {...original,runID:'10; rm -rf /'},
    {...original,runAttempt:'0'},
    {...original,runAttempt:'x'}
  ];
  for(const sample of invalid)noGo(()=>exactPrivate6PNPlan(sample));
  const mutated=[
    {...plan(),network:'default'},
    {...plan(),network:'cortex-production'},
    {...plan(),orgSlug:'cortex'},
    {...plan(),appName:'cortex-production'},
    {...plan(),peerName:'cortex-wg'},
    {...plan(),runID:'999'},
    {...plan(),nonce:'0'.repeat(32)},
    {...plan(),sourceOnly:false},
    {...plan(),mainnetAuthorized:true},
    {...plan(),extra:'source'}
  ];
  for(const fake of mutated)noGo(()=>exactPrivateAppCreateBody(fake));
});
test('provider inventory must be complete, no pre-existing run network, and exact single postcreate member',()=>{
  assert.deepEqual(verifyExactPrivate6PNInventory(plan(),before(),'before-create'),{
    phase:'before-create',network_members:0,exact_owned_app_count:0,
    default_network_used:false,mainnetAuthorized:false
  });
  assert.deepEqual(verifyExactPrivate6PNInventory(plan(),after(),'after-create'),{
    phase:'after-create',network_members:1,exact_owned_app_count:1,
    default_network_used:false,mainnetAuthorized:false
  });
});
test('refuse incomplete, empty, paginated, collision or tampered provider app list',()=>{
  const bad=[
    {},null,[],{total_apps:2,apps:[unrelated]},
    {total_apps:202,apps:[unrelated]},
    {total_apps:-1,apps:[]},
    {total_apps:1.5,apps:[unrelated]},
    {total_apps:1,apps:[null]},
    {total_apps:2,apps:[unrelated,unrelated]},
    {total_apps:2,apps:[unrelated,{name:plan().appName}]},
    {total_apps:2,apps:[unrelated,{name:plan().appName,network:'default'}]},
    {total_apps:2,apps:[unrelated,{name:'unrelated',network:plan().network}]},
    {total_apps:2,apps:[{name:'cortex-production'},{name:plan().appName,network:plan().network}]},
    {total_apps:2,apps:[{name:'cortex-production',network:null},{name:plan().appName,network:plan().network}]},
    {total_apps:2,apps:[{name:'cortex-production',network:''},{name:plan().appName,network:plan().network}]},
    {total_apps:2,apps:[{name:'cortex-production',network:'bad/network'},{name:plan().appName,network:plan().network}]}
  ];
  for(const cfg of bad)noGo(()=>verifyExactPrivate6PNInventory(plan(),cfg,'after-create'));
  noGo(()=>verifyExactPrivate6PNInventory(plan(),after(),'before-create'));
  noGo(()=>verifyExactPrivate6PNInventory(plan(),before(),'after-create'));
  noGo(()=>verifyExactPrivate6PNInventory(plan(),before(),'production'));
  noGo(()=>verifyExactPrivate6PNInventory({...plan(),network:'default'},before(),'before-create'));
});
test('foreign CORTEX member in the exact custom network causes fail closed, not a network join',()=>{
  const p=plan();
  const foreign={total_apps:2,apps:[
    {name:'cortex-production',network:p.network},
    {name:p.appName,network:p.network}
  ]};
  noGo(()=>verifyExactPrivate6PNInventory(p,foreign,'after-create'));
  const inherited={total_apps:1,apps:[{name:'not-zephyr',network:p.network}]};
  noGo(()=>verifyExactPrivate6PNInventory(p,inherited,'before-create'));
});
test('GraphQL peer creation is a private CONSTRUCTION-ONLY exact network/name/key spec, never a generic query',()=>{
  const pub=publicKey();
  const spec=exactPrivatePeerMutationSpec(plan(),'Organization_xyz4',pub);
  assert.equal(spec.query,FIXED_6PN_PEER_MUTATION);
  assert.deepEqual(spec.variables.input,{
    organizationId:'Organization_xyz4',
    name:plan().peerName,network:plan().network,pubkey:pub,region:'iad',ephemeral:true
  });
  assert.equal(spec.sourceOnly,true);
  assert.equal(spec.mainnetAuthorized,false);
  assert.equal(Object.isFrozen(spec.variables.input),true);
  assert.equal(JSON.stringify(spec).includes('private-key'),false);
});
test('refuse numeric/missing org IDs and malformed or all-zero WireGuard public keys',()=>{
  const pub=publicKey();
  for(const org of [null,undefined,1234,'1234','','x','Organization with spaces',
    'cortex@another.invalid','org:123','personal','default','cortex','a'.repeat(257)])
    noGo(()=>exactPrivatePeerMutationSpec(plan(),org,pub));
  const badKeys=[
    '',null,undefined,1234,'AAAA','A'.repeat(44),
    Buffer.alloc(32).toString('base64'),
    Buffer.alloc(31,1).toString('base64'),
    Buffer.alloc(33,1).toString('base64'),
    Buffer.alloc(32,1).toString('base64').replace(/=/g,''),
    Buffer.alloc(32,1).toString('base64')+'\n'
  ];
  for(const key of badKeys)
    noGo(()=>exactPrivatePeerMutationSpec(plan(),'Organization_xyz4',key));
  noGo(()=>exactPrivatePeerMutationSpec({...plan(),network:'default'},'Organization_xyz4',pub));
});
test('Fly addWireGuardPeer response.pubkey is the GATEWAY key, never the original GH client key',()=>{
  const ghClient=publicKey();
  const flyGateway=Buffer.alloc(32,9).toString('base64');
  const packet={data:{addWireGuardPeer:{
    network:plan().network,pubkey:flyGateway,
    peerip:'fdaa:6:7985:a7b:ce2:0:a:402',
    endpointip:'iad1.gateway.6pn.dev'
  }}};
  const receipt=verifyPrivatePeerReceipt(plan(),ghClient,packet);
  assert.deepEqual(receipt,{
    exactCustomNetworkVerified:true,
    originalGHWireGuardPublicKeyInputValidated:true,
    gatewayWireGuardPublicKeyShapeVerified:true,
    gatewayPublicKeyDistinctFromGHClient:true,
    originEndpointDNSObserved:true,privateIPv6Observed:true,
    peerReadbackVerified:false,
    peerRevokedVerified:false,actualTunnelVerified:false,
    directTLSVerified:false,mainnetAuthorized:false
  });
  assert.equal(Object.isFrozen(receipt),true);
  assert.equal(JSON.stringify(receipt).includes(ghClient),false);
  assert.equal(JSON.stringify(receipt).includes(flyGateway),false);
  assert.equal(JSON.stringify(receipt).includes('iad1'),false);
  assert.equal(JSON.stringify(receipt).includes('fdaa'),false);
  const localGH=exactPrivatePeerClientWireGuardParameters(plan(),ghClient,packet);
  assert.deepEqual(localGH,{
    clientAssignedIPv6:'fdaa:6:7985:a7b:ce2:0:a:402/120',
    gatewayWireGuardPublicKey:flyGateway,
    gatewayEndpoint:'iad1.gateway.6pn.dev:51820',
    allowedIPs:'fdaa:6:7985::/48',
    originalGHClientPublicKeyInputValidated:true,
    serverKeyFromMutationReceiptOnly:true,
    independentPeerReadbackVerified:false,
    sourceOnly:true,mainnetAuthorized:false
  });
  assert.equal(Object.isFrozen(localGH),true);
  assert.equal(JSON.stringify(localGH).includes(ghClient),false);
  assert.equal(JSON.stringify(localGH).includes('PrivateKey'),false);
  assert.equal(JSON.stringify(localGH).includes('0.0.0.0/0'),false);
  assert.equal(JSON.stringify(localGH).includes('::/0'),false);
  assert.notEqual(localGH.gatewayWireGuardPublicKey,ghClient);
  // A real Fly provider must return its *gateway* key. A reply
  // echoing the original client's key is a fatal protocol-role error.
  for(const bad of [
    {...packet,errors:[]},
    {...packet,errors:[{message:'private'}]},
    {...packet,extensions:{node:'raw secret'}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,network:'default'}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,pubkey:ghClient}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,pubkey:Buffer.alloc(32).toString('base64')}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,pubkey:'A'.repeat(44)}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,pubkey:Buffer.alloc(31,2).toString('base64')}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,peerip:'2600::bad'}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,peerip:'fdaa:::'}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,peerip:'fdaa:deadbeef'}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,peerip:'fdaa:1:2:3:4:5:6:7:8'}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,endpointip:'evil.example.com'}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,endpointip:'cortex.gateway.6pn.dev.evil.invalid'}}},
    {data:{addWireGuardPeer:{...packet.data.addWireGuardPeer,privateKey:'untrusted extra'}}},
    {data:{addWireGuardPeer:null}},
    {errors:[{message:'private'}]},
    null,[],{},'unsafe'
  ]) {
    noGo(()=>verifyPrivatePeerReceipt(plan(),ghClient,bad));
    noGo(()=>exactPrivatePeerClientWireGuardParameters(plan(),ghClient,bad));
  }
  noGo(()=>verifyPrivatePeerReceipt({...plan(),network:'default'},ghClient,packet));
  noGo(()=>verifyPrivatePeerReceipt(plan(),flyGateway,packet));
  noGo(()=>verifyPrivatePeerReceipt(plan(),'not-a-key',packet));
  const compressed={data:{addWireGuardPeer:{
    ...packet.data.addWireGuardPeer,peerip:'fdaa:6:7985::402'
  }}};
  const normalized=exactPrivatePeerClientWireGuardParameters(plan(),ghClient,compressed);
  assert.equal(normalized.allowedIPs,localGH.allowedIPs);
  assert.equal(normalized.clientAssignedIPv6,'fdaa:6:7985:0:0:0:0:402/120');
});
test('both original app 404 and complete peer-name + public-key absence proof required to finish cleanup',()=>{
  const p=plan(),originalKey=publicKey();
  const otherKey=Buffer.alloc(32,2).toString('base64');
  const unrelated={name:'other-service',network:'default',pubkey:otherKey};
  const proof={app_http_status:404,peers_http_status:200,
    next_cursor:null,total_peers:1,peers:[unrelated]};
  const done=verifyIndependentPrivate6PNTeardown(p,originalKey,proof);
  assert.deepEqual(done,{exactAppAbsentHTTP404:true,
    originalPeerAbsentInCompleteList:true,networkNameMayPersist:true,
    mainnetAuthorized:false});
  assert.equal(Object.isFrozen(done),true);
  const bad=[
    {...proof,app_http_status:202},
    {...proof,app_http_status:null},
    {...proof,peers_http_status:503},
    {...proof,next_cursor:'page-2'},
    {...proof,next_cursor:undefined},
    {...proof,peers:[{...unrelated,pubkey:Buffer.alloc(32).toString('base64')}]},
    {...proof,peers:[{...unrelated,extra:'unknown'}]},
    {...proof,peers:[{name:'bad\\nname',pubkey:otherKey}]},
    {...proof,peers:[{name:'',pubkey:otherKey}]},
    {...proof,peers:[unrelated,{name:'another-name',pubkey:otherKey}],total_peers:2},
    {...proof,total_peers:2},
    {...proof,peers:[{name:p.peerName,network:'default',pubkey:otherKey}]},
    {...proof,peers:[{...unrelated,network:p.network}]},
    // A provider rename of the original key is NOT revocation.
    {...proof,peers:[{name:'renamed-peer',network:'default',pubkey:originalKey}]},
    {...proof,peers:[{name:'other-service'}]},
    {...proof,peers:[unrelated,{name:p.peerName,network:'default',pubkey:otherKey}],total_peers:2},
    {...proof,peers:[unrelated,{name:'renamed-peer',network:'default',pubkey:originalKey}],total_peers:2},
    {...proof,peers:[unrelated,unrelated],total_peers:2},
    {...proof,peers:[{}]},
    {...proof,extra:'unverified'},
    {...proof,total_peers:1000},
    {app_http_status:404},null
  ];
  for(const b of bad)noGo(()=>verifyIndependentPrivate6PNTeardown(p,originalKey,b));
  noGo(()=>verifyIndependentPrivate6PNTeardown(p,'all-zero',proof));
});

test('independent complete peer inventory must pin original name, network and GH WireGuard key',()=>{
  const p=plan(),key=publicKey();
  const proof={peers_http_status:200,total_peers:2,next_cursor:null,peers:[
    {name:'other-service',network:'default',pubkey:Buffer.alloc(32,2).toString('base64')},
    {name:p.peerName,network:p.network,pubkey:key}
  ]};
  const verified=verifyIndependentPrivate6PNPeerInventory(p,key,proof);
  assert.deepEqual(verified,{
    exactNamedPeerInCompleteInventory:true,
    solePeerInExactCustomNetwork:true,
    originalGHWireGuardPublicKeyMatches:true,
    providerReadbackAuthenticated:false,
    actualTunnelVerified:false,executedBFTFinalityVerified:false,
    mainnetAuthorized:false
  });
  assert.equal(Object.isFrozen(verified),true);
  assert.equal(JSON.stringify(verified).includes(p.network),false);
  assert.equal(JSON.stringify(verified).includes(key),false);
});
test('independent peer readback refuses pagination, collisions, renamed keys and foreign 6PN members',()=>{
  const p=plan(),key=publicKey(),otherKey=Buffer.alloc(32,2).toString('base64');
  const normal={peers_http_status:200,total_peers:2,next_cursor:null,peers:[
    {name:'other-service',network:'default',pubkey:otherKey},
    {name:p.peerName,network:p.network,pubkey:key}
  ]};
  const replacePeer=(index,changes)=>{
    const clone=structuredClone(normal);
    clone.peers[index]={...clone.peers[index],...changes};
    return clone;
  };
  const bad=[
    null,{},[],normal.peers,{...normal,extra:'cursor-hidden'},
    {...normal,peers_http_status:206},
    {...normal,next_cursor:'page-2'},
    {...normal,next_cursor:undefined},
    {...normal,total_peers:1},
    {...normal,total_peers:201},
    {...normal,peers:normal.peers.slice(0,1),total_peers:1},
    {...normal,peers:[],total_peers:0},
    replacePeer(0,{network:p.network}),
    replacePeer(0,{name:p.peerName}),
    replacePeer(0,{pubkey:key}),
    replacePeer(1,{name:'renamed-original'}),
    replacePeer(1,{network:'default'}),
    replacePeer(1,{pubkey:otherKey}),
    replacePeer(1,{pubkey:Buffer.alloc(32).toString('base64')}),
    replacePeer(1,{pubkey:'not-a-wireguard-key'}),
    replacePeer(0,{name:'other-service',network:null}),
    replacePeer(0,{name:'bad\\nname'}),
    replacePeer(0,{extra:'unverified'}),
    {...normal,peers:[normal.peers[1],normal.peers[1]]}
  ];
  for(const sample of bad)noGo(()=>verifyIndependentPrivate6PNPeerInventory(p,key,sample));
  noGo(()=>verifyIndependentPrivate6PNPeerInventory({...p,network:'default'},key,normal));
  noGo(()=>verifyIndependentPrivate6PNPeerInventory(p,'invalid',normal));
});
test('a successful addWireGuardPeer mutation receipt cannot masquerade as an independent provider inventory',()=>{
  const key=publicKey(),p=plan();
  const receipt=verifyPrivatePeerReceipt(p,key,{data:{addWireGuardPeer:{
    // This is the PROVIDER's gateway key, never the input GH client key.
    network:p.network,pubkey:Buffer.alloc(32,9).toString('base64'),
    peerip:'fdaa:6:7985:a7b:ce2:0:a:402',
    endpointip:'iad1.gateway.6pn.dev'
  }}});
  assert.equal(receipt.peerRevokedVerified,false);
  noGo(()=>verifyIndependentPrivate6PNPeerInventory(p,key,receipt));
});


test('GraphQL WireGuard remove is FIXED exact original-run name and GraphQL global org ID, not arbitrary name/pubkey/network',()=>{
  const p=plan(),spec=exactPrivatePeerRemovalSpec(p,'Organization_xyz4');
  assert.equal(spec.query,FIXED_6PN_PEER_REMOVE_MUTATION);
  assert.deepEqual(spec.variables.input,{
    organizationId:'Organization_xyz4',name:p.peerName
  });
  assert.equal(spec.sourceOnly,true);
  assert.equal(spec.mainnetAuthorized,false);
  assert.equal(Object.keys(spec.variables.input).sort().join(','),'name,organizationId');
  assert.equal(Object.isFrozen(spec.variables.input),true);
  assert.equal(Object.isFrozen(spec.variables),true);
  assert.equal(Object.isFrozen(spec),true);
  for(const org of [null,undefined,1234,'1234','personal','default','cortex',
    'cortex@another.invalid','org:123','', 'A'.repeat(257)])
    noGo(()=>exactPrivatePeerRemovalSpec(p,org));
  for(const changes of [{peerName:'cortex-existing'}, {network:'default'},
    {sourceSHA:'b'.repeat(40)},{runAttempt:'2'},{orgSlug:'cortex'}]){
    noGo(()=>exactPrivatePeerRemovalSpec({...p,...changes},'Organization_xyz4'));
  }
  assert.equal(JSON.stringify(spec).includes('private-key'),false);
});
test('removeWireGuardPeer mutation receipt is org+schema bound, but NEVER sufficient for peer deletion or mainnet',()=>{
  const p=plan(),orgID='Organization_xyz4';
  const packet={data:{removeWireGuardPeer:{organization:{id:orgID,slug:'personal'}}}};
  const receipt=verifyPrivatePeerRemovalReceipt(p,orgID,packet);
  assert.deepEqual(receipt,{
    originalRunRemovalReceiptShapeVerified:true,
    peerAbsentInIndependentInventoryVerified:false,
    originalGHPrivateKeyStillRunnerLocalUnproven:true,
    actualTunnelVerified:false,mainnetAuthorized:false
  });
  assert.equal(Object.isFrozen(receipt),true);
  assert.equal(JSON.stringify(receipt).includes(orgID),false);
  assert.equal(JSON.stringify(receipt).includes(p.peerName),false);
  for(const bad of [
    null,{},[],packet.data,
    {errors:[{message:'not-allowed'}],...packet},
    {errors:[],...packet},
    {data:{removeWireGuardPeer:null}},
    {data:{removeWireGuardPeer:{organization:{id:'another',slug:'personal'}}}},
    {data:{removeWireGuardPeer:{organization:{id:orgID,slug:'cortex'}}}},
    {data:{removeWireGuardPeer:{organization:{id:orgID}}}},
    {data:{removeWireGuardPeer:{organization:{id:orgID,slug:'personal',private_token:'do-not-leak'}}}},
    {data:{removeWireGuardPeer:{organization:packet.data.removeWireGuardPeer.organization,clientMutationId:'unexpected'}}},
    {...packet,extensions:{secret:'do-not-leak'}}
  ])noGo(()=>verifyPrivatePeerRemovalReceipt(p,orgID,bad));
  noGo(()=>verifyPrivatePeerRemovalReceipt({...p,peerName:'cortex-peer'},orgID,packet));
  noGo(()=>verifyPrivatePeerRemovalReceipt(p,'cortex',packet));
  // No response from the mutation can be repackaged as a complete readback.
  noGo(()=>verifyIndependentPrivate6PNPeerRevocation(p,publicKey(),receipt));
});
test('independent source-only WireGuard revocation requires COMPLETE provider network-aware inventory and original GH key absence',()=>{
  const p=plan(),key=publicKey(),otherKey=Buffer.alloc(32,2).toString('base64');
  const normal={peers_http_status:200,total_peers:1,next_cursor:null,
    peers:[{name:'unrelated-cortex',network:'default',pubkey:otherKey}]};
  const verified=verifyIndependentPrivate6PNPeerRevocation(p,key,normal);
  assert.deepEqual(verified,{
    originalRunPeerAbsentInCompleteProviderInventory:true,
    originalGHWireGuardPublicKeyAbsent:true,
    noOtherPeerInOriginalCustom6PN:true,
    providerReadbackAuthenticated:false,
    actualTunnelVerified:false,mainnetAuthorized:false
  });
  assert.equal(Object.isFrozen(verified),true);
  assert.equal(JSON.stringify(verified).includes(key),false);
  assert.equal(JSON.stringify(verified).includes(p.network),false);
  const tamper=(changes)=>({...normal,...changes});
  for(const bad of [
    null,{},[],normal.peers,{...normal,extra:'raw-provider'},
    tamper({peers_http_status:503}),tamper({next_cursor:'page2'}),
    tamper({next_cursor:undefined}),tamper({total_peers:0}),
    tamper({total_peers:201}),tamper({peers:[]}),
    tamper({peers:[{...normal.peers[0],name:p.peerName}]}),
    tamper({peers:[{...normal.peers[0],network:p.network}]}),
    tamper({peers:[{...normal.peers[0],pubkey:key}]}),
    tamper({peers:[{...normal.peers[0],network:'other',pubkey:Buffer.alloc(32).toString('base64')}]}),
    tamper({peers:[{name:'unrelated-cortex',pubkey:otherKey}]}),
    tamper({peers:[{...normal.peers[0],network:'default',extra:'do-not-leak'}]}),
    tamper({peers:[normal.peers[0],normal.peers[0]],total_peers:2}),
    tamper({peers:[{...normal.peers[0],name:'bad\nname'}]})
  ])noGo(()=>verifyIndependentPrivate6PNPeerRevocation(p,key,bad));
  noGo(()=>verifyIndependentPrivate6PNPeerRevocation(p,'bad',normal));
  noGo(()=>verifyIndependentPrivate6PNPeerRevocation({...p,network:'default'},key,normal));
});
