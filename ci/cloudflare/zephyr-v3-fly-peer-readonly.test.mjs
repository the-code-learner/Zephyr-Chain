import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {handle as controller,appName,exactRunPrivateNetwork} from './zephyr-v3-fly-controller.mjs';
import {handleZephyrV3FlyBroker} from './zephyr-v3-shared-fly-broker.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;

const repo='the-code-learner/Zephyr-Chain';
const sourceSHA='a'.repeat(40),nonce='f'.repeat(32);
const run='987654321',attempt='1';
const clientKey=Buffer.alloc(32,7).toString('base64');
const foreignKey=Buffer.alloc(32,8).toString('base64');
const network=exactRunPrivateNetwork({sha:sourceSHA,run,attempt},nonce);
const name=appName({run},nonce);
const originalPeer='zephyr-v3-wg-'+network.slice('zephyr-v3-6pn-'.length);
const keypair=generateKeyPairSync('rsa',{modulusLength:2048});
const pub={...keypair.publicKey.export({format:'jwk'}),kid:'peer-inspect-test',
  use:'sig',alg:'RS256'};
const ts=()=>Math.floor(Date.now()/1000);
const b64=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
function claims(override={}){return {
  iss:'https://token.actions.githubusercontent.com',
  aud:'zephyr-v3-fly-source-smoke-v1',
  repository:repo,repository_id:'1014484821',repository_owner_id:'142033899',
  repository_visibility:'public',runner_environment:'github-hosted',
  workflow_ref:repo+'/.github/workflows/v3-fly-machine-source.yml@refs/heads/main',
  ref:'refs/heads/main',event_name:'workflow_dispatch',
  sub:'repo:'+repo+':ref:refs/heads/main',
  sha:sourceSHA,run_id:run,run_attempt:attempt,
  iat:ts(),nbf:ts()-1,exp:ts()+600,...override
};}
function jwt(c=claims(),privateKey=keypair.privateKey){
  const payload=b64({alg:'RS256',kid:pub.kid})+'.'+b64(c);
  return payload+'.'+sign('RSA-SHA256',Buffer.from(payload),privateKey).toString('base64url');
}
const original=()=>({sourceSHA,runID:run,runAttempt:attempt,nonce});
const post=(route,body=original(),auth=jwt())=>new Request(
  'https://zephyr-v3-private.example/_zephyr/v3/fly/v1/'+route,{
    method:'POST',headers:{authorization:'Bearer '+auth,
      'content-type':'application/json'},body:JSON.stringify(body)
  });
const result=(x,status=200)=>new Response(JSON.stringify(x),{
  status,headers:{'content-type':'application/json'}
});
function db(){
  const records=new Map();
  return {
    records,
    prepare(sql){
      return {
        bind(...args){
          return {
            async first(){
              return records.get(args[0])||null;
            },
            async run(){
              if(sql.startsWith('INSERT INTO')){
                const [id,source_sha,run_id,attemptV,nonceV,app_name,
                  created_ms,deadline_ms]=args;
                if(records.has(id))throw Error('replay');
                records.set(id,{id,source_sha,run_id,attempt:attemptV,
                  nonce:nonceV,app_name,created_ms,deadline_ms,state:'CREATING_APP'});
                return {meta:{changes:1}};
              }
              if(sql.startsWith('UPDATE ')){
                const fields=sql.slice(sql.indexOf(' SET ')+5,
                  sql.indexOf(' WHERE ')).split(',')
                  .map(p=>p.trim().split('=')[0]);
                const id=args.at(-1),entry=records.get(id);
                if(!entry)return {meta:{changes:0}};
                fields.forEach((f,i)=>entry[f]=args[i]);
                return {meta:{changes:1}};
              }
              throw Error('unapproved SQL in dedicated V3 mock');
            }
          };
        }
      };
    }
  };
}

function rig(){
  const calls=[];
  let appCreated=false,peers=[],orgID='Organization_ZephyrPrivateNonNumericTest';
  const fetcher=async(url,opt)=>{
    if(url==='https://token.actions.githubusercontent.com/.well-known/jwks')
      return result({keys:[pub]});
    const body=opt.body?JSON.parse(opt.body):null;
    calls.push({url,method:opt.method,body});
    if(url==='https://api.fly.io/graphql'){
      assert.equal(opt.method,'POST');
      if(body.query==='query { organization(slug: "personal") { id slug paidPlan } }')
        return result({data:{organization:{id:orgID,slug:'personal',paidPlan:false}}});
      assert.equal(body.query,
        'query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }');
      return result({data:{organization:{id:orgID,slug:'personal',
        wireGuardPeers:{totalCount:peers.length,nodes:peers}}}});
    }
    if(url==='https://api.machines.dev/v1/apps?org_slug=personal'){
      assert.equal(opt.method,'GET');
      const apps=[{name:'unrelated-cortex',network:'default'}];
      if(appCreated)apps.push({name,network});
      return result({total_apps:apps.length,apps});
    }
    if(url==='https://api.machines.dev/v1/apps'&&opt.method==='POST'){
      assert.deepEqual(body,{name,org_slug:'personal',network});
      appCreated=true;return result({},201);
    }
    if(url==='https://api.machines.dev/v1/apps/'+name&&opt.method==='GET'){
      return result({name,network,organization:{slug:'personal'},secret:'must-not-cross-broker'});
    }
    if(url==='https://api.machines.dev/v1/apps/'+name+'/machines'&&opt.method==='POST')
      return result({id:'abcdef01234567'},201);
    throw Error('Unexpected provider request: '+url+' '+opt.method);
  };
  const shared={FLY_READONLY_TOKEN:'FlyV1 fm2_'+'k'.repeat(70)};
  const env={FLY_V3_DB:db(),FLY_SHARED_INTERNAL:{
    fetch:r=>handleZephyrV3FlyBroker(r,shared,{fetcher})
  }};
  return {calls,env,fetcher,run:r=>controller(r,env,{fetcher}),
    setPeers:v=>{peers=v;},setOrgID:v=>{orgID=v;},
    rawBroker:(action,body,auth=jwt())=>
      handleZephyrV3FlyBroker(post(action,body,auth),shared,{fetcher})
  };
}
const saved=()=>({name:originalPeer,network,pubkey:clientKey});
const clientRequest=(phase,key=clientKey)=>({...original(),phase,client_pubkey:key});
const cleanOutput=o=>{
  const raw=JSON.stringify(o);
  for(const secret of [clientKey,foreignKey,originalPeer,network,
    'unrelated-cortex','Organization_ZephyrPrivateNonNumericTest',
    'FLY_READONLY_TOKEN','FlyV1 fm2_','wireGuardPeers','secret'])
    assert.equal(raw.includes(secret),false,'private provider material must not escape');
  assert.equal(o.mainnet_authorized,false);
  assert.equal(o.executed_bft_finality_verified,false);
  if(Object.hasOwn(o,'actual_wireguard_udp_handshake_verified'))
    assert.equal(o.actual_wireguard_udp_handshake_verified,false);
};
async function admit(rigV){
  const r=await rigV.run(post('start'));
  assert.equal(r.status,200,JSON.stringify(await r.clone().json()));
  assert.equal((await r.json()).machine_created_verified,true);
  assert.equal(rigV.env.FLY_V3_DB.records.size,1);
  return rigV.env.FLY_V3_DB.records.values().next().value;
}

test('D1-running original manual GitHub identity can compare exact GH CLIENT key to complete provider peer inventory with ZERO writes',async()=>{
  const x=rig(),job=await admit(x);
  assert.equal(job.state,'RUNNING');
  const before=x.calls.length;
  const empty=await x.run(post('peer-readonly',clientRequest('before-add')));
  assert.equal(empty.status,200);
  let p=await empty.json();
  assert.equal(p.state,'ZEPHYR_V3_FLY_ORIGINAL_CLIENT_PEER_ABSENT_VERIFIED');
  assert.equal(p.original_run_client_peer_absent_verified,true);
  cleanOutput(p);
  assert.deepEqual(x.calls.slice(before).map(q=>q.method),['POST','GET','POST']);
  x.setPeers([saved(),{name:'unrelated-cortex-peer',network:'default',pubkey:foreignKey}]);
  const start=x.calls.length;
  const found=await x.run(post('peer-readonly',clientRequest('after-add')));
  assert.equal(found.status,200);
  p=await found.json();
  assert.equal(p.state,'ZEPHYR_V3_FLY_ORIGINAL_CLIENT_PEER_READBACK_VERIFIED');
  assert.equal(p.original_run_client_peer_readback_verified,true);
  assert.equal(p.original_gh_client_key_custody_verified,false);
  cleanOutput(p);
  assert.deepEqual(x.calls.slice(start).map(q=>q.method),['POST','GET','POST']);
  // Broker returns no GraphQL output, app name, peer key, Fly gateway key,
  // assigned Fly IPv6 or any other app/private network inventory.
  x.setPeers([{name:'unrelated-cortex-peer',network:'default',pubkey:foreignKey}]);
  const revoked=await x.run(post('peer-readonly',clientRequest('after-remove')));
  assert.equal(revoked.status,200);
  p=await revoked.json();
  assert.equal(p.original_run_client_peer_absent_verified,true);
  cleanOutput(p);
  assert.equal(job.state,'RUNNING','read-only peer workflow must not change D1');
});

test('fail-closed on missing, renamed, moved, replaced, duplicated and foreign 6PN peers',async()=>{
  const x=rig();await admit(x);
  const tampered=[
    [], // saved peer was not present
    [{...saved(),name:'renamed-client'}],
    [{...saved(),network:'default'}],
    [{...saved(),pubkey:foreignKey}],
    [saved(),{name:'foreign-cortex',network,pubkey:foreignKey}],
    [saved(),saved()],
    [{name:'other-cortex',network:'default',pubkey:clientKey}],
    [{...saved(),network:'other-network'}]
  ];
  for(const sample of tampered){
    x.setPeers(sample);
    const before=x.calls.length;
    const r=await x.run(post('peer-readonly',clientRequest('after-add')));
    assert.equal(r.status,503,JSON.stringify(sample));
    cleanOutput(await r.json());
    assert.deepEqual(x.calls.slice(before).map(q=>q.method),['POST','GET','POST']);
  }
  x.setPeers([saved()]);
  for(const phase of ['before-add','after-remove']){
    const r=await x.run(post('peer-readonly',clientRequest(phase)));
    assert.equal(r.status,503);
    cleanOutput(await r.json());
  }
  x.setPeers([{name:'cortex-existing',network:'default',pubkey:foreignKey}]);
  x.setOrgID('Organization_Different');
  const failed=await x.run(post('peer-readonly',clientRequest('before-add')));
  // Consistent *different* org IDs across both calls are still syntactically
  // valid, unlike a collision: the source pins slug but not a secret ID.
  assert.equal(failed.status,200);
  cleanOutput(await failed.json());
});

test('zero provider calls on forged scope, changed workflow, malformed GH key, no D1 RUNNING or expired lease',async()=>{
  const x=rig();
  const bad=[
    {...clientRequest('before-add'),sourceSHA:'b'.repeat(40)},
    {...clientRequest('before-add'),runAttempt:'2'},
    {...clientRequest('before-add'),nonce:'0'.repeat(32)},
    {...clientRequest('before-add'),phase:'other'},
    {...clientRequest('before-add'),query:'mutation {removeWireGuardPeer}'},
    {...clientRequest('before-add'),client_pubkey:'A'.repeat(44)},
    {...clientRequest('before-add'),client_pubkey:Buffer.alloc(32).toString('base64')},
    {...clientRequest('before-add'),client_pubkey:clientKey+'\n'}
  ];
  for(const item of bad){
    const pre=x.calls.length;
    const r=await x.run(post('peer-readonly',item));
    assert.notEqual(r.status,200);
    assert.equal(x.calls.length,pre);
  }
  const none=await x.run(post('peer-readonly',clientRequest('before-add')));
  assert.equal(none.status,404);
  assert.equal(x.calls.length,0);
  const claimed=await x.rawBroker('peer-inspect',clientRequest('before-add'),
    jwt(claims({workflow_ref:repo+'/.github/workflows/v3-fly-6pn-readonly.yml@refs/heads/main',
      event_name:'push'})));
  assert.equal(claimed.status,403);
  assert.equal(x.calls.length,0);
  const forged=generateKeyPairSync('rsa',{modulusLength:2048}).privateKey;
  assert.equal((await x.run(post('peer-readonly',clientRequest('before-add'),
    jwt(claims(),forged)))).status,401);
  assert.equal(x.calls.length,0);
  const entry=await admit(x);
  entry.deadline_ms=Date.now()-1;
  const expired=await x.run(post('peer-readonly',clientRequest('before-add')));
  assert.equal(expired.status,409);
  const pre=x.calls.length;
  entry.state='CLEANED';entry.deadline_ms=Date.now()+10000;
  assert.equal((await x.run(post('peer-readonly',clientRequest('before-add')))).status,409);
  assert.equal(x.calls.length,pre);
});
