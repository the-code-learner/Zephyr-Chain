// Gateway tests use a mocked private Worker service binding. No CORTEX, Fly
// token, remote GitHub token, public endpoint or Cloudflare deployment.
import test from 'node:test';
import assert from 'node:assert/strict';
import gateway from './zephyr-fly-mixed-public-gateway.mjs';
const ROOT='https://zephyr-v2-mixed-oidc-gateway.partnerships-536.workers.dev';
const BEARER='Bearer '+('a'.repeat(105)+'.'+'b'.repeat(105)+'.'+'c'.repeat(105));
function context(){
  const forwarded=[];
  const env={ZEPHYR_FLY_INTERNAL:{async fetch(request){
    forwarded.push(request);
    assert.equal(new URL(request.url).hostname,'zephyr-v2-internal.invalid');
    assert.equal(request.headers.get('authorization'),BEARER);
    assert.equal(request.method,'POST');
    return Response.json({state:'ZEPHYR_PRIVATE_GATE_ACCEPTED',mainnetGO:false});
  }}};
  const go=async (action,{method='POST',auth=BEARER,contentType='application/json',
                             body='{"sourceSHA":"test"}',path}={})=>{
    const req=new Request(ROOT+(path??'/_zephyr/mixed/v1/'+action),{
      method,headers:{authorization:auth,'content-type':contentType},
      ...(method==='POST'?{body}:{}),
    });
    const res=await gateway.fetch(req,env);
    return {code:res.status,json:await res.json()};
  };
  return {forwarded,env,go};
}
test('exact OIDC start goes via private service binding, not public CORTEX route',async()=>{
  const ctx=context(),r=await ctx.go('start');
  assert.equal(r.code,200);
  assert.equal(r.json.state,'ZEPHYR_PRIVATE_GATE_ACCEPTED');
  assert.equal(ctx.forwarded.length,1);
});
test('exact OIDC status and cleanup ONLY forwarded to internal Worker',async()=>{
  const ctx=context();
  for(const action of ['status','cleanup']){
    const r=await ctx.go(action);
    assert.equal(r.code,200);
  }
  assert.equal(ctx.forwarded.length,2);
});
test('default CORTEX or unrelated legacy path remains inaccessible from Zephyr public gateway',async()=>{
  const ctx=context();
  for(const path of ['/','/cortex','/api/compute','/api/fly',
                     '/_zephyr/mixed/v1/secret','/_zephyr/mixed/v1/start/']){
    const res=await ctx.go('start',{path});
    assert.equal(res.code,404,path);
  }
  assert.equal(ctx.forwarded.length,0);
});
test('GET, PUT and DELETE refuse before any service call',async()=>{
  const ctx=context();
  for(const method of ['GET','PUT','DELETE']){
    const r=await ctx.go('start',{method});
    assert.equal(r.code,404);
  }
  assert.equal(ctx.forwarded.length,0);
});
test('missing or malformed RS256 bearer cannot reach internal Worker',async()=>{
  const ctx=context();
  for(const auth of ['', 'Bearer nonsense','Basic abc','Bearer '+'.'.repeat(200)]){
    const res=await ctx.go('start',{auth});
    assert.equal(res.code,401);
  }
  assert.equal(ctx.forwarded.length,0);
});
test('only JSON content can be forwarded to the private OIDC verifier',async()=>{
  const ctx=context();
  const r=await ctx.go('start',{contentType:'text/plain'});
  assert.equal(r.code,415);
  assert.equal(ctx.forwarded.length,0);
});
test('oversize JSON cannot reach private Worker',async()=>{
  const ctx=context();
  const r=await ctx.go('start',{body:JSON.stringify({input:'x'.repeat(5000)})});
  assert.equal(r.code,413);
  assert.equal(ctx.forwarded.length,0);
});
test('private service binding unavailable fails closed',async()=>{
  const ctx=context();
  delete ctx.env.ZEPHYR_FLY_INTERNAL;
  const r=await ctx.go('start');
  assert.equal(r.code,503);
  assert.equal(ctx.forwarded.length,0);
});
test('private service binding error fails closed without leaking tokens',async()=>{
  const ctx=context();
  ctx.env.ZEPHYR_FLY_INTERNAL.fetch=async()=>{throw Error('fake confidential context');};
  const r=await ctx.go('start');
  assert.equal(r.code,503);
  assert.ok(!JSON.stringify(r.json).includes('confidential'));
});
