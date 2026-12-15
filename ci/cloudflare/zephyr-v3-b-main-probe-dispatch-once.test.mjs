import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {dispatchMainRequesterProbeOnce} from './zephyr-v3-b-main-probe-dispatch-once.mjs';
const sha='a'.repeat(40),other='b'.repeat(40),repo='the-code-learner/Zephyr-Chain';
function fixture({prior=0,pr={},secondMain=sha,inventory,context={},runAttempt='1'}={}){
 const calls=[];let reads=0;
 const github={rest:{
  pulls:{get:async q=>{calls.push(['pr',q]);return {data:{merged:true,merge_commit_sha:sha,
   base:{ref:'main',repo:{full_name:repo}},head:{repo:{full_name:repo}},...pr}};}},
  repos:{getBranch:async q=>{calls.push(['main',q]);return {data:{commit:{sha:reads++?secondMain:sha}}};}},
  actions:{
   listWorkflowRuns:async q=>{calls.push(['list',q]);return {data:inventory??{
    total_count:prior,workflow_runs:Array.from({length:prior},()=>({id:1}))}};},
   createWorkflowDispatch:async q=>{calls.push(['dispatch',q]);return {status:204};}
  }
 }};
 const input={github,runAttempt,context:{repo:{owner:'the-code-learner',repo:'Zephyr-Chain'},
  eventName:'push',ref:'refs/heads/main',sha,
  payload:{after:sha,forced:false,deleted:false,repository:{id:1014484821,owner:{id:142033899}}},
  ...context}};
 return {input,calls};
}
test('exact merged main event dispatches only the fixed B probe, never Fly',async()=>{
 const {input,calls}=fixture();
 assert.deepEqual(await dispatchMainRequesterProbeOnce(input),
  {dispatched:true,sourceSHA:sha,flyLaunchAuthorized:false});
 assert.deepEqual(calls.filter(x=>x[0]==='dispatch'),[['dispatch',{
  owner:'the-code-learner',repo:'Zephyr-Chain',workflow_id:'v3-gh-fly-direct.yml',ref:'main',
  inputs:{prove_b_requester_only:'true',launch_fly:'false',conditional_two_phase:'false',prepare_executed_h2_source_only:'false'}
 }]]);
 assert.equal(calls.find(x=>x[0]==='pr')[1].pull_number,444);
 assert.equal(calls.find(x=>x[0]==='list')[1].head_sha,sha);
 assert.equal(calls.filter(x=>x[0]==='main').length,2);
});
test('rerun, foreign merge, force push, changed main, wrong repository and uncertain inventory refuse before dispatch',async()=>{
 for(const bad of [{runAttempt:'2'},{pr:{merged:false}},{pr:{merge_commit_sha:other}},
  {pr:{head:{repo:{full_name:'foreign/repo'}}}},{secondMain:other},
  {context:{eventName:'pull_request'}},{context:{ref:'refs/heads/dev'}},
  {context:{payload:{after:sha,forced:true,deleted:false,repository:{id:1014484821,owner:{id:142033899}}}}},
  {context:{repo:{owner:'other',repo:'Zephyr-Chain'}}},
  {inventory:{total_count:1,workflow_runs:[]}}]){
  const {input,calls}=fixture(bad);
  await assert.rejects(()=>dispatchMainRequesterProbeOnce(input));
  assert.equal(calls.filter(x=>x[0]==='dispatch').length,0);
 }
 const {input,calls}=fixture({prior:1});
 assert.deepEqual(await dispatchMainRequesterProbeOnce(input),{dispatched:false,reason:'ALREADY_DISPATCHED'});
 assert.equal(calls.filter(x=>x[0]==='dispatch').length,0);
});
test('one-shot source workflow never accepts input or content-write and is bound to this merge',()=>{
 const w=readFileSync('.github/workflows/v3-b-main-probe-dispatch-once-20261215.yml','utf8');
 assert.match(w,/branches: \[main\]/);
 assert.match(w,/github\.run_attempt == '1'/);
 assert.match(w,/cancel-in-progress: false/);
 assert.match(w,/actions: write/);
 assert.match(w,/contents: read/);
 assert.doesNotMatch(w,/contents: write|id-token: write|workflow_dispatch:|pull_request_target:|FLY_|secrets\.|flyctl/);
});
