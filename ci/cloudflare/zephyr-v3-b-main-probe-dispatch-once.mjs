// Temporary nonbillable one-shot dispatcher. Remove after the observed run.
// No external credentials, no Fly operations or selectable workflow inputs.
const REPO='the-code-learner/Zephyr-Chain';
const PR=444;
const WORKFLOW='v3-gh-fly-direct.yml';
const SHA=/^[a-f0-9]{40}$/;
const modes=Object.freeze({
 prove_b_requester_only:'true',
 launch_fly:'false',
 conditional_two_phase:'false',
 prepare_executed_h2_source_only:'false'
});
export async function dispatchMainRequesterProbeOnce({github,context,runAttempt}){
 const {owner,repo}=context.repo;
 const id=owner+'/'+repo;
 if(id!==REPO||context.eventName!=='push'||context.ref!=='refs/heads/main'||
    String(context.payload?.repository?.id)!=='1014484821'||
    String(context.payload?.repository?.owner?.id)!=='142033899'||
    runAttempt!=='1'||!SHA.test(context.sha)||context.payload?.after!==context.sha||
    context.payload?.forced!==false||context.payload?.deleted!==false)
   throw Error('NO-GO: wrong one-shot event or repository');
 const args={owner,repo};
 const [pr,main]=await Promise.all([
  github.rest.pulls.get({...args,pull_number:PR}),
  github.rest.repos.getBranch({...args,branch:'main'})
 ]);
 if(pr.data.merged!==true||pr.data.merge_commit_sha!==context.sha||
    pr.data.base?.ref!=='main'||pr.data.base?.repo?.full_name!==REPO||
    pr.data.head?.repo?.full_name!==REPO||main.data.commit?.sha!==context.sha)
   throw Error('NO-GO: only this exact reviewed merge on current main');
 // No content-write token or permanent reservation tag. A duplicate push
 // or rerun is refused by exact merge/event/attempt and serialized job,
 // and an already observed dispatch for this SHA is never re-dispatched.
 // API list+dispatch is NOT a distributed CAS; the provider still pins one
 // exact run and enforces atomic use of its independently issued challenge.
 const prior=await github.rest.actions.listWorkflowRuns({...args,
  workflow_id:WORKFLOW,event:'workflow_dispatch',head_sha:context.sha,per_page:100});
 if(!Number.isSafeInteger(prior.data.total_count)||prior.data.total_count<0||
    !Array.isArray(prior.data.workflow_runs)||
    prior.data.total_count!==prior.data.workflow_runs.length)
   throw Error('NO-GO: uncertain prior dispatch inventory');
 if(prior.data.total_count!==0)return {dispatched:false,reason:'ALREADY_DISPATCHED'};
 // Recheck the mutable branch immediately before the only write. The
 // subsequent client/provider independently enforce the original SHA.
 const current=await github.rest.repos.getBranch({...args,branch:'main'});
 if(current.data.commit?.sha!==context.sha)throw Error('NO-GO: main advanced');
 await github.rest.actions.createWorkflowDispatch({...args,workflow_id:WORKFLOW,
  ref:'main',inputs:{...modes}});
 return {dispatched:true,sourceSHA:context.sha,flyLaunchAuthorized:false};
}
