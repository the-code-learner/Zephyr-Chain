// SOURCE ONLY: export this named entrypoint additively from the existing
// private Postmaster Worker after a separate review. Never replace its
// default fetch handler or dispatch this RPC method from an HTTP route.
// Cloudflare's service-binding capability is the origin boundary, not
// a URL, spoofable header, or caller-provided identity string.
import {WorkerEntrypoint} from 'cloudflare:workers';
import {createResearchOnlyPrivateFloorPeerOrchestration,createResearchOnlyPrivateWanFloorLauncher,createResearchOnlyPrivateWanFloorCleanup,createResearchOnlyPrivateWanFloorOperatorRecovery,createResearchOnlyPrivateWanFloorOperatorIdentity,createResearchOnlyPrivateWanFloorIncidentInspection,createResearchOnlyPrivateWanEmptyIncidentCleanup} from './zephyr-v3-shared-fly-broker.mjs';

import {matchEmptyIncidentAuthorization,matchEmptyIncidentPreflightAuthorization} from './zephyr-v3-wan-floor-operator-control.mjs';

const disabled=()=>({state:'PEER_RPC_DISABLED',actualTunnelVerified:false,
  executedBFTFinalityVerified:false,mainnetAuthorized:false});
export class ZephyrV3FloorPeerEntrypoint extends WorkerEntrypoint {
  async fetch(){
    return new Response(null,{status:404});
  }
  async launchFloor(authorization,body){
    if(this.env.ZEPHYR_V3_FLOOR_PEER_RPC_ENABLED!=='reviewed-source-only-v1'||
       this.env.ZEPHYR_V3_WAN_LAUNCH_ENABLED!=='reviewed-launch-v1')return disabled();
    try{
      const launch=createResearchOnlyPrivateWanFloorLauncher({
        db:this.env.FLY_V3_DB,token:this.env.FLY_READONLY_TOKEN,
        independentlyReviewedSource:this.env.ZEPHYR_V3_FLOOR_PEER_REVIEWED_SOURCE,
        independentlyReviewedMaterialDigest:this.env.ZEPHYR_V3_WAN_MATERIAL_DIGEST
      });
      return await launch(authorization,body);
    }catch{return disabled();}
  }
  async cleanupFloor(authorization,body){
    // Cleanup remains independently enabled even if new launches stop.
    if(this.env.ZEPHYR_V3_FLOOR_PEER_RPC_ENABLED!=='reviewed-source-only-v1'||
       this.env.ZEPHYR_V3_WAN_CLEANUP_ENABLED!=='reviewed-cleanup-v1')return disabled();
    try{
      const cleanup=createResearchOnlyPrivateWanFloorCleanup({
        db:this.env.FLY_V3_DB,token:this.env.FLY_READONLY_TOKEN,
        independentlyReviewedSource:this.env.ZEPHYR_V3_FLOOR_PEER_REVIEWED_SOURCE
      });
      return await cleanup(authorization,body);
    }catch{return disabled();}
  }
  async managePeer(authorization,body){
    // No implicit enabling through the existing Fly token. Both an
    // explicit operator switch and independently reviewed SHA required.
    if(this.env.ZEPHYR_V3_FLOOR_PEER_RPC_ENABLED!=='reviewed-source-only-v1')return disabled();
    try{
      const manage=createResearchOnlyPrivateFloorPeerOrchestration({
        // Same dedicated administrative database, NOT a CORTEX binding.
        db:this.env.FLY_V3_DB,
        token:this.env.FLY_READONLY_TOKEN,
        independentlyReviewedSource:this.env.ZEPHYR_V3_FLOOR_PEER_REVIEWED_SOURCE
      });
      return await manage(authorization,body);
    }catch{return disabled();}
  }
}

// Separate operator-only named capability. NEVER bind this entrypoint to
// the public/GitHub-facing Worker. Its exact old-run pin is operator config,
// not an incoming request. Disabled until explicit independent review.
export class ZephyrV3FloorOperatorEntrypoint extends WorkerEntrypoint {
  async fetch(){return new Response(null,{status:404});}
  async observePublicIdentity(...args){
    if(args.length!==0||this.env.ZEPHYR_V3_WAN_OPERATOR_IDENTITY_ENABLED!=='reviewed-operator-identity-v1')return disabled();
    try{
      const pin=this.env.ZEPHYR_V3_WAN_IDENTITY_PIN;
      if(typeof pin!=='string'||pin.length>512)return disabled();
      const p=JSON.parse(pin);
      if(!p||Object.keys(p).sort().join(',')!=='context,materialDigest')return disabled();
      const observe=createResearchOnlyPrivateWanFloorOperatorIdentity({db:this.env.FLY_V3_DB,token:this.env.FLY_READONLY_TOKEN,
        independentlyPinnedContext:p.context,independentlyReviewedMaterialDigest:p.materialDigest});
      return await observe();
    }catch{return disabled();}
  }
  async inspectFloorIncident(...args){
    if(args.length!==0||this.env.ZEPHYR_V3_WAN_INCIDENT_INSPECTION_ENABLED!=='reviewed-incident-readonly-v1')return disabled();
    try{
      const pin=this.env.ZEPHYR_V3_WAN_INCIDENT_PIN;
      if(typeof pin!=='string'||pin.length>512)return disabled();
      const inspect=createResearchOnlyPrivateWanFloorIncidentInspection({
        db:this.env.FLY_V3_DB,token:this.env.FLY_READONLY_TOKEN,independentlyPinnedContext:JSON.parse(pin)});
      return await inspect();
    }catch{return disabled();}
  }
  async preflightEmptyFloorIncident(...args){
    try{
      if(args.length!==1)return disabled();
      const context=matchEmptyIncidentPreflightAuthorization(this.env,args[0]);
      if(!context)return disabled();
      const inspect=createResearchOnlyPrivateWanEmptyIncidentCleanup({db:this.env.FLY_V3_DB,
        token:this.env.FLY_READONLY_TOKEN,independentlyPinnedContext:context,inspectOnly:true});
      return await inspect();
    }catch{return disabled();}
  }
  async cleanupEmptyFloorIncident(...args){
    return runEmptyIncident(this.env,args,false);
  }
  async reconcileEmptyFloorIncident(...args){
    return runEmptyIncident(this.env,args,true);
  }
  async recoverExpiredFloor(...args){
    if(args.length!==0||this.env.ZEPHYR_V3_WAN_OPERATOR_RECOVERY_ENABLED!=='reviewed-operator-recovery-v1')
      return disabled();
    try{
      const pin=this.env.ZEPHYR_V3_WAN_OPERATOR_PIN;
      if(typeof pin!=='string'||pin.length>512)return disabled();
      const recover=createResearchOnlyPrivateWanFloorOperatorRecovery({
        db:this.env.FLY_V3_DB,token:this.env.FLY_READONLY_TOKEN,
        independentlyPinnedContext:JSON.parse(pin)
      });
      return await recover();
    }catch{return disabled();}
  }
}

// Module-private dispatch; no generic mutating RPC or caller-selected target.
async function runEmptyIncident(env,args,reconcile){
  try{
    if(args.length!==1)return disabled();
    const context=matchEmptyIncidentAuthorization(env,args[0],reconcile);
    if(!context)return disabled();
    const clean=createResearchOnlyPrivateWanEmptyIncidentCleanup({db:env.FLY_V3_DB,
      token:env.FLY_READONLY_TOKEN,independentlyPinnedContext:context,reconcile});
    return await clean();
  }catch{return disabled();}
}
