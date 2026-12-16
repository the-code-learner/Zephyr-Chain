// No HTTP authority, caller target, signing key, provider token or database.
// Invoked only by the separately deployed operator Workflow entrypoint.
import {exactPrivate6PNPlan} from './zephyr-v3-fly-6pn-private-contract.mjs';

const result=(state,extra={})=>({state,...extra,actualTunnelVerified:false,
  executedBFTFinalityVerified:false,mainnetAuthorized:false});
const keys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
function b64(value,max,exact){
  if(typeof value!=='string'||value.length>max||! /^[A-Za-z0-9+/]+={0,2}$/.test(value))return false;
  try{const raw=atob(value);return btoa(raw)===value&&(exact===undefined||raw.length===exact);}catch{return false;}
}
// The private caller may attest its independently configured scope, never
// select the provider target. Match both pins and the operation BEFORE I/O.
export function matchEmptyIncidentAuthorization(env,assertion,reconcile){
  try{
    if(typeof reconcile!=='boolean'||env?.ZEPHYR_V3_WAN_EMPTY_INCIDENT_CLEANUP_ENABLED!=='reviewed-empty-incident-v1'||
       env.ZEPHYR_V3_WAN_LAUNCH_ENABLED==='reviewed-launch-v1'||
       env.ZEPHYR_V3_FLOOR_PEER_RPC_ENABLED==='reviewed-source-only-v1')return null;
    const raw=env.ZEPHYR_V3_WAN_EMPTY_INCIDENT_PIN;
    if(typeof raw!=='string'||raw.length>512)return null;
    const pin=JSON.parse(raw);
    if(!keys(pin,'context,reconcile')||pin.reconcile!==reconcile)return null;
    const expected=exactPrivate6PNPlan(pin.context), supplied=exactPrivate6PNPlan(assertion);
    if(expected.sourceSHA==='0'.repeat(40)||!['sourceSHA','runID','runAttempt','nonce'].every(k=>expected[k]===supplied[k]))return null;
    return Object.freeze({...pin.context});
  }catch{return null;}
}
// Diagnostic capability has its own switch and pin; it cannot authorize
// either mutation or reconciliation, and denies any enabled cleanup gate.
export function matchEmptyIncidentPreflightAuthorization(env,assertion){
  try{
    if(env?.ZEPHYR_V3_WAN_EMPTY_INCIDENT_PREFLIGHT_ENABLED!=='reviewed-empty-preflight-v1'||
       env.ZEPHYR_V3_WAN_EMPTY_INCIDENT_CLEANUP_ENABLED==='reviewed-empty-incident-v1'||
       env.ZEPHYR_V3_WAN_LAUNCH_ENABLED==='reviewed-launch-v1'||
       env.ZEPHYR_V3_FLOOR_PEER_RPC_ENABLED==='reviewed-source-only-v1')return null;
    const raw=env.ZEPHYR_V3_WAN_EMPTY_INCIDENT_PREFLIGHT_PIN;
    if(typeof raw!=='string'||raw.length>512)return null;
    const pin=JSON.parse(raw),expected=exactPrivate6PNPlan(pin),supplied=exactPrivate6PNPlan(assertion);
    if(expected.sourceSHA==='0'.repeat(40)||!['sourceSHA','runID','runAttempt','nonce'].every(k=>expected[k]===supplied[k]))return null;
    return Object.freeze({...pin});
  }catch{return null;}
}
const PREFLIGHT_REASONS=new Set(['CHECK_UNVERIFIED','INPUT_INVALID','ROW_NOT_ELIGIBLE','ORG_UNVERIFIED',
  'APP_READ_UNVERIFIED','APP_ORG_UNVERIFIED','APP_NETWORK_UNVERIFIED','APP_INVENTORY_UNVERIFIED',
  'PEER_INVENTORY_UNVERIFIED','MACHINE_LIST_UNVERIFIED','MACHINE_PAGINATION_UNVERIFIED','MACHINE_LIST_NONEMPTY',
  'VOLUME_LIST_UNVERIFIED','VOLUME_PAGINATION_UNVERIFIED','VOLUME_LIST_NONEMPTY']);
// Only finite classifications cross the private RPC boundary; no raw
// response fields, organization names, IDs, errors, or arbitrary strings.
const ORG_EVIDENCE_VALUES={
  rest:new Set(['ORG_MISSING','ORG_NULL','ORG_STRING_MATCH','ORG_STRING_OTHER','ORG_MALFORMED','SLUG_MATCH','SLUG_MISSING','SLUG_NULL','SLUG_EMPTY','SLUG_OTHER','SLUG_MALFORMED']),
  graphql:new Set(['NOT_REQUIRED','MATCH','ID_UNVERIFIED','HTTP_UNVERIFIED','GRAPHQL_ERRORS','SHAPE_UNVERIFIED','APP_MISMATCH','ID_MISMATCH','SLUG_MISMATCH','TRANSPORT_UNVERIFIED']),
  alias:new Set(['NOT_APPLICABLE','REST_SLUG_INVALID','HTTP_UNVERIFIED','SHAPE_UNVERIFIED','GRAPHQL_ERRORS','APP_MISMATCH',
    'ID_MISMATCH','PERSONAL_UNVERIFIED','RAW_SLUG_MISMATCH','NUMERIC_ID_MISMATCH','TRANSPORT_UNVERIFIED']),
  network:new Set(['MISSING','MATCH','OTHER']),
  apps:new Set(['VERIFIED','UNVERIFIED']),peers:new Set(['VERIFIED','UNVERIFIED']),
  machines:new Set(['NOT_CHECKED','EMPTY','NONEMPTY','PAGINATION_UNVERIFIED','UNVERIFIED']),
  volumes:new Set(['NOT_CHECKED','EMPTY','NONEMPTY','PAGINATION_UNVERIFIED','UNVERIFIED'])
};
function validOrgEvidence(e){
  return keys(e,'alias,apps,graphql,machines,network,peers,rest,volumes')&&
    Object.entries(ORG_EVIDENCE_VALUES).every(([k,allowed])=>allowed.has(e[k]))&&
    e.rest!=='SLUG_MATCH'&&e.graphql!=='NOT_REQUIRED'&&
    ((e.rest==='SLUG_OTHER'&&e.graphql==='MATCH')?e.alias!=='NOT_APPLICABLE':e.alias==='NOT_APPLICABLE')&&
    (e.apps==='VERIFIED'&&e.network!=='OTHER'?
      e.machines!=='NOT_CHECKED'&&e.volumes!=='NOT_CHECKED':
      e.machines==='NOT_CHECKED'&&e.volumes==='NOT_CHECKED');
}
export async function executeOperatorControl(env,event){
  const refused=()=>result('WAN_CONTROL_REFUSED');
  const uncertain=()=>result('WAN_CONTROL_UNVERIFIED');
  try{
    // An authenticated account API may instantiate the Workflow, but its
    // input must not select an operation, target, key or provider command.
    const mode=env?.ZEPHYR_OPERATOR_MODE;
    if(!['binding-probe-v1','observe-public-v1','inspect-incident-v1','cleanup-empty-incident-v1','reconcile-empty-incident-v1','preflight-empty-incident-v1'].includes(mode)||
       !/^[a-zA-Z0-9_-]{1,80}$/.test(env?.ZEPHYR_OPERATOR_INSTANCE||''))return refused();
    // Only bounded reason codes, never the received event or settings.
    if(event?.instanceId!==env.ZEPHYR_OPERATOR_INSTANCE)
      return result('WAN_CONTROL_REFUSED',{reason:'INSTANCE_MISMATCH'});
    if(event?.workflowName!=='zephyr-v3-wan-operator-control')
      return result('WAN_CONTROL_REFUSED',{reason:'WORKFLOW_MISMATCH'});
    if(event.schedule!==undefined)
      return result('WAN_CONTROL_REFUSED',{reason:'SCHEDULE_FORBIDDEN'});
    // The management API stores JSON-encoded params as a string.
    // Accept ONLY the literal empty object, not arbitrary serialized JSON.
    if(!(event.payload===undefined||event.payload===null||event.payload==='{}'||keys(event.payload,'')))
      return result('WAN_CONTROL_REFUSED',{reason:'PAYLOAD_FORBIDDEN'});
    const rpc=env.FLOOR_OPERATOR_INTERNAL;
    if(mode==='binding-probe-v1'){
      // The named operator fetch is unconditionally 404, even with live
      // operator switches. This probe cannot invoke any privileged method.
      if(typeof rpc?.fetch!=='function')return result('WAN_CONTROL_REFUSED',{reason:'PROBE_BINDING_MISSING'});
      const failure=reason=>result('WAN_CONTROL_UNVERIFIED',{reason});
      let r;
      try{r=await rpc.fetch(new Request('https://operator-rpc.invalid/',{method:'GET',redirect:'manual'}));}
      catch{return failure('PROBE_RPC_EXCEPTION');}
      if(r?.status!==404||r.redirected)return failure('PROBE_STATUS_REFUSED');
      // A named service binding can serialize a null response body as a
      // zero-byte ReadableStream. Require actual EOF, never trust length
      // headers, never buffer or expose provider/response bytes.
      if(r.body!==null){
        let reader;
        try{
          reader=r.body.getReader();
          const item=await reader.read();
          if(!item.done){
            try{await reader.cancel();}catch{}
            return failure('PROBE_BODY_NOT_EMPTY');
          }
        }catch{return failure('PROBE_BODY_UNVERIFIED');}
        finally{if(reader)try{reader.releaseLock();}catch{}}
      }
      return result('WAN_OPERATOR_BINDING_DENIAL_VERIFIED',{operatorFetchDenied:true});
    }
    const raw=env.ZEPHYR_OPERATOR_EXPECTED_CONTEXT;
    if(typeof raw!=='string'||raw.length>512)return refused();
    const p=exactPrivate6PNPlan(JSON.parse(raw));
    if(p.sourceSHA==='0'.repeat(40))return refused();
    if(mode==='preflight-empty-incident-v1'){
      if(typeof rpc?.preflightEmptyFloorIncident!=='function')return refused();
      const r=await rpc.preflightEmptyFloorIncident({sourceSHA:p.sourceSHA,runID:p.runID,runAttempt:p.runAttempt,nonce:p.nonce});
      if(r?.actualTunnelVerified!==false||r?.executedBFTFinalityVerified!==false||r?.mainnetAuthorized!==false)return uncertain();
      if(r.state==='PEER_RPC_DISABLED')return result('WAN_EMPTY_INCIDENT_PREFLIGHT_DISABLED');
      if(r.administrativeFenceRetained!==true||r.cleanupVerified!==false)return uncertain();
      if(r.state==='WAN_EMPTY_INCIDENT_PREFLIGHT_READY'&&r.reason===undefined)
        return result(r.state,{administrativeFenceRetained:true,cleanupVerified:false});
      if(r.state==='WAN_EMPTY_INCIDENT_PREFLIGHT_REFUSED'&&PREFLIGHT_REASONS.has(r.reason)){
        if(r.orgEvidence!==undefined&&(r.reason!=='APP_ORG_UNVERIFIED'||!validOrgEvidence(r.orgEvidence)))return uncertain();
        return result(r.state,{reason:r.reason,administrativeFenceRetained:true,cleanupVerified:false,
          ...(r.orgEvidence?{orgEvidence:Object.fromEntries(Object.keys(ORG_EVIDENCE_VALUES).map(k=>[k,r.orgEvidence[k]]))}:{})});
      }
      return uncertain();
    }
    if(mode==='cleanup-empty-incident-v1'||mode==='reconcile-empty-incident-v1'){
      const assertion={sourceSHA:p.sourceSHA,runID:p.runID,runAttempt:p.runAttempt,nonce:p.nonce};
      const reconcile=mode==='reconcile-empty-incident-v1';
      // Distinct RPC methods: a reconciliation cannot fall through to DELETE.
      if(reconcile?typeof rpc?.reconcileEmptyFloorIncident!=='function':typeof rpc?.cleanupEmptyFloorIncident!=='function')return refused();
      const r=reconcile?await rpc.reconcileEmptyFloorIncident(assertion):await rpc.cleanupEmptyFloorIncident(assertion);
      if(r?.actualTunnelVerified!==false||r?.executedBFTFinalityVerified!==false||r?.mainnetAuthorized!==false)return uncertain();
      if(r.state==='PEER_RPC_DISABLED')return result('WAN_EMPTY_INCIDENT_CLEANUP_DISABLED');
      if(r.state==='WAN_EMPTY_INCIDENT_CLEANUP_PENDING'||r.state==='WAN_EMPTY_INCIDENT_CLEANUP_REFUSED')return result(r.state);
      if(r.state!=='WAN_EMPTY_INCIDENT_CLEANED_CONFIRMED'||r.appDeletedVerified!==true||r.exactPeerAbsent!==true||
         r.reconciledReadOnly!==(mode==='reconcile-empty-incident-v1'))return uncertain();
      return result(r.state,{appDeletedVerified:true,exactPeerAbsent:true,reconciledReadOnly:r.reconciledReadOnly});
    }
    if(mode==='inspect-incident-v1'){
      if(typeof rpc?.inspectFloorIncident!=='function')return refused();
      const r=await rpc.inspectFloorIncident();
      if(r?.actualTunnelVerified!==false||r?.executedBFTFinalityVerified!==false||r?.mainnetAuthorized!==false)return uncertain();
      if(r.state==='PEER_RPC_DISABLED')return result('WAN_INCIDENT_INSPECTION_DISABLED');
      if(!['WAN_INCIDENT_APP_ABSENT_SNAPSHOT','WAN_INCIDENT_APP_PRESENT_SNAPSHOT'].includes(r.state)||
         r.providerScopedInventoryObserved!==true||r.administrativeFenceRetained!==true||r.cleanupVerified!==false||
         !Number.isSafeInteger(r.machineCount)||r.machineCount<0||r.machineCount>200||
         (r.state==='WAN_INCIDENT_APP_ABSENT_SNAPSHOT'&&r.machineCount!==0))return uncertain();
      return result(r.state,{providerScopedInventoryObserved:true,machineCount:r.machineCount,
        administrativeFenceRetained:true,cleanupVerified:false});
    }
    if(typeof rpc?.observePublicIdentity!=='function')return refused();
    // Exactly one explicit call; never invoke recovery or auto-sign.
    const r=await rpc.observePublicIdentity();
    if(r?.actualTunnelVerified!==false||r?.executedBFTFinalityVerified!==false||r?.mainnetAuthorized!==false)return uncertain();
    if(r.state==='PEER_RPC_DISABLED')return result('WAN_OPERATOR_IDENTITY_DISABLED');
    if(r.state!=='WAN_OPERATOR_PUBLIC_IDENTITY_OBSERVED'||r.providerScopedPublicObservation!==true||r.guestReadyVerified!==false)return uncertain();
    const s=r.scope;
    if(!keys(s,'Address,Nonce,RunAttempt,RunID,SourceSHA')||s.SourceSHA!==p.sourceSHA||s.RunID!==p.runID||
       s.RunAttempt!==p.runAttempt||s.Nonce!==p.nonce||typeof s.Address!=='string'||
       !/^\[fdaa:[a-f0-9:]+\]:19473$/.test(s.Address)||s.Address.length>53||
       !b64(r.responderPublicB64,2604,1952)||!b64(r.certificatePEMB64,10000))return uncertain();
    new URL('http://'+s.Address+'/');
    // Keep only public enrollment observations. Do not copy raw RPC
    // fields, provider metadata, credentials or proof assertions.
    return result('WAN_OPERATOR_PUBLIC_IDENTITY_OBSERVED',{
      providerScopedPublicObservation:true,guestReadyVerified:false,
      scope:{SourceSHA:s.SourceSHA,RunID:s.RunID,RunAttempt:s.RunAttempt,Nonce:s.Nonce,Address:s.Address},
      responderPublicB64:r.responderPublicB64,certificatePEMB64:r.certificatePEMB64});
  }catch{return uncertain();}
}
export async function runOperatorWorkflow(env,event,step){
  return step.do('exact operator observation',{retries:{limit:0,delay:'1 second'},timeout:'3 minutes'},
    ()=>executeOperatorControl(env,event));
}
