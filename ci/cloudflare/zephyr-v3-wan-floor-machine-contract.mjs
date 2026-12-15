// Pure source contract; no provider call or authorization. The reviewed
// SHA and material digest must come from an independent operator pin.
import {exactPrivate6PNPlan} from './zephyr-v3-fly-6pn-private-contract.mjs';

const SHA=/^[a-f0-9]{64}$/;
function b64(x,max,exact){
  if(typeof x!=='string'||x.length===0||x.length>max||!/^[A-Za-z0-9+/]+={0,2}$/.test(x))throw Error('PUBLIC_MATERIAL');
  const raw=atob(x);
  if(btoa(raw)!==x||(exact!==undefined&&raw.length!==exact))throw Error('PUBLIC_MATERIAL');
  return x;
}
function materialCanonical(m){
  if(!m||typeof m!=='object'||Array.isArray(m)||Object.keys(m).sort().join(',')!==
    'clientPublicB64,historyB64,initialB64')throw Error('PUBLIC_MATERIAL');
  return {initialB64:b64(m.initialB64,24000),historyB64:b64(m.historyB64,120000),
    clientPublicB64:b64(m.clientPublicB64,2604,1952)};
}
export async function wanFloorMaterialDigest(context,material){
  const p=exactPrivate6PNPlan(context),m=materialCanonical(material);
  const bytes=new TextEncoder().encode(JSON.stringify({
    domain:'zephyr/v3/research/wan-floor-material/1',sourceSHA:p.sourceSHA,runID:p.runID,
    runAttempt:p.runAttempt,nonce:p.nonce,...m
  }));
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),
    b=>b.toString(16).padStart(2,'0')).join('');
}
export async function exactWanFloorMachinePayload(context,material,review){
  const p=exactPrivate6PNPlan(context),m=materialCanonical(material);
  if(!review||Object.keys(review).sort().join(',')!=='materialDigest,sourceSHA'||
     review.sourceSHA!==p.sourceSHA||!SHA.test(review.materialDigest||'')||
     await wanFloorMaterialDigest(context,m)!==review.materialDigest)throw Error('WAN_REVIEW_PIN');
  const sh='set -eu; umask 077; export PATH=/usr/local/go/bin:$PATH; '+
    'export GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off; '+
    'git clone --quiet --depth 1 --single-branch --branch main '+
    'https://github.com/the-code-learner/Zephyr-Chain.git /tmp/zephyr; '+
    'cd /tmp/zephyr; test "$(git rev-parse HEAD)" = "'+p.sourceSHA+'"; '+
    'cd v3/pq-go127; go run -mod=readonly ./cmd/zephyr-v3-sourceguard -root .; '+
    'mkdir -m 700 /tmp/zephyr-floor-bin; '+
    'go build -mod=readonly -o /tmp/zephyr-floor-bin/zephyr-v3-enroll-research ./cmd/zephyr-v3-enroll-research; '+
    'go build -mod=readonly -o /tmp/zephyr-floor-bin/zephyr-v3-floor-research ./cmd/zephyr-v3-floor-research; '+
    'case "${FLY_PRIVATE_IP:-}" in fdaa:*) ;; *) exit 1;; esac; '+
    'exec /bin/sh ../../ci/cloudflare/zephyr-v3-wan-floor-bootstrap.sh /tmp/zephyr-floor-bin /tmp/zephyr-floor-state "[$FLY_PRIVATE_IP]:19473"';
  return {name:'zephyr-v3-wan-floor-research',region:'iad',skip_launch:false,skip_service_registration:true,
    config:{image:'registry-1.docker.io/library/golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34',
      init:{exec:['/usr/bin/timeout','480','/bin/sh','-c',sh]},
      env:{ZEPHYR_WAN_INITIAL_B64:m.initialB64,ZEPHYR_WAN_HISTORY_B64:m.historyB64,
        ZEPHYR_WAN_CLIENT_PUBLIC_B64:m.clientPublicB64},
      guest:{cpu_kind:'shared',cpus:2,memory_mb:4096},restart:{policy:'no'},auto_destroy:false,services:[]}};
}
