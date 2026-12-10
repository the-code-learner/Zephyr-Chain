// Zephyr-only PUBLIC OIDC ingress. NO Fly/Cloudflare secrets/bindings.
// The CORTEX Worker remains on workers.dev DISABLED and is invoked through a
// private same-account service binding, not its public URL or a route.
// Only POST /_zephyr/mixed/v1/{start,status,cleanup} is forwarded; the
// internal Worker cryptographically validates GitHub OIDC RS256 and D1.
const ROUTES=new Set(['start','status','cleanup']);
const PREFIX='/_zephyr/mixed/v1/';

function reject(status,kind) {
  return new Response(JSON.stringify({
    state:kind,crossProviderSignedQCVerified:false,mainnetGO:false,
  }),{
    status,headers:{
      'Content-Type':'application/json; charset=utf-8',
      'Cache-Control':'no-store',
      'X-Content-Type-Options':'nosniff',
    },
  });
}

export default {
  async fetch(request,env) {
    try {
      const url=new URL(request.url);
      const suffix=url.pathname.startsWith(PREFIX)
        ?url.pathname.slice(PREFIX.length):'';
      if(!ROUTES.has(suffix)||request.method!=='POST'||
         url.search||url.hash)
        return reject(404,'ZEPHYR_INGRESS_ROUTE_NOT_FOUND');
      const auth=request.headers.get('authorization')||'';
      if(!/^Bearer [A-Za-z0-9._-]{200,14000}$/.test(auth))
        return reject(401,'ZEPHYR_INGRESS_OIDC_REQUIRED');
      const contentType=request.headers.get('content-type')||'';
      if(contentType.toLowerCase().split(';')[0].trim()!=='application/json')
        return reject(415,'ZEPHYR_INGRESS_JSON_ONLY');
      const size=request.headers.get('content-length');
      if(size!==null && (!/^[0-9]+$/.test(size)||Number(size)>2048))
        return reject(413,'ZEPHYR_INGRESS_SIZE_LIMIT');
      if(!env?.ZEPHYR_FLY_INTERNAL?.fetch)
        return reject(503,'ZEPHYR_PRIVATE_SERVICE_BINDING_UNAVAILABLE');
      // Internal service bindings work even when the target's workers.dev
      // hostname is DISABLED. The original CORTEX Worker default 404 stays
      // publicly unexposed; source/run/nonce/actual Fly API guards remain there.
      const internal=new Request(
        'https://zephyr-v2-internal.invalid'+url.pathname,request);
      return await env.ZEPHYR_FLY_INTERNAL.fetch(internal);
    } catch {
      return reject(503,'ZEPHYR_PRIVATE_SERVICE_CALL_DENIED');
    }
  },
};
