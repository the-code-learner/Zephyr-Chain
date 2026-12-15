import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {webcrypto,createHash} from 'node:crypto';
import {createResearchOnlyCompactWalletCAS,compactWalletCASMessage,parseCompactWalletRecord}
  from './zephyr-v3-compact-wallet-cas.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const now=Math.floor(Date.now()/1000);
const DOMAIN='zephyr/v3/research/compact-wallet-remote-cas/1';
const sha=b=>createHash('sha256').update(b).digest();
function record(rev,height,previous,descriptor){
  const b=Buffer.alloc(116);b.write('ZCW3');b.fill(0x11,4,36);
  b.writeBigUInt64BE(BigInt(rev),36);b.writeBigUInt64BE(BigInt(height),44);
  b.fill(descriptor,52,84);Buffer.from(previous,'hex').copy(b,84);
  return Buffer.concat([b,sha(Buffer.concat([Buffer.from('zephyr/v3/research/compact-wallet-store-record/1\0'),b]))]).toString('hex');
}
const oldHex=record(1,2,'0'.repeat(64),0x22);
const old=await parseCompactWalletRecord(oldHex);
const nextHex=record(2,3,old.digest,0x33);
const next=await parseCompactWalletRecord(nextHex);
const pq=await crypto.subtle.generateKey({name:'ML-DSA-65'},true,['sign','verify']);
const publicRaw=Buffer.from(await crypto.subtle.exportKey('raw-public',pq.publicKey));
const verifierSHA256=sha(publicRaw).toString('hex');
async function receipt(expiresUnix=now+120,secret=pq.privateKey){
  const signature=await crypto.subtle.sign({name:'ML-DSA-65'},secret,compactWalletCASMessage(oldHex,nextHex,expiresUnix));
  return {protocol:DOMAIN,oldHex,nextHex,expiresUnix,verifierPublicKeyB64:publicRaw.toString('base64'),
    signatureB64:Buffer.from(signature).toString('base64')};
}
function database(){
  const raw=new DatabaseSync(':memory:');
  raw.exec(readFileSync(new URL('./zephyr-v3-compact-wallet-cas.sql',import.meta.url),'utf8'));
  const db={prepare(sql){return {bind(...args){const s=raw.prepare(sql);return {
    async run(){return {success:true,meta:{changes:Number(s.run(...args).changes)}};},
    async first(){return s.get(...args)??null;}
  };}};}};
  return {raw,db,seed(){raw.prepare('INSERT INTO zephyr_v3_compact_wallet_floor VALUES(?,?,?,?,?)')
    .run(old.identity,old.raw,old.revision,old.height,old.digest);}};
}
test('exact signed old/new wallet CAS, no provision, eight contenders, replay and readback',async()=>{
  const {raw,db,seed}=database();
  const gate=await createResearchOnlyCompactWalletCAS({db,expectedOldHex:oldHex,expectedNextHex:nextHex,verifierSHA256,clock:()=>now});
  const proof=await receipt();
  assert.equal((await gate(proof)).accepted,false);
  seed();
  for(const bad of [{...proof,oldHex:nextHex},{...proof,nextHex:oldHex},{...proof,expiresUnix:now+121},
    {...proof,signatureB64:Buffer.alloc(3309).toString('base64')}, {...proof,extra:true}, await receipt(now-1),
    await receipt(now+301)])assert.equal((await gate(bad)).accepted,false);
  const contenders=await Promise.all(Array.from({length:8},()=>gate(proof)));
  assert.equal(contenders.filter(x=>x.accepted).length,1);
  assert.equal(contenders.find(x=>x.accepted).recordHex,nextHex);
  assert.equal((await gate(proof)).accepted,false);
  assert.equal(raw.prepare('SELECT record_hex FROM zephyr_v3_compact_wallet_floor').get().record_hex,nextHex);
  raw.close();
});
test('wrong verifier, malformed configuration and expired database-time claim fail closed',async()=>{
  const {raw,db,seed}=database();seed();
  const proof=await receipt();
  const opts={db,expectedOldHex:oldHex,expectedNextHex:nextHex,verifierSHA256,clock:()=>now};
  const foreign=await createResearchOnlyCompactWalletCAS({...opts,verifierSHA256:'a'.repeat(64)});
  assert.equal((await foreign(proof)).accepted,false);
  for(const bad of [oldHex,nextHex.slice(0,-2)+'00',record(3,3,old.digest,0x33),record(2,2,old.digest,0x33)])
    await assert.rejects(createResearchOnlyCompactWalletCAS({...opts,expectedNextHex:bad}));
  // A stale caller clock claims the receipt is valid; database clock refuses.
  const gate=await createResearchOnlyCompactWalletCAS({...opts,clock:()=>now-180});
  assert.equal((await gate(await receipt(now-1))).accepted,false);
  assert.equal(raw.prepare('SELECT record_hex FROM zephyr_v3_compact_wallet_floor').get().record_hex,oldHex);
  raw.close();
});

test('native Go certified H2 to H3 receipt interoperates with WebCrypto and SQLite',{skip:!process.env.ZEPHYR_COMPACT_WALLET_GO_INTEROP_FILE},async()=>{
  const fixture=JSON.parse(readFileSync(process.env.ZEPHYR_COMPACT_WALLET_GO_INTEROP_FILE,'utf8'));
  const r=fixture.receipt,a=await parseCompactWalletRecord(r.oldHex),b=await parseCompactWalletRecord(r.nextHex);
  assert.ok(a&&b);assert.equal(a.height,2);assert.equal(b.height,3);
  assert.equal(b.previous,a.digest);
  const {raw,db}=database();
  raw.prepare('INSERT INTO zephyr_v3_compact_wallet_floor VALUES(?,?,?,?,?)').run(a.identity,a.raw,a.revision,a.height,a.digest);
  const gate=await createResearchOnlyCompactWalletCAS({db,expectedOldHex:a.raw,expectedNextHex:b.raw,verifierSHA256:fixture.verifierSHA256});
  assert.equal((await gate({...r,expiresUnix:r.expiresUnix-1})).accepted,false);
  const wins=await Promise.all(Array.from({length:8},()=>gate(r)));
  assert.equal(wins.filter(x=>x.accepted).length,1);
  assert.equal(wins.find(x=>x.accepted).recordHex,b.raw);
  assert.equal((await gate(r)).accepted,false);
  assert.equal(raw.prepare('SELECT record_hex FROM zephyr_v3_compact_wallet_floor').get().record_hex,b.raw);
  raw.close();
  console.log('ORIGINAL_GO_CERTIFIED_COMPACT_WALLET_NATIVE_CAS_PASS');
});
