import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,symlinkSync,linkSync,chmodSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {readPublicLabFile} from '../../scripts/v3-wan-original-run-material-review.mjs';

test('export reads exact owned bounded public file descriptor and refuses aliases',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zephyr-export-'));
 try{
   const p=join(dir,'material.json');
   writeFileSync(p,'public',{mode:0o600});
   assert.equal(readPublicLabFile(dir,'material.json',6).toString(),'public');
   assert.throws(()=>readPublicLabFile(dir,'material.json',5));
   assert.throws(()=>readPublicLabFile(dir,'../material.json',6));
   writeFileSync(join(dir,'voter.seed'),'private',{mode:0o600});
   assert.throws(()=>readPublicLabFile(dir,'voter.seed',100));
   symlinkSync('voter.seed',join(dir,'client.pub'));
   assert.throws(()=>readPublicLabFile(dir,'client.pub',100));
   linkSync(p,join(dir,'history.json'));
   assert.throws(()=>readPublicLabFile(dir,'material.json',100));
   rmSync(join(dir,'history.json'));
   chmodSync(p,0o644);
   assert.throws(()=>readPublicLabFile(dir,'material.json',100));
   chmodSync(p,0o600);
   writeFileSync(p,'');
   assert.throws(()=>readPublicLabFile(dir,'material.json',100));
 }finally{rmSync(dir,{recursive:true,force:true});}
});
