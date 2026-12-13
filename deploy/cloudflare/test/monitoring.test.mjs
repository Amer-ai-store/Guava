import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import worker from '../src/worker.mjs';

// In-process Worker + SQLite fixtures only. No network or external credentials.
function fixture(t){
 const db=new DatabaseSync(':memory:');
 t.after(()=>db.close());
 for(const file of ['0001_control.sql','0002_history_index.sql']){
  db.exec(readFileSync(new URL('../migrations/'+file,import.meta.url),'utf8'));
 }
 const DB={
  prepare(sql){
   const stmt=db.prepare(sql);
   return {bind(...args){
    return {first:()=>stmt.get(...args),all:()=>({results:stmt.all(...args)}),
     run:()=>stmt.columns().length?{results:stmt.all(...args)}:{meta:stmt.run(...args)}};
   }};
  },
  batch(stmts){
   db.exec('BEGIN');
   try{const results=stmts.map(s=>s.run());db.exec('COMMIT');return results;}
   catch(error){db.exec('ROLLBACK');throw error;}
  }
 };
 const env={DB};
 for(const k of ['TRUSTSOFT_API_TOKEN','TRUSTSOFT_ADMIN_TOKEN','TRUSTSOFT_AGENT_TOKEN','SESSION_SIGNING_KEY'])env[k]=crypto.randomUUID();
 const request=(path,headers={},body)=>worker.fetch(new Request('https://example.test/api/'+path,
  {headers,...(body?{method:'POST',body:JSON.stringify(body)}:{})}),env);
 async function login(admin=false,central=false){
  const headers=central?{Origin:'https://amer-ai-store.github.io','X-TrustSoft-Client':'central'}:{};
  const response=await request(admin?'admin/login':'login',headers,{token:admin?env.TRUSTSOFT_ADMIN_TOKEN:env.TRUSTSOFT_API_TOKEN});
  assert.equal(response.status,200);
  return central?{...headers,Authorization:'Bearer '+(await response.json()).session}:
   {Cookie:response.headers.get('set-cookie').split(';')[0]};
 }
 async function probe(ok){
  const id=crypto.randomUUID(),lease=crypto.randomUUID(),ts=Date.now()/1000;
  db.prepare('INSERT OR REPLACE INTO agent(id,last_seen) VALUES(?,?)').run('JAWAFFASVR',ts);
  db.prepare('INSERT INTO jobs(id,action,status,lease,created,expires) VALUES(?,?,?,?,?,?)').run(id,'sql_probe','running',lease,ts,ts+30);
  const sql=ok?{state:'verified_read',identity:{server_name:'JAWAFFASVR',database_name:'Jawafa_DB'}}:{state:'failed'};
  const response=await request('agent/result',{Authorization:'Bearer '+env.TRUSTSOFT_AGENT_TOKEN},{id,lease,output:{execution_ok:ok,sql}});
  assert.equal(response.status,200);
 }
 return {db,request,probe,login};
}
test('SQL health separates agent state, unverified reads, stale results and recovery',async t=>{
 const {db,request,probe,login}=fixture(t);
 const admin=await login(true);
 const health=async code=>{
  const res=await request('health',admin);assert.equal(res.status,code);
  const state=await res.json();assert.ok(!('data' in state));return state;
 };
 assert.equal((await health(503)).reason,'agent_never_seen');
 await probe(true);
 const success=await health(200);assert.ok(success.last_success);assert.equal(success.reports,'unmapped');
 db.exec('UPDATE agent SET last_seen=last_seen-180');
 assert.equal((await health(503)).reason,'agent_offline');
 await probe(false);await probe(false);
 const failed=await health(503);
 assert.equal(failed.reason,'sql_unverified');assert.equal(failed.agent_online,true);
 assert.equal(failed.last_success,success.last_success);assert.equal(failed.failures,2);
 assert.equal((await (await request('snapshot',admin)).json()).data,null);
 assert.deepEqual((await (await request('control/state',admin)).json()).health,failed);
 await probe(true);
 assert.equal((await health(200)).failures,0);
 db.exec("UPDATE metadata SET value=json_set(value,'$.at',json_extract(value,'$.at')-180) WHERE key='latest_sql'");
 assert.equal((await health(503)).reason,'sql_stale');
});
for(const central of [true,false])test('existing reader and admin routes with '+(central?'central portal':'same origin'),async t=>{
 const {login,request}=fixture(t);
 const reader=await login(false,central),admin=await login(true,central);
 for(const headers of [reader,admin]){
  assert.equal((await request('snapshot',headers)).status,200);
  assert.equal((await request('health',headers)).status,503);
 }
 assert.equal((await request('control/state',reader)).status,403);
 assert.equal((await request('control/state',admin)).status,200);
 const send=headers=>request('control/jobs',{...headers,'X-TrustSoft-Action':'1'},{action:'sql_probe'});
 assert.equal((await send(reader)).status,403);
 assert.equal((await send(admin)).status,202);
 assert.equal((await (await send(admin)).json()).deduplicated,true);
});
