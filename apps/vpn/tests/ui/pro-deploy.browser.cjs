// Real loopback console and saved board. Never contact an SSH host or a worker.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {join}=require('node:path');
const {fixture}=require('./browser-fixture.cjs');
const shot=async(p,file)=>{
 if(process.env.WAYMESH_SHOT)await p.screenshot({path:join(process.env.WAYMESH_SHOT,'pro-'+file+'.png')});
};
const host=(id,name,server,ssh_port,seed)=>({id,name,server,ssh_port,fingerprint:'SHA256:'+Buffer.alloc(32,seed).toString('base64').slice(0,-1)});
const a=host('a','Oslo','8.8.4.4',22,1),b=host('b','Riga','9.9.9.9',2022,2);
const channel=(id,name,h,port,role)=>({id,name,host_id:h.id,port,role,method:'2022-blake3-aes-256-gcm'});
const entry={...channel('entry','Nordic',a,24321,'entry'),exit_id:'exit'};
const exit=channel('exit','Baltic',b,24512,'exit'),direct=channel('direct','Backup',a,24222,'direct');
const board=(channels=[direct])=>({schema:1,hosts:[a,b],channels,
 groups:[{id:'home',name:'Europe',mode:'priority',channels:channels.filter(c=>c!==exit).map(c=>c.id)}],
 rules:[{id:'primary',kind:'default',group_id:'home'},{id:'test',kind:'domain',group_id:'home',value:'demo.example'}]});
const pub='ssh-ed25519 '+Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020','hex'),
 Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','hex')]).toString('base64');
const secretA=crypto.randomUUID(),secretB=crypto.randomUUID(),privateKey=crypto.randomUUID()+'\n'+crypto.randomUUID();
const privateData=[secretA,secretB,privateKey.split('\n')[0],pub];
const clean=text=>!privateData.some(s=>text.includes(s));
const state=p=>p.evaluate(()=>api('pro'));
const idle=p=>p.waitForFunction(()=>!busy);
const ready=()=>({connection:'disconnected',active_id:null,busy:false,installations:[],worker_available:true,relay_available:true});
const response=json=>({json}),unavailable={status:502,json:{error:'Unavailable'}};
async function setup(t,plan,intercept){
 const calls=[],worker=ready(),unexpected=[];
 const ui=await fixture(t,async p=>{
  p.on('console',message=>{if(!clean(message.text()))unexpected.push('console')});
  p.on('request',req=>{
   const url=new URL(req.url());
   if(!clean(req.url())||url.search||!/^\/api\/(pro\/(access|key)|vps\/(install|preflight|dependencies))$/.test(url.pathname)
    &&!clean(req.postData()||''))unexpected.push('private data outside login');
  });
  await p.route(/\/api\/(vps|pro)(?:\/.*)?$/,async route=>{
   const req=route.request(),op=new URL(req.url()).pathname.slice(5);
   if(op==='pro')return route.continue();
   if(op==='vps')return route.fulfill(response(worker));
   const body=req.postDataJSON();
   if(op!=='pro/review')calls.push(op);
   try{
    assert.ok(req.headers().authorization?.startsWith('Bearer '));
    if(op==='pro/review'){
     assert.deepEqual(Object.keys(body),['version']);
     if(!intercept.review)return route.continue();
     return route.fulfill(intercept.review(body));
    }
    const result=await intercept(op,body,worker);
    if(!result)throw Error();
    await route.fulfill(result);
   }catch{
    // Do not emit request arguments from assertion errors in a route handler.
    unexpected.push(op);await route.fulfill(unavailable);
   }
  });
 });
 const {p,find,click,errors}=ui;
 const submit=async()=>{await find('#modal form .primary').click();await idle(p)};
 const form=async kind=>{
  await find('[data-form=pd-'+kind+']').waitFor();
  await idle(p);
  assert.equal(await p.evaluate(()=>modal.scrollWidth<=modal.clientWidth),true);
 };
 const check=async()=>{
  assert.equal(await p.evaluate(values=>values.every(s=>![document.documentElement.outerHTML,
   JSON.stringify(localStorage),JSON.stringify(sessionStorage),location.href].some(v=>v.includes(s))),privateData),true);
  assert.deepEqual(unexpected,[]);assert.deepEqual(errors,[]);
 };
 const login=async(value=secretA,key=false)=>{
  await form('pin');
  assert.equal(await find('#modal input,#modal textarea').count(),0);
  await submit();await form('login');
  if(key)await click('pd-method','private_key');
  const field=find(key?'[name=private_key]':'#modal [name=password]');
  assert.equal(await field.inputValue(),'');
  await field.fill(value);
  await check();await submit();
 };
 await p.evaluate(plan=>api('pro',{version:0,plan}),plan);
 await click('pro');await idle(p);
 return {...ui,calls,worker,check,submit,login,form};
}
function discover(body,h){
 assert.deepEqual(body,{server:h.server,ssh_port:h.ssh_port});
 return response({fingerprint:h.fingerprint});
}
test('SSH fingerprint precedes authentication, CAS save, access, explicit public key, zone and cleanup',async t=>{
 let mismatch=false,expectedCredential=secretA,keyStatus='added',version=2;
 const plan=board();
 plan.hosts=[{...a,fingerprint:''}];
 const {p,click,find,form,login,submit,check,calls,fits}=await setup(t,plan,(op,body)=>{
  if(op==='vps/discover')return mismatch?response({fingerprint:b.fingerprint}):discover(body,a);
  if(op==='pro/zone'){assert.deepEqual(body,{server:a.server});return response({source:'registry',zone:'NO'})}
  if(['pro/key','pro/access'].includes(op)){
   const {password,private_key,public_key,...guard}=body;
   assert.deepEqual(guard,{host_id:a.id,version,server:a.server,ssh_port:a.ssh_port,fingerprint:a.fingerprint});
   assert.ok(expectedCredential===privateKey?private_key===privateKey&&!password:password===secretA&&!private_key);
   if(op==='pro/key'){
    assert.ok(public_key===pub);
    return response({ok:true,status:keyStatus});
   }
   assert.equal(public_key,undefined);
   return response({ok:true});
  }
 });
 await click('language');await click('theme');
 await click('pro-access',a.id);await form('pin');
 assert.deepEqual(calls,['vps/discover']);
 assert.equal((await state(p)).plan.hosts[0].fingerprint,'');
 await shot(p,'access');await fits();
 await submit();await form('login');
 assert.equal((await state(p)).plan.hosts[0].fingerprint,a.fingerprint);
 await find('#modal [name=password]').fill(secretA);
 await click('pd-method','private_key');
 assert.equal(await find('[name=private_key]').evaluate(node=>getComputedStyle(node).webkitTextSecurity),'disc');
 await find('[name=private_key]').fill(privateKey);
 await p.keyboard.press('Escape');
 assert.equal(await find('#modal textarea').count(),0);
 assert.deepEqual(calls,['vps/discover']);
 await click('pro-access',a.id);await login();await form('finish');
 assert.match(await find('#modal').textContent(),/UID 0/);
 await submit();
 mismatch=true;
 await click('pro-key',a.id);await form('finish');
 assert.match(await find('#modal').textContent(),/не совпал/);
 assert.equal(await find('#modal input,#modal textarea').count(),0);
 await submit();mismatch=false;
 await click('pro-zone',a.id);await form('zone');await submit();
 assert.equal((await state(p)).plan.hosts[0].zone,'NO');version=3;
 await p.setViewportSize({width:375,height:790});await click('theme');await click('language');
 expectedCredential=privateKey;
 for(const [key,status] of [[pub+'\n'+pub,'invalid'],['restrict '+pub,'invalid'],['-----BEGIN OPENSSH PRIVATE KEY-----','invalid'],
    [pub+' test@example.org\n','added'],[pub,'unchanged']]){
  keyStatus=status;
  await click('pro-key',a.id);await login(privateKey,true);await form('key');await fits();
  await find('[name=approve]').check();
  await find('[name=public_key]').fill(key);
  assert.equal(await find('[name=approve]').isChecked(),false);
  const count=calls.length;
  await submit();assert.equal(calls.length,count);await check();
  await find('[name=approve]').check();await submit();await form('finish');
  assert.equal(calls.length,count+(status==='invalid'?0:1));
  assert.match(await find('#modal').textContent(),status==='invalid'?/single ssh-ed25519/:status==='added'?/Public key added/:/already present/);
  await check();await submit();
 }
 await click('pro-key',a.id);await login(privateKey,true);await form('key');
 await find('[name=public_key]').fill(pub);
 await p.evaluate(()=>location.hash='device');
 await find('#modal').waitFor({state:'hidden'});
 await p.evaluate(()=>location.hash='');await find('.pro').waitFor();
 await click('logout');await find('.auth-pro').waitFor();
 assert.equal(calls.filter(c=>c==='pro/key').length,2);
 await check();
});

test('host becomes unreachable or changes in another tab, SSH credentials never leave on conflict',async t=>{
 let offline=true;
 const {p,click,find,submit,form,calls,check}=await setup(t,board(),(op,body)=>{
  if(op==='vps/discover')return offline?unavailable:discover(body,a);
 });
 await click('pro-access',a.id);await form('finish');
 assert.match(await find('#modal').textContent(),/Cannot read/);
 await submit();offline=false;
 await click('pro-access',a.id);await form('pin');await submit();await form('login');
 await find('#modal [name=password]').fill(secretA);
 await p.evaluate(()=>{
  const timeout=AbortSignal.timeout;
  AbortSignal.timeout=ms=>{
   if(ms!==400000)return timeout.call(AbortSignal,ms);
   AbortSignal.timeout=timeout;
   return AbortSignal.abort(new DOMException('Timed out','TimeoutError'));
  };
 });
 await submit();await form('finish');
 assert.equal(await find('#modal input,#modal textarea').count(),0);
 await check();await submit();
 await click('pro-key',a.id);await form('pin');await submit();await form('login');
 assert.equal(await find('#modal [name=password]').inputValue(),'');
 await find('#modal [name=password]').fill(secretA);
 await p.evaluate(async()=>api('pro',await api('pro')));
 await submit();await form('finish');
 assert.match(await find('#modal').textContent(),/changed/);
 assert.deepEqual(calls,Array(3).fill('vps/discover'));
 await submit();await find('.p-warning').waitFor();await check();
});

// Model only the steps and identities. Every mutation consumes a fresh review.
// Unknown routes, login reuse, exits in probes and silent package changes fail.
function journal(channels){
 const plan=board(channels),order=[exit,direct,entry].filter(c=>channels.includes(c));
 const rows=order.map(c=>({channel_id:c.id,host_id:c.host_id,role:c.role,action:'create',
  depends_on:c.exit_id||null,installation_id:null,setup_id:null,source:c===exit?a.server:null,exit_id:null}));
 const step=c=>rows.find(s=>s.channel_id===c.id);
 const confirmed=(c,id=crypto.randomUUID())=>{
  Object.assign(step(c),{action:'keep',setup_id:null,installation_id:id});
  if(c===exit)step(entry).exit_id=id;
  return id;
 };
 const settings={index:0,missing:false,fail:'',conflict:false,badReply:false,plan,step,confirmed};
 let reviewed=false;
 const connection=()=>plan.groups[0].channels.every(id=>rows.some(s=>s.channel_id===id&&s.action==='keep'))?
  {group_id:'home',mode:'priority',ids:plan.groups[0].channels.map(id=>rows.find(s=>s.channel_id===id).installation_id)}:null;
 const intercept=(op,body,worker)=>{
  assert.ok(reviewed);reviewed=false;
  if(op==='vps/connect'||op==='vps/pool'){
   const {ids,mode}=connection(),pro={version:1,group_id:'home'};
   assert.deepEqual(body,ids.length>1?{ids,mode,pro}:{id:ids[0],pro});
   assert.equal(op,ids.length>1?'vps/pool':'vps/connect');
   if(settings.fail===op)return unavailable;
   worker.active_id=ids[0];worker.connection='outage';
   return response({ok:true});
  }
  const c=order[settings.index],s=step(c),h=c===exit?b:a;
  if(op==='vps/discover')return discover(body,h);
  const {password,private_key,...data}=body;
  const pro={version:1,channel_id:c.id,action:s.action};
  const base={pro,server:h.server,ssh_port:h.ssh_port,fingerprint:h.fingerprint};
  const {role,port,method}=c;
  const route=c===exit?{source:a.server}:c===entry?{exit_id:step(exit).installation_id}:{};
  if(op==='vps/save-plan'){
   assert.equal(s.action,'create');
   assert.equal(password||private_key,undefined);
   if(c===entry)assert.ok(route.exit_id);
   assert.deepEqual(data,{...base,channels:[{port,method}],setup:{device:false,batch:false,role,...route}});
   s.action='resume';s.setup_id=crypto.randomUUID();
   return response({id:s.setup_id});
  }
  if(op==='vps/probe'){
   assert.notEqual(c,exit);
   assert.deepEqual(body,{pro,id:s.installation_id});
   confirmed(c,s.installation_id);settings.index++;
   return response({ok:true});
  }
  assert.ok(!private_key&&password===(c===exit?secretB:secretA));
  if(op==='vps/preflight'){
   assert.deepEqual(data,{...base,ports:[port],...(c===exit?route:{})});
   if(settings.fail===op)return unavailable;
   if(c===exit&&s.action==='keep')settings.index++;
   const state=settings.missing?'unknown':settings.conflict?'conflict':s.action==='resume'?'free':'owned';
   return response({os:'debian',systemd:true,x86_64:true,root:true,busy:false,paths:true,space:true,
    apt:true,indexes:false,missing:settings.missing?['ss']:[],packages:settings.missing?['iproute2']:[],
    ports:[{port,state,firewall:'unknown'}],suggested:[]});
  }
  assert.equal(s.action,'resume');
  if(op==='vps/dependencies'){
   assert.ok(settings.missing);
   assert.deepEqual(data,{...base,plan_id:s.setup_id||s.installation_id,packages:['iproute2'],refresh_indexes:true});
   settings.missing=false;
   return response({ok:true});
  }
  if(op==='vps/install'){
   assert.deepEqual(data,{...base,port,method,device:false,role,...route,
    ...(s.setup_id?{setup_id:s.setup_id}:{resume_id:s.installation_id})});
   if(settings.fail===op)return unavailable;
   settings.index++;
   const id=confirmed(c,s.installation_id||undefined);
   return response({id:settings.badReply?crypto.randomUUID():id});
  }
 };
 intercept.review=body=>{
  assert.deepEqual(body,{version:1});reviewed=true;
  return response({version:1,saved:true,valid:true,issues:[],steps:rows,preview:['test'],extra:[extra],connection:connection()});
 };
 const extra=crypto.randomUUID();
 return {plan,step,confirmed,settings,intercept,extra};
}
test('B before A, verify existing service, opt in to APT, checkpoint UUIDs and guarded pool with separate UAC',async t=>{
 const j=journal([entry,exit,direct]);
 j.settings.missing=true;
 j.confirmed(direct);j.step(direct).action='verify';
 const {p,find,click,form,login,submit,calls,check,fits,worker}=await setup(t,j.plan,j.intercept);
 worker.installations.push({id:j.extra,server:b.server,port:34567});
 await click('pro-review');await idle(p);
 assert.ok((await find('.pro').textContent()).includes(b.server+':34567'));
 assert.deepEqual(calls,[]);
 await click('pro-deploy');await login(secretB);await form('packages');
 assert.deepEqual(calls,['vps/discover','vps/save-plan','vps/preflight']);
 await find('[name=approve]').check();await submit();
 assert.equal(calls.length,3);
 await find('[name=refresh_indexes]').check();await submit();await form('install');
 assert.deepEqual(calls.slice(3),['vps/dependencies','vps/preflight']);
 await shot(p,'deploy');
 await submit();await login();await form('probe');
 await submit();await login();await form('install');
 await p.setViewportSize({width:375,height:812});await fits();
 await submit();await form('complete');
 assert.deepEqual(calls.slice(5),['vps/install','vps/discover','vps/preflight','vps/probe',
  'vps/discover','vps/save-plan','vps/preflight','vps/install']);
 await submit();await form('connect');await fits();
 assert.match(await find('#modal').textContent(),/UAC/);
 assert.match(await find('#modal').textContent(),/previews only/);
 assert.ok(!calls.includes('vps/pool'));
 j.settings.fail='vps/pool';
 await submit();await form('finish');
 assert.match(await find('#modal').textContent(),/Check Windows consent/);
 assert.doesNotMatch(await find('#modal').textContent(),/4 \/ 3/);
 await submit();j.settings.fail='';
 await click('pro-connect');await form('connect');
 assert.equal(calls.filter(op=>op==='vps/pool').length,1);
 await submit();
 await find('.tunnel-wait').waitFor();
 assert.equal(calls.at(-1),'vps/pool');
 assert.equal(await find('[data-action=vpn-disconnect]').getAttribute('data-value'),j.step(entry).installation_id);
 await check();
});
test('A mismatched exit source or stale entry stops before SSH or a pool request',async t=>{
 const j=journal([entry,exit]);
 j.step(exit).source=b.server;
 const {p,find,click,form,submit,calls,check}=await setup(t,j.plan,j.intercept);
 await click('pro-review');await idle(p);await click('pro-deploy');await form('finish');
 assert.match(await find('#modal').textContent(),/changed/);
 j.step(exit).source=a.server;
 j.confirmed(exit);j.confirmed(entry);
 await submit();
 await click('pro-connect');await form('connect');
 j.step(entry).exit_id=crypto.randomUUID();
 await submit();await form('finish');
 assert.match(await find('#modal').textContent(),/changed/);
 assert.deepEqual(calls,[]);
 await check();
});
test('failed pinned checks stop, resume only the recorded ID after login, require explicit single Connect',async t=>{
 const j=journal([direct]);
 Object.assign(j.step(direct),{action:'resume',installation_id:crypto.randomUUID()});
 j.settings.fail='vps/preflight';
 const {p,click,find,form,login,submit,calls,check,password,worker}=await setup(t,j.plan,j.intercept);
 await click('language');await click('theme');
 await click('pro-review');await idle(p);await click('pro-deploy');
 await login();await form('finish');
 assert.deepEqual(calls,['vps/discover','vps/preflight']);
 await submit();j.settings.fail='';j.settings.conflict=true;
 await click('pro-deploy');await login();await form('finish');
 assert.match(await find('#modal').textContent(),/Конфликт/);
 await submit();j.settings.conflict=false;
 await click('pro-deploy');await login();await form('install');
 await p.keyboard.press('Escape');
 await click('logout');
 await find('[name=password]').fill(password);await find('.auth-pro').click();
 await find('.pro').waitFor({timeout:15000});
 await click('pro-review');await idle(p);await click('pro-deploy');
 await login();await form('install');await submit();await form('complete');
 await click('pd-finish');await idle(p);
 assert.deepEqual(calls,Array(4).fill(['vps/discover','vps/preflight']).flat().concat('vps/install'));
 worker.worker_available=false;
 await click('pro-connect');await form('connect');await submit();await form('finish');
 assert.equal(calls.at(-1),'vps/install');
 await submit();worker.worker_available=true;
 await click('pro-connect');await form('connect');await submit();
 await find('.tunnel-wait').waitFor();
 assert.equal(calls.at(-1),'vps/connect');
 await check();
});
test('saved records drift before install or disagree with the reply, no next host or connect request',async t=>{
 const j=journal([entry,exit]);
 const {p,click,find,form,login,submit,calls,check}=await setup(t,j.plan,j.intercept);
 await click('pro-review');await idle(p);await click('pro-deploy');
 await login(secretB);await form('install');
 j.step(exit).setup_id=crypto.randomUUID();
 await submit();await form('finish');
 assert.match(await find('#modal').textContent(),/changed/);
 assert.deepEqual(calls,['vps/discover','vps/save-plan','vps/preflight']);
 await submit();j.settings.fail='vps/install';
 await click('pro-deploy');await login(secretB);await form('install');await submit();await form('finish');
 assert.match(await find('#modal').textContent(),/unconfirmed/);
 assert.deepEqual(calls.slice(3),['vps/discover','vps/preflight','vps/install']);
 await submit();j.settings.fail='';j.settings.badReply=true;
 await click('pro-deploy');await login(secretB);await form('install');await submit();await form('finish');
 assert.match(await find('#modal').textContent(),/changed/);
 assert.deepEqual(calls.slice(6),['vps/discover','vps/preflight','vps/install']);
 await check();
});
test('retained B receives only SSH inventory, retained A gets a direct probe',async t=>{
 const j=journal([entry,exit]);
 j.confirmed(exit);j.confirmed(entry);
 const {p,click,form,login,submit,calls,check}=await setup(t,j.plan,j.intercept);
 await click('pro-review');await idle(p);await click('pro-deploy');
 await login(secretB);await login();await form('probe');
 await submit();await form('complete');await click('pd-finish');await idle(p);
 assert.deepEqual(calls,['vps/discover','vps/preflight','vps/discover','vps/preflight','vps/probe']);
 await check();
});
