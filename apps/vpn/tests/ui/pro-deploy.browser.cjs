// Real loopback console and saved board. Never contact an SSH host or a worker.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {join}=require('node:path');
const {fixture,fulfillVps}=require('./browser-fixture.cjs');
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
const bearer=crypto.randomUUID();
const privateData=[secretA,secretB,privateKey.split('\n')[0],pub,bearer];
const clean=text=>!privateData.some(s=>text.includes(s));
const state=p=>p.evaluate(()=>api('pro'));
const idle=p=>p.waitForFunction(()=>!busy);
const ready=()=>({connection:'disconnected',active_id:null,busy:false,installations:[],trial_pending:[],worker_available:true,relay_available:true});
const response=json=>({json}),unavailable={status:502,json:{error:'Unavailable'}};
async function setup(t,plan,intercept){
 const calls=[],worker=ready(),unexpected=[];
 const ui=await fixture(t,async p=>{
  p.on('console',message=>{if(!clean(message.text()))unexpected.push('console')});
  p.on('request',req=>{
   const url=new URL(req.url());
   if(!clean(req.url())||url.search||!/^\/api\/(pro\/(access|key)|vps\/(install|preflight|dependencies|trial|trial-options|trial-cleanup|change|reconcile))$/.test(url.pathname)
    &&!clean(req.postData()||''))unexpected.push('private data outside login');
  });
  await p.route(/\/api\/(vps|pro)(?:\/.*)?$/,async route=>{
   const req=route.request(),op=new URL(req.url()).pathname.slice(5);
   if(op==='pro')return route.continue();
   if(op==='vps')return fulfillVps(route,worker);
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
function journal(channels,saved){
 const {plan=board(channels),version=1}=saved||{},group_id=plan.groups[0].id;
 const order=[exit,...channels.filter(c=>c.role==='direct'),entry].filter(c=>channels.includes(c));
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
  {group_id,mode:'priority',ids:plan.groups[0].channels.map(id=>rows.find(s=>s.channel_id===id).installation_id)}:null;
 const intercept=(op,body,worker)=>{
  assert.ok(reviewed);reviewed=false;
  if(op==='vps/connect'||op==='vps/pool'){
   const {ids,mode}=connection(),pro={version,group_id};
   assert.deepEqual(body,ids.length>1?{ids,mode,pro}:{id:ids[0],pro});
   assert.equal(op,ids.length>1?'vps/pool':'vps/connect');
   if(settings.fail===op)return unavailable;
   worker.active_id=ids[0];worker.connection='outage';
   return response({ok:true});
  }
  const c=order[settings.index],s=step(c),h=c===exit?b:a;
  if(op==='vps/discover')return discover(body,h);
  const {password,private_key,...data}=body;
  const pro={version,channel_id:c.id,action:s.action};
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
   assert.deepEqual(data,{...base,ports:[port],...(!ss.includes(method)?{engine_channels:[{port,method}]}:{}),...(c===exit?route:{})});
   if(settings.fail===op)return unavailable;
   if(c===exit&&s.action==='keep')settings.index++;
   const state=settings.missing?'unknown':settings.conflict?'conflict':s.action==='resume'?'free':'owned';
   return response({os:'debian',systemd:true,x86_64:true,root:true,busy:false,paths:true,space:true,
    apt:true,indexes:false,missing:settings.missing?['ss']:[],packages:settings.missing?['iproute2']:[],
    ports:[{port,state,firewall:settings.firewall||'unknown'}],suggested:[]});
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
  assert.deepEqual(body,{version});reviewed=true;
  return response({version,saved:true,valid:true,issues:[],steps:rows,extra:saved?[]:[extra],preview:saved?[]:['test'],connection:connection()});
 };
 const extra=crypto.randomUUID();
 return {plan,step,confirmed,settings,intercept,extra};
}
test('B before A, verify existing service, opt in to APT, checkpoint UUIDs and guarded pool with separate UAC',async t=>{
 const tls={...direct,method:'vless-tls'};
 const j=journal([entry,exit,tls]);
 j.settings.missing=true;
 j.confirmed(direct);j.step(direct).action='verify';
 const {p,find,click,form,login,submit,calls,check,fits,worker}=await setup(t,j.plan,j.intercept);
 worker.installations.push({id:j.extra,server:b.server,port:34567,change_pending:null});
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
 assert.match(await find('#modal').textContent(),/TCP \+ XUDP/);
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

const ss=[direct.method,'2022-blake3-aes-128-gcm','2022-blake3-chacha20-poly1305'];
const tls='vless-tls';
const target={server:a.server,ssh_port:a.ssh_port,fingerprint:a.fingerprint};
const emptyPlan=()=>({schema:1,hosts:[{...a,fingerprint:''}],channels:[],groups:[],rules:[]});
const row=(ui,i,field)=>ui.find('[data-lab-row="'+i+'"] [data-lab="'+field+'"]');
const hint=(ui,i)=>ui.find('[data-lab-row="'+i+'"] [data-lab-hint]').textContent();
const checks=['vps/discover',...Array(3).fill('vps/trial-options')];
const startup=async ui=>{
 await ui.click('pro-channel','');
 assert.equal(await ui.find('[name=auto]').isChecked(),true);
 assert.equal(await ui.find('[name=method]').isVisible(),false);
 const preview=await ui.find('#pro-transport .lab-preview').textContent();
 for(const method of ui.worker.methods)assert.equal(preview.includes(method.label),method.auto);
 assert.match(preview,/160 (MiB|МиБ)/);
 await ui.submit();await ui.login();
};
function comparison(override={}){
 const requests=[],options=[],credentials=[],pro={host_id:a.id,version:override.version||2};
 const handle=async(op,body,worker)=>{
  if(op==='vps/discover')return discover(body,a);
  const {password,private_key,...input}=body;
  credentials.push(password===secretA?'first':password===secretB?'second':'invalid');
  assert.ok([secretA,secretB].includes(password)&&!private_key);
  if(op==='vps/trial-options'){
   const {port,method,...guard}=input;
   assert.deepEqual(guard,{...target,pro});
   assert.ok(Number.isInteger(port)&&port>=1024&&port!==a.ssh_port&&worker.methods.some(c=>c.method===method));
   if(!options.length)assert.deepEqual({port,method},{port:override.port||24465,method:override.method||ss[0]});
   options.push({port,method});
   const free=port=>({port,state:'free',firewall:'unknown'});
   const defaults={ports:[free(port)],suggested:[20000,20001,20002,20003,20004].filter(n=>n!==port).map(free)};
   return response({os:'debian',systemd:true,x86_64:true,root:true,busy:false,paths:true,space:true,
    apt:true,indexes:false,missing:[],packages:[],...defaults,...override.options?.(port,method,defaults)});
  }
  if(op==='vps/trial-cleanup'){
   assert.deepEqual(input,{...target,id:worker.trial_pending[0].id});
   assert.ok(password===secretB);
   worker.trial_pending=[];
   return response({ok:true,cleanup_confirmed:true});
  }
  const {channels,index,...guard}=input;
  assert.equal(op,'vps/trial');
  assert.deepEqual(guard,{...target,pro});
  requests.push({channels,index});
  const score=index<4?[75,null,43,32][index]:100+index,result={...channels[index],id:crypto.randomUUID(),cleanup_confirmed:true,
   tcp_ms:score==null?42:score-3,udp_ms:score,median_ms:score};
  if(override.trial)return override.trial(worker,result,index);
  return response({cleanup_confirmed:true,results:[result]});
 };
 return {handle,requests,credentials,options};
}
test('Auto trials on a new host pin before login, save a real priority pool and deploy only after approval',async t=>{
 const mock=comparison();
 let deployment;
 const handle=(...args)=>(deployment?.intercept||mock.handle)(...args);
 const ui=await setup(t,emptyPlan(),handle);
 const {p,click,find,submit,form,check,fits,calls}=ui;
 await click('theme');await click('language');
 await startup(ui);await form('lab');
 assert.deepEqual(calls,[...checks,...Array(4).fill('vps/trial')]);
 assert.deepEqual(mock.options,[ss[0],tls,'hysteria2'].map(method=>({port:24465,method})));
 const channels=[ss[0],tls,'hysteria2','wireguard'].map((method,i)=>({port:[24465,20000,20001,20002][i],method}));
 assert.deepEqual(mock.requests,channels.map((_,index)=>({channels,index})));
 const before=await state(p);
 assert.equal(before.version,2);
 assert.equal(before.plan.hosts[0].fingerprint,a.fingerprint);
 assert.equal(before.plan.channels.length,0);
 assert.deepEqual(await find('[data-lab=use]').evaluateAll(el=>el.map(e=>e.value)),['backup','','backup','primary']);
 assert.match(await find('#modal').textContent(),/Очистка подтверждена/);
 assert.match(await find('#modal').textContent(),/XUDP/);
 await check();await fits();await shot(p,'lab');
 await row(ui,0,'use').selectOption('primary');
 await row(ui,3,'use').selectOption('backup');
 await row(ui,1,'use').selectOption('backup');
 assert.equal(await find('#modal .primary').isDisabled(),true);
 await row(ui,1,'use').selectOption('');
 await row(ui,2,'port').fill('24000');
 assert.equal(await row(ui,2,'use').inputValue(),'');
 assert.doesNotMatch(await find('[data-lab-row="2"] .lab-result').textContent(),/43/);
 await p.setViewportSize({width:340,height:760});
 await form('lab');await fits();await submit();
 const {plan,version}=await state(p);
 assert.equal(version,3);assert.equal(plan.channels.length,2);
 assert.deepEqual(plan.channels.map(({port,method})=>({port,method})),[channels[0],channels[3]]);
 assert.ok(plan.channels.every(c=>c.role==='direct'&&c.host_id===a.id));
 assert.deepEqual(plan.groups[0].channels,plan.channels.map(c=>c.id));
 assert.equal(plan.groups[0].mode,'priority');
 assert.equal(plan.rules[0].group_id,plan.groups[0].id);
 await click('pro-review');await idle(p);
 assert.equal(await find('[data-status=create]').count(),2);
 assert.equal(await find('[data-action=pro-deploy]').isEnabled(),true);
 await fits();await check();
 // Keep the real saved draft and local review. Only simulate the later
 // checkpoints and confirmations that would require real services.
 const approved=await p.evaluate(version=>api('pro/review',{version}),version);
 deployment=journal(plan.channels,{plan,version});
 assert.deepEqual(deployment.intercept.review({version}).json,approved);
 handle.review=deployment.intercept.review;
 const start=calls.length;
 await click('pro-deploy');
 for(const channel of plan.channels){
  await ui.login();await form('install');
  assert.ok((await find('#modal').textContent()).includes(String(channel.port)));
  await submit();
 }
 await form('complete');
 const sequence=['vps/discover','vps/save-plan','vps/preflight','vps/install'];
 assert.deepEqual(calls.slice(start),[...sequence,...sequence]);
 assert.equal(deployment.settings.index,2);
 await check();
});
test('Pro uses the owner catalog for direct channels, cascades and explicit full trials',async t=>{
 const mock=comparison({version:1,port:direct.port,method:'tuic'});
 const ui=await setup(t,board(),mock.handle);
 const {p,find,click,login,form,check,fits,worker,calls}=ui;
 const ids=worker.methods.map(c=>c.method);
 assert.equal(ids.length,13);
 await click('language');await idle(p);
 await click('pro-channel',direct.id);
 const choices=()=>find('[name=method] option').evaluateAll(options=>options.map(o=>o.value));
 assert.deepEqual(await choices(),ids);
 assert.match(await find('[name=method] [value=sail]').textContent(),/экспериментальный/);
 for(const role of ['entry','exit']){
  await find('[name=role]').selectOption(role);
  assert.deepEqual(await choices(),ss);
 }
 await find('[name=role]').selectOption('direct');
 await find('[name=method]').selectOption('tuic');
 assert.match(await find('#pro-transport').textContent(),/UDP.*QUIC.*UUIDv4/);
 await click('pro-trial');await login();await form('lab');
 const test=find('[data-action=pd-trial]');
 assert.equal(await find('[data-lab-row]').count(),5);
 assert.match(await test.textContent(),/Проверить выбранные/);
 await find('[data-lab=all]').click();
 assert.equal(await find('[data-lab-row]').count(),13);
 const preview=find('.lab-preview');
 const visibleCost=async()=>{
  assert.ok(await p.evaluate(()=>{
   const modal=document.querySelector('#modal'),bounds=modal.getBoundingClientRect();
   return ['.lab-preview','[data-action=pd-trial]'].every(selector=>{
    const node=modal.querySelector(selector),r=node.getBoundingClientRect();
    return r.width>0&&r.height>0&&r.top>=Math.max(0,bounds.top)&&r.bottom<=Math.min(innerHeight,bounds.bottom)&&
     r.left>=Math.max(0,bounds.left)&&r.right<=Math.min(innerWidth,bounds.right)&&
     [r.top+5,r.top+r.height/2,r.bottom-5].every(y=>node.contains(document.elementFromPoint(r.left+r.width/2,y)));
   });
  }),'Trial button and upload estimate must both be fully visible inside the dialog');
 };
 assert.match(await preview.textContent(),/Отправка на VPS · 520 МиБ/);
 assert.match(await preview.textContent(),/Sail\/1.*экспериментальный/);
 assert.equal(await test.textContent(),'Проверить все');
 await fits();await visibleCost();await shot(p,'catalog');
 await row(ui,12,'test').uncheck();
 assert.match(await preview.textContent(),/480 МиБ/);
 assert.equal(await test.textContent(),'Проверить выбранные');
 await row(ui,12,'test').check();
 assert.equal(await test.textContent(),'Проверить все');
 assert.deepEqual(calls,checks);
 assert.deepEqual(mock.options,['tuic',ss[0],tls].map(method=>({port:direct.port,method})));
 await p.setViewportSize({width:340,height:760});
 await form('lab');await fits();
 await find('#modal').evaluate(node=>node.scrollTop=0);
 await visibleCost();await shot(p,'catalog-mobile');
 await test.click();await find('#pd-selection').waitFor();
 const channels=mock.requests[0].channels;
 assert.deepEqual(channels.map(c=>c.method),ids);
 assert.ok(new Set(channels.map(c=>c.port)).size<ids.length);
 assert.deepEqual(mock.requests,channels.map((_,index)=>({channels,index})));
 assert.ok(await find('[data-lab=use]').evaluateAll(list=>list.filter(o=>o.value).length<=6));
 assert.equal((await state(p)).version,1);
 await check();
});
test('Pro reads the Auto flags and upload size again before login, and rejects broken status',async t=>{
 const mock=comparison({version:1,method:'tuic'});
 const ui=await setup(t,board(),mock.handle);
 const {p,click,find,submit,form,check,worker}=ui;
 await click('pro-channel','');
 worker.methods=worker.methods.map(c=>({...c,auto:['tuic','http'].includes(c.method)}));
 worker.relay_bytes=12345;
 await submit();await form('pin');await submit();await form('login');
 const preview=await find('.lab-preview').textContent();
 assert.match(preview,/Upload to VPS · 24690 bytes/);
 assert.match(preview,/TUIC · HTTP CONNECT/);
 assert.doesNotMatch(preview,/WireGuard/);
 assert.equal(mock.requests.length,0);
 await find('#modal [name=password]').fill(secretA);await submit();await form('lab');
 assert.deepEqual(mock.requests.map(r=>r.index),[0,1]);
 assert.deepEqual(mock.requests[0].channels,[{port:24465,method:'tuic'},{port:20000,method:'http'}]);
 await p.keyboard.press('Escape');
 worker.relay_bytes=-1;
 await click('pro-review');await idle(p);
 assert.equal(await find('[data-action=pro-deploy]').isDisabled(),true);
 await click('pro-board');
 assert.equal(await find('[data-action=pro-channel][data-value=""]').isDisabled(),true);
 await check();
});
test('Auto keeps usable TCP-only or UDP-only alternatives without starting a reduced comparison',async t=>{
 let allowed='tcp';
 const mock=comparison({version:1,options:portOptions});
 const ui=await setup(t,board(),mock.handle);
 const {p,find,click,form,worker,check}=ui;
 function portOptions(port,method){
  const socket=worker.methods.find(m=>m.method===method).transport;
  return {ports:[{port,state:'free',firewall:socket===allowed?'allowed':'restricted'}],suggested:[]};
 }
 for(allowed of ['tcp','udp']){
  const before=mock.requests.length;
  await startup(ui);await form('lab');
  assert.equal(mock.requests.length,before);
  assert.match(await find('#modal [role=alert]').first().textContent(),/No trial started/);
  assert.match(await hint(ui,0),/UFW TCP \+ UDP · Review rules/);
  const auto=worker.methods.filter(m=>m.auto);
  for(const [i,m] of auto.entries()){
   assert.equal(await row(ui,i,'test').isChecked(),m.transport===allowed);
   assert.equal(await row(ui,i,'port').inputValue(),'24465');
   if(i)assert.ok((await hint(ui,i)).includes('UFW '+m.transport.toUpperCase()+' · '+(m.transport===allowed?'Allowed':'Review rules')));
  }
  assert.equal(await find('#modal .primary').count(),0);
  await click('pd-trial');await find('#pd-selection').waitFor();
  const channels=auto.filter(m=>m.transport===allowed).map(m=>({method:m.method,port:24465}));
  assert.deepEqual(mock.requests.slice(before),channels.map((_,index)=>({channels,index})));
  await p.keyboard.press('Escape');
 }
 assert.deepEqual((await state(p)).plan,board());
 await check();
});
test('Changing the relay size after the login preview prevents the first trial and a stale save',async t=>{
 const mock=comparison({version:1});
 const ui=await setup(t,board(),mock.handle);
 const {p,click,worker,check,submit,find,form,calls}=ui;
 await click('pro-channel','');await submit();await form('pin');await submit();await form('login');
 worker.relay_bytes=40*1024**2+1;
 await find('#modal [name=password]').fill(secretA);await submit();await form('finish');
 assert.match(await find('#modal').textContent(),/upload size changed/);
 assert.deepEqual(calls,['vps/discover']);
 worker.relay_bytes--;await submit();
 await startup(ui);await form('lab');
 worker.methods=worker.methods.filter(c=>c.method!=='wireguard');
 await submit();
 assert.match(await find('#problem').textContent(),/Methods changed/);
 assert.equal((await state(p)).version,1);
 await check();
});
test('A missing catalog after the SSH pin checkpoint stops Auto before root login',async t=>{
 const mock=comparison();
 const {p,click,find,submit,form,check,worker,calls}=await setup(t,emptyPlan(),mock.handle);
 await click('pro-channel','');await submit();await form('pin');
 worker.methods=null;
 await submit();await form('finish');
 assert.equal(await find('#modal [name=password]').count(),0);
 assert.deepEqual(calls,['vps/discover']);
 assert.equal((await state(p)).plan.hosts[0].fingerprint,a.fingerprint);
 await check();
});
test('Manual mixed channels and trial subsets preserve existing entry, exit, primary ID, other groups and domain rules',async t=>{
 const plan=board([entry,exit,direct]);
 plan.groups.push({id:'extra',name:'Custom',mode:'quality',channels:[direct.id]});
 const mock=comparison({version:1,port:direct.port,method:tls});
 const ui=await setup(t,plan,mock.handle);
 const {p,click,find,submit,form,login,check,calls}=ui;
 await click('pro-channel',direct.id);
 await find('[name=method]').selectOption(tls);
 await click('pro-trial');await login();await form('lab');
 assert.deepEqual(calls,checks);
 assert.equal(await row(ui,0,'protocol').inputValue(),tls);
 await row(ui,1,'test').uncheck();
 await row(ui,2,'port').fill('25001');
 await row(ui,3,'test').uncheck();
 await click('pd-trial');await p.locator('#pd-selection').waitFor();
 assert.deepEqual(mock.requests.map(r=>r.index),[0,1]);
 assert.deepEqual(mock.requests[0].channels,[{port:direct.port,method:tls},{port:25001,method:'hysteria2'}]);
 await submit();
 let saved=(await state(p)).plan;
 assert.deepEqual(saved.groups,plan.groups);assert.deepEqual(saved.rules,plan.rules);
 assert.deepEqual(saved.channels,[entry,exit,{...direct,method:tls}]);
 await click('pro-channel',direct.id);await click('pro-manual');await form('lab');
 assert.equal(await row(ui,0,'protocol').inputValue(),tls);
 await row(ui,1,'protocol').selectOption(ss[0]);await row(ui,1,'cipher').selectOption(ss[2]);
 await row(ui,1,'port').fill(String(entry.port));await submit();
 await find('#problem:not(:empty)').waitFor();
 await row(ui,1,'port').fill('26500');await submit();
 saved=(await state(p)).plan;
 assert.deepEqual(saved.channels.slice(0,3),[entry,exit,{...direct,method:tls}]);
 assert.equal(saved.channels[3].method,ss[2]);
 assert.deepEqual(saved.groups[0].channels,[entry.id,direct.id,saved.channels[3].id]);
 assert.deepEqual(saved.groups[1],plan.groups[1]);assert.deepEqual(saved.rules,plan.rules);
 assert.deepEqual(calls,[...checks,'vps/trial-options','vps/trial','vps/trial']);
 assert.deepEqual(mock.options.at(-1),{port:25001,method:'hysteria2'});
 await check();
});

test('Mixed repeated methods keep explicit choices and destination across a blocked edit and a fresh comparison',async t=>{
 const plan=board([entry,exit,direct]);
 plan.groups.push({id:'extra',name:'Custom',mode:'quality',channels:[direct.id]});
 const mock=comparison({version:1,port:direct.port,method:'tuic',
  options:port=>port===25100?{ports:[{port,state:'free',firewall:'restricted'}],suggested:[]}:undefined,
  trial:(_,r,index)=>{
   const score=[15,80,40,30][index];
   return response({cleanup_confirmed:true,results:[{...r,median_ms:score,tcp_ms:score-1,udp_ms:score}]});
  }});
 const ui=await setup(t,plan,mock.handle);
 const {p,click,find,submit,login,form,check,fits}=ui;
 await click('pro-channel',direct.id);
 await find('[name=method]').selectOption('tuic');
 await click('pro-manual');await form('lab');
 await find('[name=pool]').selectOption('extra');
 await row(ui,0,'port').fill('2044');
 await row(ui,1,'port').fill('02044');
 await click('pd-trial');
 assert.match(await find('#problem').textContent(),/distinct port and method/);
 assert.deepEqual(mock.options,[]);
 await row(ui,0,'port').fill(String(direct.port));
 await row(ui,1,'port').fill('25002');
 await find('[data-lab=add]').click();
 await row(ui,2,'port').fill('25003');
 await find('[data-lab=add]').click();
 await row(ui,3,'protocol').selectOption('vmess');
 await row(ui,3,'port').fill('25100');
 assert.match(await hint(ui,3),/TCP · Port and UFW unchecked/);
 await click('pd-trial');await login();await form('lab');
 assert.match(await hint(ui,3),/TCP free · UFW TCP · Review rules/);
 assert.equal(await find('#modal .primary').count(),0);
 assert.deepEqual(mock.requests,[]);
 await row(ui,3,'port').fill('25004');
 await click('pd-trial');await login(secretB);await form('lab');
 const channels=['tuic','tuic',ss[0],'vmess'].map((method,i)=>({port:i?25001+i:direct.port,method}));
 assert.deepEqual(mock.requests,channels.map((_,index)=>({channels,index})));
 assert.equal(await find('[name=pool]').inputValue(),'extra');
 assert.match(await hint(ui,0),/UDP free · UFW UDP · Unknown/);
 assert.match(await hint(ui,2),/Both free · UFW TCP \+ UDP · Unknown/);
 assert.match(await hint(ui,3),/TCP free · UFW TCP · Unknown/);
 await p.setViewportSize({width:1366,height:1140});
 assert.match(await find('#pd-selection').textContent(),/24222 → 25004 → 25003 → 25002/);
 await shot(p,'editor-before');
 await row(ui,1,'use').selectOption('primary');
 assert.equal(await row(ui,0,'use').inputValue(),'backup');
 await row(ui,2,'use').selectOption('');
 await row(ui,3,'protocol').selectOption('http');
 assert.doesNotMatch(await find('[data-lab-row="3"] .lab-result').textContent(),/Score/);
 assert.match(await find('[data-lab-row="1"] .lab-result').textContent(),/Score 80/);
 await row(ui,3,'port').fill('25005');
 await row(ui,3,'use').selectOption('backup');
 assert.equal(await find('#modal .primary').isDisabled(),true);
 assert.match(await hint(ui,3),/unchecked/);
 await click('pd-trial');await login();await form('lab');
 const changed=[...channels.slice(0,3),{port:25005,method:'http'}];
 assert.deepEqual(mock.requests.slice(4),changed.map((_,index)=>({channels:changed,index})));
 assert.deepEqual(mock.options.at(-1),changed.at(-1));
 assert.deepEqual(await find('[data-lab=use]').evaluateAll(list=>list.map(x=>x.value)),['backup','primary','','backup']);
 assert.equal(await find('[name=pool]').inputValue(),'extra');
 assert.match(await find('#pd-selection').textContent(),/25002 → 24222 → 25005/);
 await fits();await shot(p,'editor');await submit();
 const saved=(await state(p)).plan;
 assert.deepEqual(saved.groups[0],plan.groups[0]);assert.deepEqual(saved.rules,plan.rules);
 assert.deepEqual(saved.groups[1],{...plan.groups[1],channels:[direct.id,saved.channels[3].id,saved.channels[4].id]});
 assert.deepEqual(saved.channels.slice(2).map(({method,port})=>({method,port})),[changed[1],changed[0],changed[3]]);
 // Presets have only one slot per method. Keep the chosen duplicate, even if it is second.
 await click('pro-channel',direct.id);await click('pro-manual');await form('lab');
 await row(ui,1,'use').selectOption('primary');
 const preferred=await row(ui,1,'port').inputValue();
 await find('[data-lab=all]').click();
 const tuic=ui.worker.methods.findIndex(c=>c.method==='tuic');
 assert.equal(await row(ui,tuic,'port').inputValue(),preferred);
 assert.equal(await row(ui,tuic,'use').inputValue(),'primary');
 assert.equal(mock.requests.length,8);
 await check();
});
test('An unexpected pending trial between measurement and Save blocks the draft and the next comparison',async t=>{
 const mock=comparison({version:1});
 const ui=await setup(t,board(),mock.handle);
 const {p,find,worker,submit,form,check,click}=ui;
 await startup(ui);await form('lab');
 worker.trial_pending.push({id:crypto.randomUUID(),...target,port:24465});
 await submit();await form('finish');
 assert.equal(await find('[data-action=pd-trial]').count(),0);
 assert.ok(await find('[data-lab-table]').evaluate(el=>el.inert));
 await submit();
 assert.equal(await find('[data-action=pro-cleanup]').isEnabled(),true);
 await click('pro-channel','');await submit();
 assert.match(await find('#problem').textContent(),/Resolve pending/);
 assert.equal(mock.requests.length,4);assert.deepEqual((await state(p)).plan,board());
 await check();
});
for(const scenario of ['en','ru','udp','other error','pending','lost status']){
 test('Pro trial port conflict after preflight · '+scenario,async t=>{
  const known='The required relay port is already in use. Review the saved installation.';
  const failed=scenario==='udp'?2:1;
  const mock=comparison({version:1,trial:(worker,result,index)=>{
   if(index!==failed||mock.requests.length>failed+1)return response({cleanup_confirmed:true,results:[result]});
   if(scenario==='pending')worker.trial_pending.push({id:result.id,...target,port:result.port});
   if(scenario==='lost status')delete worker.trial_pending;
   return {status:502,json:{error:known+(scenario==='other error'?'<img id="unsafe-trial" onerror="alert(1)">':'')}};
  }});
  const ui=await setup(t,board(),mock.handle);
  const {p,click,find,submit,form,check,calls}=ui;
  if(scenario==='ru')await click('language');
  const saved=await state(p);
  await startup(ui);
  const alert=find('#modal [role=alert]').first();
  await alert.waitFor();
  const text=await alert.textContent();
  assert.ok(!(await p.content()).includes('unsafe-trial'));
  assert.ok(!text.includes(known));
  assert.deepEqual(mock.requests.map(r=>r.index),failed===2?[0,1,2]:[0,1]);
  assert.deepEqual(calls,[...checks,...Array(failed+1).fill('vps/trial')]);
  assert.deepEqual(await state(p),saved);
  if(['en','ru','udp'].includes(scenario)){
   if(scenario==='udp'){
    assert.match(text,/Comparison stopped.*Port 20001 is in use.*Another service/);
    assert.doesNotMatch(text,/TCP|minute/);
   }else assert.match(text,scenario==='ru'?/Сравнение остановлено.*Порт 20000 занят.*другая служба.*TCP.*около минуты/:
    /Comparison stopped.*Port 20000 is in use.*Another service.*TCP.*about a minute/);
   assert.doesNotMatch(text,/cleanup|очистк/i);
   assert.doesNotMatch(await hint(ui,failed),/free|свобод/i);
   assert.doesNotMatch(await find('[data-lab-table]').textContent(),/Suggested ports|Предложенные порты/);
   await p.setViewportSize({width:340,height:780});await form('lab');
   assert.equal(await find('#modal .primary:enabled').count(),0);
   await click('pd-trial');await form('pin');await submit();await form('login');
   assert.equal(await find('#modal [name=password]').inputValue(),'');
   assert.deepEqual(calls.slice(checks.length+failed+1),['vps/discover']);
   if(scenario==='en'){
    await find('#modal [name=password]').fill(secretB);await submit();await form('lab');
    assert.deepEqual(mock.requests.map(r=>r.index),[0,1,0,1,2,3]);
    assert.ok(mock.options.slice(3).some(c=>c.port===20000&&c.method===tls));
    assert.ok(mock.credentials.slice(5).every(c=>c==='second'));
   }
  }else{
   assert.match(text,/No result applied.*cleanup/);
   assert.doesNotMatch(text,/is in use/);
   await form('finish');
   assert.equal(await find('[data-action=pd-trial]').count(),0);
   await submit();
   if(scenario==='pending')assert.ok(await find('[data-action=pro-cleanup]').isEnabled());
  }
  assert.deepEqual(await state(p),saved);await check();
 });
}
test('Interrupted response blocks promotion and deployment until fresh explicit cleanup, including after reload',async t=>{
 const mock=comparison({version:1,trial:(worker,result)=>{
  worker.trial_pending.push({id:result.id,...target,port:result.port});
  return response({cleanup_confirmed:false,results:[{...result,cleanup_confirmed:false}]});
 }});
 const ui=await setup(t,board(),mock.handle);
 const {p,click,find,submit,form,check,calls,password}=ui;
 await startup(ui);await form('finish');
 assert.match(await find('#modal').textContent(),/No result applied/);
 await submit();await click('pro-review');await idle(p);
 assert.equal(await find('[data-action=pro-deploy]').isDisabled(),true);
 await click('logout');
 await find('[name=password]').fill(password);await find('.auth-pro').click();
 await find('[data-action=pro-cleanup]').waitFor({timeout:15000});
 await click('pro-cleanup');await find('.lab-pin').waitFor();
 await submit();
 assert.equal(await find('#modal [name=password]').inputValue(),'');
 await find('#modal [name=password]').fill(secretB);await submit();
 await ui.until('Cleanup confirmed.');
 await find('[data-action=pro-cleanup]').waitFor({state:'detached'});
 assert.deepEqual(calls,[...checks,'vps/trial','vps/discover','vps/trial-cleanup']);
 assert.deepEqual((await state(p)).plan,board());
 await check();
});
test('Escape during a dispatched trial stops further indices and leaves an explicit status path',async t=>{
 let release,started;
 const held=new Promise(resolve=>{release=resolve});
 const dispatched=new Promise(resolve=>{started=resolve});
 const mock=comparison({trial:async(worker,result)=>{
  worker.busy=true;worker.trial_pending.push({id:result.id,...target,port:result.port});started();
  await held;worker.busy=false;
  return unavailable;
 }});
 const ui=await setup(t,emptyPlan(),mock.handle);
 const {p,click,find,check,calls}=ui;
 await startup(ui);await dispatched;
 await p.keyboard.press('Escape');
 await find('#modal').waitFor({state:'hidden'});
 await click('pro-status');await idle(p);
 assert.equal(await find('[data-action=pro-cleanup]').isDisabled(),true);
 const lost=p.waitForResponse('**/api/vps/trial');
 release();await lost;
 await click('pro-status');await idle(p);
 assert.equal(await find('[data-action=pro-cleanup]').isEnabled(),true);
 assert.equal(await find('#modal').isVisible(),false);
 assert.deepEqual(calls,[...checks,'vps/trial']);
 assert.deepEqual((await state(p)).plan.channels,[]);
 await check();
});
test('A failed series cannot be applied, a fresh retry keeps the original CAS guard against other tabs',async t=>{
 let retry=false;
 const mock=comparison({trial:(_,r)=>response({cleanup_confirmed:true,results:[retry?r:{...r,median_ms:null,udp_ms:null}]})});
 const ui=await setup(t,emptyPlan(),mock.handle);
 const {p,click,find,submit,form,check}=ui;
 await startup(ui);await form('lab');
 assert.equal(await find('#modal .primary').isDisabled(),true);
 await row(ui,0,'use').selectOption('primary');
 assert.equal(await find('#modal .primary').isDisabled(),true);
 await click('pd-trial');await form('pin');await submit();await form('login');
 assert.equal(await find('#modal [name=password]').inputValue(),'');
 retry=true;
 await find('#modal [name=password]').fill(secretB);await submit();await form('lab');
 assert.equal(mock.requests.length,8);
 assert.deepEqual(mock.credentials.slice(-4),Array(4).fill('second'));
 await p.evaluate(async()=>{
  const saved=await api('pro');
  saved.plan.hosts[0].name='Changed in another tab';
  await api('pro',saved);
 });
 await submit();await find('.p-versions').waitFor();
 assert.equal((await state(p)).plan.hosts[0].name,'Changed in another tab');
 assert.deepEqual((await state(p)).plan.channels,[]);
 await check();
});
test('VLESS direct deployment keeps its method from checkpoint through TCP-only preflight and installation',async t=>{
 const c={...direct,method:tls},j=journal([c]);
 const {p,click,find,submit,login,form,calls,check}=await setup(t,j.plan,j.intercept);
 await click('pro-review');await idle(p);
 assert.match(await find('.p-step').textContent(),/VLESS TLS/);
 await click('pro-deploy');await login();await form('install');
 assert.match(await find('#modal').textContent(),/TCP free/);
 assert.match(await find('#modal').textContent(),/TCP \+ XUDP/);
 await submit();await form('complete');
 assert.deepEqual(calls,['vps/discover','vps/save-plan','vps/preflight','vps/install']);
 await check();
});

test('A restricted TUIC preflight only asks for UDP, and never starts installation',async t=>{
 const c={...direct,method:'tuic'},j=journal([c]);
 j.settings.firewall='restricted';
 const {p,click,find,login,form,calls,check}=await setup(t,j.plan,j.intercept);
 await click('pro-review');await idle(p);
 assert.match(await find('.p-step').textContent(),/Port · UDP/);
 await click('pro-deploy');await login();await form('finish');
 const issue=await find('#modal .error:not(:empty)').textContent();
 assert.match(issue,/UDP free · UFW Review rules.*inbound rules for UDP/);
 assert.doesNotMatch(issue,/Both free|TCP/);
 assert.deepEqual(calls,['vps/discover','vps/save-plan','vps/preflight']);
 await check();
});
test('Managed VMess and TUIC rotations require the current keep guard and discard secrets through rollback and refusal',async t=>{
 const c={...direct,method:'vmess'},plan=board([c]),j=journal(plan.channels),id=j.confirmed(c);
 const record={id,...target,port:c.port,role:'direct',device:false,method:c.method,
  pro_managed:false,changeable:true,generation:4,change_pending:null,status:'ready'};
 const handle=(op,body)=>{
  if(op==='vps/discover')return discover(body,a);
  assert.equal(op,'vps/change');
  const {password,credential_uuid,...fields}=body;
  assert.ok(credential_uuid===bearer&&password===secretA);
  const method=record.generation===4?'tuic':'vmess';
  assert.deepEqual(fields,{id,expected_generation:record.generation,fingerprint:a.fingerprint,
   new_port:c.port,method,rotate_key:true,acknowledge_profiles:false,pro:{version:1,channel_id:c.id,action:'keep'}});
  if(method==='vmess')return {status:409,json:{error:'Conflict'}};
  record.generation++;
  return response({id,generation:record.generation,verified:true,outcome:'reverted',profiles_invalidated:false});
 };
 handle.review=j.intercept.review;
 const ui=await setup(t,plan,handle);
 const {p,click,find,submit,worker,check,calls}=ui;
 worker.installations.push(record);
 await click('pro-review');await idle(p);
 await click('pro-change',c.id);await idle(p);
 assert.deepEqual(calls,[]);
 record.pro_managed=true;
 const edit=async()=>{
  await click('pro-change',c.id);await find('.lab-pin').waitFor();
  assert.equal(await find('[name=credential_uuid]').count(),0);
  await submit();
 };
 await edit();
 const uuid=find('[name=credential_uuid]'),rotate=find('[name=rotate_key]'),login=find('#modal [name=password]');
 assert.ok(await uuid.isHidden());assert.ok(await uuid.isDisabled());
 assert.equal(await find('[name=vless_uuid]').count(),0);
 await rotate.check();await uuid.fill(bearer);
 await rotate.uncheck();assert.ok(await uuid.isDisabled());assert.equal(await uuid.inputValue(),'');
 await rotate.check();
 for(const m of worker.methods){
  await find('[name=protocol]').selectOption(m.cascade?ss[0]:m.method);
  if(m.cascade)await find('[name=method]').selectOption(m.method);
  const custom=[tls,'vmess','tuic'].includes(m.method);
  assert.equal(await uuid.isVisible(),custom);
  assert.equal(await uuid.isEnabled(),custom);
  assert.equal(await uuid.inputValue(),'');
  if(custom)await uuid.fill(bearer);
 }
 await find('[name=protocol]').selectOption('tuic');
 assert.match(await find('[data-inbound]').textContent(),/UFW.*UDP$/);
 await uuid.fill(id.toUpperCase());await login.fill(secretA);
 await submit();
 assert.deepEqual(calls,['vps/discover']);
 assert.equal(await uuid.inputValue(),'');assert.equal(await login.inputValue(),'');
 const secretFields=await find('[data-lab-secret]').elementHandles();
 await uuid.fill(bearer);await login.fill(secretA);await submit();
 await ui.until('Previous settings restored. Channel verified.');
 for(const el of secretFields)assert.equal(await el.evaluate(n=>!n.isConnected&&n.value===''),true);
 assert.deepEqual(await state(p),{version:1,plan});
 await edit();
 assert.equal(await find('[name=protocol]').inputValue(),'vmess');
 assert.equal(await login.inputValue(),'');assert.equal(await uuid.inputValue(),'');
 await rotate.check();await uuid.fill(bearer);await login.fill(secretA);await submit();
 await ui.until('Change unconfirmed. Check channel status before retrying.');
 assert.deepEqual(calls,['vps/discover','vps/change','vps/discover','vps/change']);
 assert.deepEqual(await state(p),{version:1,plan});await check();
});
test('Managed keep edit checks identity, rotates to write-only VLESS and reconciles the recorded generation',async t=>{
 const plan=board([entry,exit,direct]);
 const j=journal(plan.channels),id=j.confirmed(direct);
 j.confirmed(exit);j.confirmed(entry);
 const record={id,...target,port:direct.port,role:'direct',device:false,method:direct.method,
  pro_managed:true,changeable:true,generation:4,change_pending:null,status:'ready'};
 const change_id=crypto.randomUUID(),new_port=25987;
 const pending={change_id,new_port,method:tls,rotate_key:true};
 let version=1;
 const handle=async(op,body)=>{
  if(op==='vps/discover')return discover(body,a);
  const {password,credential_uuid,...fields}=body;
  const guard={id,expected_generation:4,fingerprint:a.fingerprint};
  if(op==='vps/change'){
   assert.deepEqual(fields,{...guard,new_port,method:tls,rotate_key:true,acknowledge_profiles:false,
    pro:{version,channel_id:direct.id,action:'keep'}});
   assert.ok(password===secretA&&credential_uuid===bearer);
   Object.assign(record,{changeable:false,change_pending:pending,status:'pending'});
   return unavailable;
  }
  assert.equal(op,'vps/reconcile');
  assert.deepEqual(fields,{...guard,change_id});assert.ok(password===secretB&&!credential_uuid);
  Object.assign(record,{changeable:true,change_pending:null,port:new_port,method:tls,generation:5,status:'ready'});
  const next=await state(p);
  Object.assign(next.plan.channels[2],{port:new_port,method:tls});
  version=(await p.evaluate(saved=>api('pro',saved),next)).version;
  return response({id,generation:5,verified:true,outcome:'committed',profiles_invalidated:false});
 };
 handle.review=body=>{
  assert.equal(body.version,version);
  const result=j.intercept.review({version:1});
  result.json.version=version;
  return result;
 };
 const ui=await setup(t,plan,handle);
 const {p,click,find,submit,worker,check,calls,fits}=ui;
 worker.installations.push(record);
 await click('pro-review');await idle(p);
 assert.equal(await find('[data-action=pro-change][data-value=exit]').count(),0);
 await click('pro-change',direct.id);await find('.lab-pin').waitFor();
 assert.equal(await find('#modal [name=password]').count(),0);
 await submit();
 await find('[name=new_port]').fill(String(new_port));await find('[name=protocol]').selectOption(tls);
 assert.equal(await find('[name=rotate_key]').isChecked(),true);
 assert.equal(await find('[name=rotate_key]').isDisabled(),true);
 assert.equal(await find('[name=credential_uuid]').getAttribute('type'),'password');
 await fits();await shot(p,'lab-edit');
 await find('[name=credential_uuid]').fill(bearer);
 await find('#modal [name=password]').fill(secretA);await submit();
 await find('[data-action=pro-reconcile]').waitFor();
 await check();
 assert.equal(await find('[data-action=pro-deploy]').isDisabled(),true);
 assert.deepEqual((await state(p)).plan,plan);
 await click('pro-reconcile');await find('.lab-pin').waitFor();await submit();
 assert.equal(await find('[name=credential_uuid],[name=vless_uuid],[name=new_port]').count(),0);
 assert.equal(await find('#modal [name=password]').inputValue(),'');
 await find('#modal [name=password]').fill(secretB);await submit();
 // The recovery button also disappears while the request is in flight.
 // Wait for the acknowledged generation and the reloaded board.
 await ui.until('Changes saved. Channel verified.');
 await find('[data-action=pro-reconcile]').waitFor({state:'detached'});
 assert.deepEqual(calls,['vps/discover','vps/change','vps/discover','vps/reconcile']);
 assert.match(await find('.pro').textContent(),/25987/);
 const saved=await state(p);
 assert.equal(saved.version,2);assert.deepEqual(saved.plan.groups,plan.groups);assert.deepEqual(saved.plan.rules,plan.rules);
 assert.deepEqual(saved.plan.channels,[entry,exit,{...direct,port:new_port,method:tls}]);
 await check();
});
