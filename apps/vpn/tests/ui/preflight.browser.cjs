// Real embedded console and owner session. Only intercepted synthetic targets.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {join}=require('node:path');
const {fixture,fulfillVps,savedSetup,activateSetup}=require('./browser-fixture.cjs');

const server='32.10.0.1',exitServer='32.10.0.2',port=24465;
const fingerprint='SHA256:'+'A'.repeat(43),method='2022-blake3-aes-256-gcm';
const base={server,port,ssh_port:22,fingerprint,method,device:false,role:'direct',status:'ready',change_pending:null};
const saved=overrides=>({...base,id:crypto.randomUUID(),...overrides});
const socket=(port,state='free',firewall='unknown')=>({port,state,firewall});
const scan=(ports,fields={})=>({
 os:'ubuntu',x86_64:true,systemd:true,root:true,space:true,paths:true,busy:false,apt:true,indexes:true,
 ports:ports.map(p=>socket(p)),suggested:[],packages:[],missing:[],...fields
});
const preview=async(p,name)=>{
 if(process.env.WAYMESH_INSPECTION_PREVIEW)
  await p.screenshot({path:join(process.env.WAYMESH_INSPECTION_PREVIEW,name+'.png'),fullPage:true});
};
async function open(t,ru,overrides,post){
 const state={relay_available:true,worker_available:true,busy:false,active_id:null,
  connection:'disconnected',installations:[],trial_pending:[],drafts:[],error:null,...overrides};
 const calls=[],secret=crypto.randomUUID();
 const page=await fixture(t,async p=>{
  await p.route(/\/api\/vps(?:\/.*)?$/,async route=>{
   const request=route.request(),url=new URL(request.url());
   assert.ok(request.headers().authorization?.startsWith('Bearer '));
   assert.ok(!url.search&&!request.url().includes(secret));
   if(url.pathname==='/api/vps'){
    assert.equal(request.method(),'GET');
    return fulfillVps(route,state);
   }
   assert.equal(request.method(),'POST');
   const name=url.pathname.split('/').at(-1),input=request.postDataJSON();
   calls.push(name);
   if(name==='save-plan')return route.fulfill({json:savedSetup(state,input)});
   if(name==='install'||name==='batch')activateSetup(state,input);
   if(name==='discover'){
    assert.deepEqual(Object.keys(input).sort(),['server','ssh_port']);
    return route.fulfill({json:{fingerprint}});
   }
   if(['preflight','install','batch','dependencies','remove'].includes(name)){
    assert.ok(input.fingerprint===fingerprint&&input.password===secret&&!input.private_key);
   }else assert.ok(!input.password&&!input.private_key);
   const json=await post(name,input,state);
   return route.fulfill({json,status:json.error?502:200});
  });
 });
 const {click,find,p,submit,until}=page;
 const text=(en,localized)=>ru?localized:en;
 if(ru)await click('language');
 const verify=async()=>{
  await until(fingerprint);
  assert.equal(await find('#vps-secret').count(),0);
  await submit();
  assert.equal(await find('#vps-secret').inputValue(),'');
  await find('#vps-secret').fill(secret);
 };
 const inspect=async()=>{
  await verify();
  await until(text('Check server','Проверить сервер'));
  await submit();
  await find('#vpn-inspection').waitFor();
  assert.equal(await find('#vps-secret').count(),0);
  assert.ok(!(await p.content()).includes(secret));
  assert.ok(await p.evaluate(()=>!localStorage.length&&!sessionStorage.length));
 };
 return {...page,text,inspect,verify,state,secret,calls};
}

for(const ru of [false,true]){
 const language=ru?'RU':'EN';
 test(language+' · replace occupied ports only, recheck, and require explicit batch installation',async t=>{
  let round=0;
  const {p,find,click,inspect,submit,until,text,fits,calls,errors}=await open(t,ru,{},(name,input,state)=>{
   if(name==='preflight'){
    assert.deepEqual(input.ports,round?[20001,24466,20002]:[24465,24466,24467]);
    assert.deepEqual(Object.keys(input).sort(),['fingerprint','password','ports','server','ssh_port']);
    if(!round++)return scan(input.ports,{
     ports:[socket(24465,'tcp','allowed'),socket(24466),socket(24467,'udp','restricted')],
     suggested:[socket(20000,'free','restricted'),socket(20001,'free','allowed'),socket(20002)]
    });
    return scan(input.ports);
   }
   assert.equal(name,'batch');
   assert.deepEqual(input.channels.map(c=>c.port),[20001,24466,20002]);
   assert.deepEqual(input.channels.map(c=>c.method),[method,'2022-blake3-aes-128-gcm','2022-blake3-chacha20-poly1305']);
   state.installations=input.channels.map(saved);
   return {results:state.installations};
  });
  await find('[name=server]').fill(server);
  await click('vpn-mode','advanced');
  await click('vpn-preset','3');
  await submit();await inspect();
  await until(text('TCP in use','TCP занят'));
  await until(text('UDP in use','UDP занят'));
  await until(text('Review rules','Проверьте правила'));
  assert.equal(await find('form .primary').count(),0);
  if(ru)await preview(p,'preflight-busy');
  await click('theme');
  await p.setViewportSize({width:360,height:800});
  await fits();
  await click('vpn-suggest');
  await until(text('Ready to install','Можно устанавливать'));
  assert.deepEqual(calls,['discover','save-plan','preflight','save-plan','preflight']);
  assert.ok(!await find('[name=connectFirst]').isChecked());
  await fits();
  if(ru)await preview(p,'preflight-mobile');
  await p.setViewportSize({width:1366,height:900});
  if(ru)await preview(p,'preflight');
  await submit();
  await until(text('Verified 3 / 3','Проверено 3 / 3'));
  assert.deepEqual(calls,['discover','save-plan','preflight','save-plan','preflight','batch']);
  assert.deepEqual(errors,[]);
 });

 test(language+' · missing tools require explicit packages and independent index refresh',async t=>{
  let installed=false;
  const {p,find,click,inspect,submit,until,text,fits,calls,errors}=await open(t,ru,{},(name,input)=>{
   if(name==='preflight')return scan([port],installed?{}:{
    indexes:!ru,ports:[socket(port,'unknown')],packages:['iproute2','util-linux'],missing:['ss','flock']
   });
   assert.equal(name,'dependencies');
   assert.deepEqual(input.packages,['iproute2','util-linux']);
   assert.equal(input.refresh_indexes,ru);
   assert.deepEqual(Object.keys(input).sort(),['fingerprint','packages','password','plan_id','refresh_indexes','server','ssh_port']);
   installed=true;
   return {ok:true};
  });
  await find('[name=server]').fill(server);
  await click('vpn-mode','manual');
  await submit();await inspect();
  await until('iproute2, util-linux');
  assert.match(await find('#vpn-inspection').textContent(),/ss, flock/);
  const approve=find('[name=approvePackages]'),refresh=find('[name=refresh_indexes]');
  const packages=find('[data-action=vpn-dependencies]');
  assert.equal(await find('form .primary').count(),0);
  assert.ok(await packages.isDisabled()&&!await approve.isChecked()&&!await refresh.isChecked());
  await click('theme');
  await p.setViewportSize({width:360,height:800});
  await fits();
  if(ru)await preview(p,'preflight-packages-mobile');
  await approve.check();
  if(ru){
   assert.ok(await packages.isDisabled());
   await refresh.check();
  }
  assert.deepEqual(calls,['discover','save-plan','preflight']);
  await packages.click();
  await until(text('Ready to install','Можно устанавливать'));
  assert.deepEqual(calls,['discover','save-plan','preflight','dependencies','preflight']);
  await until(text('Install & connect','Установить и подключить'));
  await click('vpn-edit');
  assert.equal(await find('[name=server]').inputValue(),server);
  assert.equal(await find('[name=port]').inputValue(),String(port));
  assert.equal(await find('#vps-secret').count(),0);
  assert.deepEqual(errors,[]);
 });

 test(language+' · dedicated B, single A, saved retry, restricted actions and ordered removal',async t=>{
  const exit=saved({server:exitServer,role:'exit',source:server,status:'waiting',generation:1});
  const entry=saved({role:'entry',exit_id:exit.id,device:!ru,generation:3});
  const direct=saved({server:'32.10.0.3'});
  let retry=false;
  const {p,find,click,inspect,verify,submit,until,text,fits,calls,errors,state}=await open(t,ru,{},(name,input,state)=>{
   if(name==='preflight'){
    assert.equal(input.source,input.server===exitServer?server:undefined);
    assert.deepEqual(input.ports,[port]);
    return scan([port],retry?{ports:[socket(port,'incomplete')]}:{});
   }
   if(name==='install'){
    assert.ok(!input.channels&&input.method===method&&input.port===port);
    if(input.server===exitServer){
     assert.ok(!input.device&&input.role==='exit'&&input.source===server&&!input.exit_id);
     state.installations=[exit];
     return {id:exit.id};
    }
    assert.ok(input.device===entry.device&&input.role==='entry'&&!input.source&&input.exit_id===exit.id);
    assert.equal(input.resume_id,retry?entry.id:undefined);
    Object.assign(exit,{entry_id:entry.id,status:'paired'});
    state.installations=[exit,entry,direct];
    if(!retry){
     retry=true;entry.status='failed';
     return {error:'Interrupted SSH'};
    }
    entry.status='ready';
    return {id:entry.id};
   }
   if(name==='connect'){
    assert.equal(input.id,entry.id);
    return {ok:true};
   }
   if(name==='probe'){
    assert.notEqual(input.id,exit.id);
    return {ok:true};
   }
   assert.equal(name,'remove');
   if(ru){
    assert.equal(input.id,exit.id);
    assert.equal(input.expected_generation,exit.generation);
    assert.equal(input.emergency_entry_id,entry.id);
    assert.equal(input.emergency_entry_generation,entry.generation);
    entry.status='blocked';
   }else{
    assert.equal(input.id,entry.id);
    assert.equal(input.expected_generation,entry.generation);
    assert.equal(input.emergency_entry_generation,undefined);
    assert.ok(!input.emergency_entry_id);
    exit.status='retired';
   }
   state.installations=state.installations.filter(i=>i.id!==input.id);
   return {ok:true};
  });
  await find('[name=server]').fill(exitServer);
  await click('vpn-mode','advanced');
  await find('[name=linkRole]').selectOption('exit');
  assert.equal(await find('[data-action=vpn-preset],[data-action=vpn-role]').count(),0);
  await find('[name=source]').fill(server);
  await submit();await inspect();
  await until(text('Install exit B','Установить выход B'));
  await submit();
  await until(text('Waiting for A','Ожидает вход A'));
  assert.equal(await find('[data-action=vpn-probe],[data-action=vpn-connect],[data-action=vpn-profile]').count(),0);
  assert.ok(await find('[data-action=vpn-all]').isDisabled());
  await click('vpn-entry');
  assert.equal(await find('[name=server]').inputValue(),server);
  assert.equal(await find('[name=exit_id]').inputValue(),exit.id);
  if(!ru)await click('vpn-role','device');
  assert.equal(await find('[data-action=vpn-preset]').count(),0);
  await submit();await inspect();await submit();
  await until('Interrupted SSH');
  await click('vpn-retry',entry.id);
  await inspect();await until(text('Can resume','Можно продолжить'));
  await submit();
  await find('[data-relay="'+entry.id+'"]').getByText(text('TCP and UDP verified','TCP и UDP проверены'),{exact:true}).waitFor();
  const b=find('[data-relay="'+exit.id+'"]');
  assert.equal(await b.locator('[data-action=vpn-remove],[data-action=vpn-probe],[data-action=vpn-connect],[data-action=vpn-profile]').count(),0);
  assert.equal(await find('[data-action=vpn-profile]').count(),ru?0:1);
  assert.equal(await find('#vpn-pool-add option[value="'+exit.id+'"]').count(),0);
  assert.equal(await find('#vpn-pool-add option[value="'+entry.id+'"]').count(),ru?1:0);
  assert.equal(calls.filter(n=>n==='connect').length,ru?1:0);
  if(ru)await preview(p,'chain');
  await p.setViewportSize({width:360,height:800});
  await click('theme');await fits();
  if(ru)await preview(p,'chain-mobile');
  await click('vpn-all');
  await until(text('Checked 2/2 · Failed 0','Проверено 2/2 · Ошибок 0'));
  assert.equal(calls.filter(n=>n==='probe').length,2);
  await click(ru?'vpn-emergency':'vpn-remove',ru?exit.id:entry.id);
  await verify();
  await submit();
  assert.ok(!calls.includes('remove'));
  await find('input[type=checkbox]').check();
  await submit();
  await until(ru?'Вход заблокирован. Удалите A, когда появится доступ по SSH.':'A removed. Remove this exit.');
  assert.equal(await find('[data-action=vpn-entry],[data-action=vpn-retry],.pool').count(),0);
  assert.equal(state.installations.length,2);
  await fits();
  assert.deepEqual(errors,[]);
 });

 test(language+' · resume saved plan after restart with fresh pin and login, or forget without removal',async t=>{
  const channels=[{port,method},{port:24466,method},{port:24467,method}];
  const plan={server,ssh_port:22,fingerprint,id:crypto.randomUUID(),channels};
  const completed=saved({installed:true}),started=saved({port:24466,status:'pending'});
  const {p,find,click,inspect,submit,until,text,fits,calls,errors,state}=await open(t,ru,{
   installations:[completed,started],drafts:[plan]
  },(name,input,state)=>{
   if(name==='forget-plan'){
    assert.deepEqual(input,{id:plan.id});
    state.drafts=[];
    return {ok:true};
   }
   if(name==='preflight'){
    assert.deepEqual(input.ports,channels.map(c=>c.port));
    return scan(input.ports,{ports:[socket(port,'owned'),socket(24466,'incomplete'),socket(24467)]});
   }
   assert.equal(name,'batch');
   assert.equal(input.resume_id,plan.id);
   assert.deepEqual(input.channels,channels);
   state.drafts=[];
   state.installations=[completed,{...started,status:'ready'},saved({port:24467})];
   return {results:state.installations};
  });
  await until(text('Unfinished setup','Незавершённая установка')+' · '+server);
  await p.setViewportSize({width:360,height:800});
  await fits();
  assert.equal(await find('[data-draft] .badge').count(),3);
  assert.deepEqual(calls,[]);
  if(ru){
   await preview(p,'resume-mobile');
   await click('vpn-forget');
   await find('[data-draft]').waitFor({state:'detached'});
   assert.equal(state.installations.length,2);
   assert.deepEqual(calls,['forget-plan']);
  }else{
   await click('vpn-resume');await inspect();
   assert.equal(await find('[data-action=vpn-edit],[data-action=vpn-suggest]').count(),0);
   await submit();await until('Verified 3 / 3');
   assert.deepEqual(calls,['discover','preflight','batch']);
  }
  assert.deepEqual(errors,[]);
 });
}

test('pin failure clears login, keeps draft and blocks any further credential request until confirmation',async t=>{
 let round=0;
 const {p,find,click,submit,until,inspect,calls,errors,secret}=await open(t,false,{},(name,input)=>{
  assert.equal(name,'preflight');
  if(round++)return {error:'SSH host key changed'};
  return scan(input.ports,{busy:true,ports:input.ports.map(port=>socket(port,'unknown'))});
 });
 await find('[name=server]').fill(server);
 await click('vpn-mode','advanced');
 await click('vpn-preset','3');
 await submit();await inspect();
 assert.equal(await find('form .primary').count(),0);
 await click('vpn-recheck');
 await until('SSH host key changed');
 await until('Check SSH fingerprint');
 assert.ok(!(await p.content()).includes(secret));
 assert.equal(await find('#vps-secret,[data-action=vpn-recheck]').count(),0);
 await submit();await until(fingerprint);
 assert.equal(await find('#vps-secret').count(),0);
 await submit();
 assert.equal(await find('#vps-secret').inputValue(),'');
 await click('vpn-edit');
 assert.equal(await find('[data-plan]').count(),3);
 assert.deepEqual(calls,['discover','save-plan','preflight','preflight','discover']);
 assert.deepEqual(errors,[]);
});

test('retry cannot substitute a different port or reuse an unrelated installation',async t=>{
 const record=saved({status:'failed'});
 const {find,click,inspect,until,calls,errors}=await open(t,false,{installations:[record]},(name,input)=>{
  assert.equal(name,'preflight');
  return scan(input.ports,{ports:[socket(port,'conflict')],suggested:[socket(20000)]});
 });
 await click('vpn-retry',record.id);
 await inspect();await until('Conflict');
 assert.equal(await find('[data-action=vpn-suggest],[data-action=vpn-edit],form .primary').count(),0);
 assert.deepEqual(calls,['discover','preflight']);
 assert.deepEqual(errors,[]);
});

test('a concurrent installation invalidates checked ports before submission',async t=>{
 const {find,click,inspect,submit,until,calls,state,errors}=await open(t,false,{},(name,input)=>{
  assert.equal(name,'preflight');
  return scan(input.ports);
 });
 await find('[name=server]').fill(server);
 await click('vpn-mode','manual');
 await submit();await inspect();
 await until('Install & connect');
 state.installations=[saved({device:true})];
 await click('vpn-refresh');
 await until('Server state changed. Review saved channels before retrying.');
 assert.equal(await find('#vpn-inspection,#vps-secret,form .primary').count(),0);
 assert.deepEqual(calls,['discover','save-plan','preflight']);
 assert.deepEqual(errors,[]);
});

test('a late dependency response after leaving never reuses the SSH login',async t=>{
 const release=Promise.withResolvers();
 const {find,click,inspect,submit,until,share,calls,errors}=await open(t,false,{},async(name,input,state)=>{
  if(name==='preflight')return scan(input.ports,{missing:['ss'],packages:['iproute2']});
  assert.equal(name,'dependencies');
  assert.equal(input.plan_id,state.drafts[0].id);
  await release.promise;
  return {ok:true};
 });
 await find('[name=server]').fill(server);
 await submit();await inspect();
 await find('[name=approvePackages]').check();
 try{
  await click('vpn-dependencies');
  await until('Installing the approved packages…');
  await click('routes');await share(1,70);
 }finally{release.resolve()}
 await click('vpn');
 await until('Continue installation');
 assert.deepEqual(calls,['discover','save-plan','preflight','dependencies']);
 assert.equal(await find('#vps-secret').count(),0);
 assert.deepEqual(errors,[]);
});

test('resumed entry rechecks both identities and cannot switch a waiting exit or reuse its consent',async t=>{
 const exit=saved({server:exitServer,role:'exit',source:server,status:'waiting'});
 const plan={server,ssh_port:22,fingerprint,id:crypto.randomUUID(),channels:[{port,method}],
  setup:{role:'entry',exit_id:exit.id,device:true,batch:false}};
 const {find,click,inspect,submit,until,calls,state,errors}=await open(t,true,{installations:[exit],drafts:[plan]},(name,input)=>{
  assert.equal(input.server,server);
  if(name==='preflight')return scan([port]);
  assert.equal(name,'install');
  assert.equal(input.role,'entry');
  assert.equal(input.setup_id,plan.id);
  assert.equal(input.exit_id,exit.id);
  assert.ok(input.device&&!input.resume_id);
  const entry=saved({...plan.setup});
  Object.assign(exit,{entry_id:entry.id,status:'paired'});
  state.installations.push(entry);
  return {id:entry.id};
 });
 assert.equal(await find('[data-action=vpn-entry]').count(),0);
 await click('vpn-resume',plan.id);
 await inspect();
 await submit();
 await until('Получить профиль');
 assert.deepEqual(calls,['discover','preflight','install']);
 assert.deepEqual(errors,[]);
});

test('failed local save stops before asking for the SSH login or changing the server',async t=>{
 const {p,find,submit,until,calls,errors}=await open(t,false,{},()=>assert.fail('Unexpected SSH action'));
 await p.route(/\/api\/vps\/save-plan$/,route=>route.fulfill({status:409,json:{error:'stale'}}));
 await find('[name=server]').fill(server);
 await submit();await until(fingerprint);
 await submit();
 await until('These settings conflict with another plan or installation. Review saved channels before retrying.');
 assert.equal(await find('[name=server]').inputValue(),server);
 assert.equal(await find('[name=port]').inputValue(),String(port));
 assert.equal(await find('#vps-secret').count(),0);
 assert.deepEqual(calls,['discover']);
 assert.deepEqual(errors,[]);
});

test('a concurrent edit cannot overwrite newer settings or drop the local correction',async t=>{
 const plan={server,ssh_port:22,fingerprint,id:crypto.randomUUID(),channels:[{port,method}],
  setup:{role:'direct',device:false,batch:false}};
 const {p,find,click,submit,until,calls,state,errors}=await open(t,false,{drafts:[plan]},()=>{
  assert.fail('Unexpected SSH action');
 });
 await click('vpn-resume',plan.id);
 await until(fingerprint);
 await click('vpn-edit');
 await find('[name=port]').fill('27333');
 await submit();await until(fingerprint);
 await p.route(/\/api\/vps\/save-plan$/,route=>{
  assert.equal(route.request().postDataJSON().replace_id,plan.id);
  state.drafts=[{...plan,id:crypto.randomUUID(),channels:[{port:28000,method}]}];
  return route.fulfill({status:409,json:{error:'stale'}});
 });
 await submit();
 await until('These settings conflict with another plan or installation. Review saved channels before retrying.');
 assert.equal(await find('[name=port]').inputValue(),'27333');
 await submit();
 await until('This plan changed or was removed. Cancel to review saved settings.');
 await click('vpn-cancel');
 await find('[data-draft="'+state.drafts[0].id+'"]').waitFor();
 assert.equal(await find('#vps-secret').count(),0);
 assert.deepEqual(calls,['discover','discover']);
 assert.deepEqual(errors,[]);
});

test('a different relay binary prevents stale login and package actions but permits cleanup',async t=>{
 const plan={server,ssh_port:22,fingerprint,id:crypto.randomUUID(),channels:[{port,method}],relay_changed:true};
 const record=saved({port:25000,status:'pending',relay_changed:true});
 const {find,click,until,calls,errors}=await open(t,false,{drafts:[plan],installations:[record]},()=>{
  assert.fail('Unexpected SSH action');
 });
 await until('The relay binary changed. Open the original build to continue installation.');
 assert.equal(await find('[data-action=vpn-resume],[data-action=vpn-retry],#vps-secret').count(),0);
 assert.equal(await find('[data-action=vpn-forget]').count(),1);
 await click('vpn-remove',record.id);
 await until(fingerprint);
 assert.equal(await find('#vps-secret').count(),0);
 assert.deepEqual(calls,['discover']);
 assert.deepEqual(errors,[]);
});

test('edit an unreachable server before discovery and cancel if another tab removes the last plan',async t=>{
 const plan={server,ssh_port:2200,fingerprint,id:crypto.randomUUID(),channels:[{port,method}],
  setup:{role:'direct',device:false,batch:false}};
 const {find,click,submit,until,calls,state,errors}=await open(t,false,{drafts:[plan]},()=>{
  assert.fail('Unexpected SSH action');
 });
 await click('vpn-edit-plan',plan.id);
 assert.deepEqual(calls,[]);
 assert.equal(await find('[name=ssh_port]').inputValue(),'2200');
 await find('[name=ssh_port]').fill('2201');
 await submit();await until(fingerprint);
 state.drafts=[];
 await click('vpn-refresh');
 await until('Server state changed. Review saved channels before retrying.');
 assert.equal(await find('[name=ssh_port]').inputValue(),'2201');
 await submit();
 await until('This plan changed or was removed. Cancel to review saved settings.');
 await click('vpn-cancel');
 assert.equal(await find('[name=server]').inputValue(),'');
 assert.equal(await find('#vps-secret').count(),0);
 assert.deepEqual(calls,['discover']);
 assert.deepEqual(errors,[]);
});

test('sign-out stops follow-up SSH checks even while the logout response is pending',async t=>{
 const approved=Promise.withResolvers(),release=Promise.withResolvers(),logout=Promise.withResolvers();
 const {p,find,click,submit,inspect,calls,errors}=await open(t,false,{},async(name,input)=>{
  if(name==='preflight')return scan(input.ports,{missing:['ss'],packages:['iproute2']});
  assert.equal(name,'dependencies');
  approved.resolve();
  await release.promise;
  return {ok:true};
 });
 const signingOut=Promise.withResolvers();
 await p.route(/\/api\/logout$/,async route=>{
  signingOut.resolve();
  await logout.promise;
  await route.continue();
 });
 await find('[name=server]').fill(server);
 await submit();await inspect();
 await find('[name=approvePackages]').check();
 try{
  await click('vpn-dependencies');await approved.promise;
  await click('logout');await signingOut.promise;
  const refreshed=p.waitForResponse(r=>r.url().endsWith('/api/vps'));
  release.resolve();await refreshed;
  await find('.work').waitFor({state:'detached'});
  assert.deepEqual(calls,['discover','save-plan','preflight','dependencies']);
 }finally{release.resolve();logout.resolve()}
 await find('[name=password]').waitFor();
 assert.deepEqual(errors,[]);
});

test('a saved wizard survives a browser restart with ports and methods but no login or package consent',async t=>{
 const {p,find,click,verify,inspect,submit,until,calls,state,errors,password,secret}=await open(t,false,{},(name,input)=>{
  assert.equal(name,'preflight');
  return scan(input.ports,{indexes:false,missing:['ss'],packages:['iproute2']});
 });
 await find('[name=server]').fill(server);
 await click('vpn-mode','advanced');
 await click('vpn-preset','3');
 await submit();await inspect();
 await find('[name=approvePackages]').check();
 await find('[name=refresh_indexes]').check();
 const plan=state.drafts[0];
 assert.deepEqual(plan.setup,{device:false,batch:true,role:'direct'});
 assert.ok(!JSON.stringify(plan).includes(secret));
 await p.reload();
 await find('[name=password]').fill(password);await submit();
 await find('nav').waitFor({timeout:15000});
 await until('Continue installation');
 assert.deepEqual(calls,['discover','save-plan','preflight']);
 await click('vpn-resume',plan.id);
 await verify();await submit();
 await find('#vpn-inspection').waitFor();
 assert.ok(!await find('[name=approvePackages]').isChecked());
 assert.ok(!await find('[name=refresh_indexes]').isChecked());
 assert.ok(await find('[data-action=vpn-dependencies]').isDisabled());
 await click('vpn-edit');
 await find('[name=port]').nth(2).fill('27000');
 await submit();await inspect();
 assert.equal(state.drafts.length,1);
 assert.notEqual(state.drafts[0].id,plan.id);
 assert.deepEqual(state.drafts[0].channels,[...plan.channels.slice(0,2),{...plan.channels[2],port:27000}]);
 state.drafts=[];
 await click('vpn-refresh');
 await until('Server state changed. Review saved channels before retrying.');
 assert.equal(await find('[data-action=vpn-dependencies],#vps-secret').count(),0);
 assert.deepEqual(calls,['discover','save-plan','preflight','discover','preflight','discover','save-plan','preflight']);
 assert.deepEqual(errors,[]);
});
