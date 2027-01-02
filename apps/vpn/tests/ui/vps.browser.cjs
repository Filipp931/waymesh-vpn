// Real owner login, embedded assets and CSP. All VPS calls stop in Chromium.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {readFile}=require('node:fs/promises');
const {fixture,fulfillVps,savedSetup,activateSetup}=require('./browser-fixture.cjs');

const fingerprint='SHA256:'+'A'.repeat(43),server='198.51.100.10';
const saved={server,port:24465,ssh_port:22,fingerprint,device:false,status:'ready',id:crypto.randomUUID(),change_pending:null};
const vpn=(overrides={})=>({
 relay_available:true,worker_available:true,busy:false,active_id:null,
 connection:'disconnected',installations:[],trial_pending:[],error:null,...overrides
});
async function open(t,state,post){
 const calls=[];
 const owner=await fixture(t,async p=>{
  await p.route(/\/api\/vps(?:\/.*)?$/,async route=>{
   const request=route.request(),url=new URL(request.url());
   assert.ok(request.headers().authorization?.startsWith('Bearer '));
   assert.ok(!url.search);
   if(url.pathname==='/api/vps'){
    assert.equal(request.method(),'GET');
    return fulfillVps(route,state);
   }
   assert.equal(request.method(),'POST');
   const name=url.pathname.split('/').at(-1);
   calls.push(name);
   const input=request.postDataJSON();
   if(name==='save-plan')return route.fulfill({json:savedSetup(state,input)});
   if(name==='install'||name==='batch')activateSetup(state,input);
   if(name==='preflight'){
    assert.ok(input.fingerprint===fingerprint&&input.server===server&&input.ssh_port===22);
    assert.ok(!!input.password!==!!input.private_key);
    assert.ok(input.ports.length>0&&input.ports.length<=16);
    return route.fulfill({json:{
     os:'debian',x86_64:true,systemd:true,root:true,space:true,paths:true,busy:false,apt:true,indexes:true,
     missing:[],packages:[],suggested:[],ports:input.ports.map(port=>({port,state:'free',firewall:'unknown'}))
    }});
   }
   const response=await post(name,input);
   return route.fulfill({json:response,status:response.error?502:200});
  });
 });
 return {...owner,calls};
}

test('fingerprint confirmation precedes credentials, then install and wait for actual tunnel status',async t=>{
 const state=vpn(),secret=crypto.randomUUID();
 const release=Promise.withResolvers();
 const {p,find,click,submit,until,fits,errors,calls}=await open(t,state,async(name,input)=>{
  if(name==='discover'){
   assert.deepEqual(input,{server,ssh_port:22});
   return {fingerprint};
  }
  if(name==='install'){
   assert.ok(input.password===secret&&!input.private_key);
   assert.ok(input.device===false&&input.port===24465&&input.fingerprint===fingerprint);
   state.installations=[saved];
   return {id:saved.id};
  }
  assert.deepEqual(input,{id:saved.id});
  if(name==='connect'){
   Object.assign(state,{active_id:saved.id,connection:'connecting',busy:true});
   await release.promise;
   return {error:'Connection cancelled.'};
  }
  assert.equal(name,'disconnect');
  Object.assign(state,{active_id:null,connection:'disconnected',busy:false});
  return {ok:true};
 });
 await until('Connect your VPS');
 await click('vpn-mode','manual');
 await until('Private and shared (CGNAT) addresses are unsupported.');
 await find('[name=server]').fill(server);
 await submit();
 await until(fingerprint);
 assert.equal(await find('#vps-secret').count(),0);
 assert.deepEqual(calls,['discover']);
 await submit();
 await until('Check server');
 await find('#vps-secret').fill(secret);
 await submit();
 await until('Install & connect');
 assert.deepEqual(calls,['discover','save-plan','preflight']);
 assert.ok(!(await p.content()).includes(secret));
 await submit();
 try{
  await until('Starting the tunnel. Check for a Windows prompt.');
  assert.equal(await find('#vps-secret').count(),0);
  assert.ok(!(await p.content()).includes(secret));
  await click('vpn-refresh');
  await until('Connecting…');
  assert.equal(await find('[data-action=vpn-profile]').count(),0);
  await fits();
  await click('vpn-disconnect');
  await until('VPN disconnected');
 }finally{release.resolve()}
 await until('Connect');
 assert.deepEqual(calls,['discover','save-plan','preflight','install','connect','disconnect']);
 assert.deepEqual(errors,[]);
});

test('retry, authenticated probe, independent pin check and removal with fresh root login',async t=>{
 const state=vpn({installations:[{...saved,status:'pending'}],worker_available:false});
 const secret=crypto.randomUUID(),fresh=crypto.randomUUID();
 let pin=fingerprint;
 const {p,find,click,submit,until,fits,calls,errors}=await open(t,state,async(name,input)=>{
  if(name==='probe'){
   assert.deepEqual(input,{id:saved.id});
   Object.assign(state.installations[0],{status:'failed',error:'<b>unverified</b>'});
   return {error:'<b>unverified</b>'};
  }
  if(name==='discover')return {fingerprint:pin};
  if(name==='install'){
   assert.ok(input.private_key===secret&&!input.password&&input.device===false);
   assert.equal(input.resume_id,saved.id);
   state.installations=[saved];
   return {id:saved.id};
  }
  assert.equal(name,'remove');
  assert.ok(input.password===fresh&&input.id===saved.id&&input.fingerprint===fingerprint);
  state.installations=[];
  return {ok:true};
 });
 await until('Pending verification');
 await click('vpn-probe');
 await until('Check failed');
 await until('<b>unverified</b>');
 pin='SHA256:'+'B'.repeat(43);
 await click('vpn-retry');
 await until('SSH host key changed or invalid. Stop and verify the VPS with your provider.');
 assert.equal(await find('#vps-secret').count(),0);
 pin=fingerprint;
 await click('vpn-retry');
 await until(fingerprint);
 await submit();
 await click('vpn-method','key');
 await find('textarea#vps-secret').fill(secret);
 await submit();
 await until('Install & verify');
 await submit();
 await until('TCP and UDP verified');
 assert.equal(await find('[data-action=vpn-connect]').count(),0);
 await p.setViewportSize({width:360,height:800});
 await click('language');
 await click('theme');
 await click('vpn-remove');
 await until(fingerprint);
 await fits();
 await submit();
 assert.equal(await find('#vps-secret').inputValue(),'');
 await find('#vps-secret').fill(fresh);
 await submit();
 assert.ok(!calls.includes('remove'));
 await find('input[type=checkbox]').check();
 await submit();
 await find('[name=server]').waitFor();
 await fits();
 assert.deepEqual(calls,['probe','discover','discover','preflight','install','discover','remove']);
 assert.deepEqual(errors,[]);
});

test('separate device port, explicit downloads only, no desktop key export',async t=>{
 const state=vpn({installations:[saved]});
 const device={...saved,id:crypto.randomUUID(),device:true,port:24466};
 const key=Buffer.alloc(32,7).toString('base64');
 const {p,find,click,submit,until,fits,calls,errors}=await open(t,state,async(name,input)=>{
  if(name==='discover')return {fingerprint};
  if(name==='install'){
   assert.ok(input.port===device.port&&input.device);
   state.installations.push(device);
   return {id:device.id};
  }
  assert.equal(name,'export');
  assert.deepEqual(input,{id:device.id});
  return {format:'waymesh-client/v1',key,server,port:device.port};
 });
 await click('vpn-add');
 assert.equal(await find('[name=port]').inputValue(),'24466');
 await click('vpn-mode','manual');
 await submit();
 await until(fingerprint);
 await submit();
 await find('#vps-secret').fill(crypto.randomUUID());
 await submit();
 await until('Install & verify');
 await submit();
 await until('Get profile');
 assert.deepEqual(calls,['discover','save-plan','preflight','install']);
 await p.setViewportSize({width:375,height:812});
 await click('vpn-profile');
 await fits();
 assert.deepEqual(calls,['discover','save-plan','preflight','install']);
 const next=p.waitForEvent('download');
 await click('vpn-download');
 const download=await next;
 assert.equal(download.suggestedFilename(),'waymesh-24466.waymesh');
 const data=await readFile(await download.path(),'utf8');
 assert.ok(data===JSON.stringify({format:'waymesh-client/v1',server,port:device.port,key}));
 assert.ok(!(await p.content()).includes(key));
 assert.ok(await p.evaluate(()=>!localStorage.length&&!sessionStorage.length));
 assert.deepEqual(calls,['discover','save-plan','preflight','install','export']);
 assert.deepEqual(errors,[]);
});

test('active tunnel blocks all direct checks including a second port on the same host',async t=>{
 const other={...saved,id:crypto.randomUUID(),device:true,port:24466};
 const state=vpn({installations:[saved,other],active_id:saved.id,connection:'connected'});
 const {find,click,until,calls}=await open(t,state,()=>assert.fail());
 await until('VPN connected');
 const probes=find('[data-action=vpn-probe]');
 assert.equal(await probes.count(),2);
 for(const button of await probes.all())assert.ok(await button.isDisabled());
 assert.ok(await find('[data-action=vpn-profile]').isEnabled());
 Object.assign(state,{active_id:null,connection:'disconnected'});
 await click('vpn-refresh');
 await until('VPN disconnected');
 for(const button of await probes.all())assert.ok(await button.isEnabled());
 assert.deepEqual(calls,[]);
});

test('no relay payload opens the route simulator and disables deployment',async t=>{
 const {click,find,share,until,calls}=await open(t,vpn({relay_available:false,worker_available:false}),()=>assert.fail());
 await share(1,70);
 await click('vpn');
 await until('This build cannot install relays. Open the packaged release to add a VPS.');
 assert.equal(await find('[name=server]').count(),0);
 assert.equal(await find('[data-action=vpn-trial],.lab-preview').count(),0);
 assert.deepEqual(calls,[]);
});

const methods=['2022-blake3-aes-256-gcm','2022-blake3-aes-128-gcm','2022-blake3-chacha20-poly1305'];
const many=()=>Array.from({length:25},(_,i)=>({
 ...saved,id:crypto.randomUUID(),port:saved.port+i,server:'198.51.100.'+(10+Math.floor(i/10)),
 device:i===3,method:methods[i%3],probe_ms:85+i,probed_at:1798808400+i,
 ...i%7===2?{status:'failed',error:'UDP timeout'}:{}
}));

test('large channel list, filtering, sequential checks across pages and chosen tunnel only',async t=>{
 const state=vpn({installations:many()});
 const target=state.installations.at(-1),probed=[];
 const {p,find,click,until,fits,calls,errors}=await open(t,state,async(name,input)=>{
  if(name==='probe'){
   const channel=state.installations[probed.length];
   assert.deepEqual(input,{id:channel.id});
   probed.push(input.id);
   return channel.error?{error:channel.error}:{ok:true};
  }
  assert.equal(name,'connect');
  assert.deepEqual(input,{id:target.id});
  Object.assign(state,{active_id:target.id,connection:'connected'});
  return {ok:true};
 });
 await until('1–8 of 25');
 await until('ChaCha20-Poly1305');
 assert.equal(await find('[data-relay]').count(),8);
 assert.equal(await find('[data-action=vpn-connect]').count(),6);
 assert.match(await find('[data-relay]').first().textContent(),/85 ms/);
 await click('theme');
 await click('language');
 await until('1–8 из 25');
 await fits();
 if(process.env.WAYMESH_CHANNELS_PREVIEW)
  await p.screenshot({path:process.env.WAYMESH_CHANNELS_PREVIEW,fullPage:true});
 await p.setViewportSize({width:360,height:800});
 await fits();
 await click('language');
 await click('vpn-page','8');
 await until('9–16 of 25');
 await find('#vpn-filter').selectOption('failed');
 await until('1–4 of 4');
 assert.equal(await find('[data-action=vpn-connect]').count(),0);
 await find('#vpn-search').fill('chacha20');
 await until('1–2 of 2');
 await find('#vpn-filter').selectOption('all');
 await find('#vpn-search').fill(target.server+':'+target.port);
 await until('1–1 of 1');
 await click('vpn-all');
 await until('Checked 25/25 · Failed 4');
 assert.deepEqual(probed,state.installations.map(r=>r.id));
 await click('vpn-connect',target.id);
 await until('VPN connected');
 assert.ok(await find('[data-action=vpn-all]').isDisabled());
 assert.ok(await find('[data-action=vpn-another]').isDisabled());
 assert.equal(calls.length,26);
 await fits();
 assert.deepEqual(errors,[]);
});

test('one SSH confirmation per batch, no automatic connection, no hidden duplicate ports',async t=>{
 const state=vpn({installations:[saved]}),secret=crypto.randomUUID();
 const {p,find,click,submit,until,fits,calls,errors}=await open(t,state,async(name,input)=>{
  if(name==='discover'){
   assert.deepEqual(input,{server,ssh_port:22});
   return {fingerprint};
  }
  assert.equal(name,'batch');
  assert.ok(input.private_key===secret&&!input.password&&!input.device);
  assert.equal(input.fingerprint,fingerprint);
  assert.deepEqual(input.channels,methods.map((method,i)=>({port:24466+i,method})));
  const results=input.channels.map((c,i)=>({...c,id:crypto.randomUUID(),status:i?'ready':'failed',
   probe_ms:i+30,probed_at:1798808400,error:i?null:'<em>timeout</em>'}));
  state.installations.push(...results.map(r=>({...saved,...r})));
  return {results};
 });
 await click('vpn-another',saved.id);
 assert.equal(await find('[name=server]').inputValue(),server);
 assert.equal(await find('[name=port]').inputValue(),'24466');
 await click('vpn-preset','12');
 for(let i=12;i<16;i++)await click('vpn-append');
 assert.ok(await find('[data-action=vpn-append]').isDisabled());
 assert.equal(await find('[data-plan]').count(),16);
 await click('vpn-drop','15');
 assert.equal(await find('[data-plan]').count(),15);
 await click('vpn-preset','3');
 if(process.env.WAYMESH_SETUP_PREVIEW){
  await click('language');
  await p.screenshot({path:process.env.WAYMESH_SETUP_PREVIEW,fullPage:true});
  await click('language');
 }
 const ports=find('[data-plan] [name=port]');
 await ports.nth(1).fill('24466');
 await submit();
 await until('Choose distinct, unused VPN ports different from SSH.');
 await ports.nth(1).fill('24465');
 await submit();
 assert.deepEqual(calls,[]);
 await ports.nth(1).fill('24467');
 await p.setViewportSize({width:360,height:800});
 await click('language');
 await fits();
 await click('language');
 await submit();
 await until(fingerprint);
 await until('Services to install · 3');
 assert.equal(await find('#vps-secret').count(),0);
 await fits();
 await submit();
 await click('vpn-method','key');
 await find('#vps-secret').fill(secret);
 await submit();
 assert.ok(!(await find('[name=connectFirst]').isChecked()));
 await submit();
 await until('Verified 2 / 3');
 await until('<em>timeout</em>');
 assert.equal(await find('em').count(),0);
 assert.equal(await find('.outcomes > div').count(),3);
 assert.equal(await find('[data-relay]').count(),4);
 assert.deepEqual(calls,['discover','save-plan','preflight','batch']);
 assert.ok(!(await p.content()).includes(secret));
 assert.ok(await p.evaluate(()=>!localStorage.length&&!sessionStorage.length));
 await fits();
 assert.deepEqual(errors,[]);
});

test('explicit batch connection skips failed channels and honors edited method',async t=>{
 const state=vpn();
 const {find,click,submit,until,calls,errors}=await open(t,state,async(name,input)=>{
  if(name==='discover')return {fingerprint};
  if(name==='batch'){
   assert.deepEqual(input.channels,[{port:24465,method:methods[2]},{port:31000,method:methods[1]}]);
   const results=input.channels.map((c,i)=>({...c,id:crypto.randomUUID(),status:i?'ready':'failed'}));
   state.installations=results.map(r=>({...saved,...r}));
   return {results};
  }
  assert.equal(name,'connect');
  assert.deepEqual(input,{id:state.installations[1].id});
  Object.assign(state,{active_id:input.id,connection:'connected'});
  return {ok:true};
 });
 await find('[name=server]').fill(server);
 await click('vpn-mode','advanced');
 await find('[name=cipher]').selectOption(methods[2]);
 await click('vpn-append');
 await find('[name=port]').nth(1).fill('31000');
 await submit();
 await until(fingerprint);
 await submit();
 await find('#vps-secret').fill(crypto.randomUUID());
 await submit();
 await find('[name=connectFirst]').check();
 await submit();
 await until('VPN connected');
 assert.deepEqual(calls,['discover','save-plan','preflight','batch','connect']);
 assert.deepEqual(errors,[]);
});

test('stopping a multi-channel check waits for the current response and skips the rest',async t=>{
 const state=vpn({installations:many()});
 const release=Promise.withResolvers();
 const {find,click,until,calls,errors}=await open(t,state,async name=>{
  assert.equal(name,'probe');
  await release.promise;
  return {ok:true};
 });
 try{
  await click('vpn-all');
  await until('Stop after this check');
  await click('vpn-stop');
  assert.ok(await find('[data-action=vpn-all]').isDisabled());
 }finally{release.resolve()}
 await find('[data-action=vpn-all]:enabled').waitFor();
 assert.deepEqual(calls,['probe']);
 assert.deepEqual(errors,[]);
});

test('advanced device setup uses one v2 profile, rejects mismatched methods and key lengths',async t=>{
 const state=vpn({installations:[saved]});
 const device={...saved,id:crypto.randomUUID(),port:24466,method:methods[1],device:true};
 const profile={format:'waymesh-client/v2',server,port:device.port,method:methods[1],key:Buffer.alloc(16,7).toString('base64')};
 let payload={...profile,method:methods[2]};
 const {p,find,click,submit,until,calls,errors}=await open(t,state,async(name,input)=>{
  if(name==='discover')return {fingerprint};
  if(name==='install'){
   assert.ok(input.device&&input.port===device.port&&input.method===methods[1]&&!input.channels);
   state.installations.push(device);
   return {id:device.id};
  }
  assert.equal(name,'export');
  assert.deepEqual(input,{id:device.id});
  return payload;
 });
 await click('vpn-add');
 await click('vpn-mode','advanced');
 assert.equal(await find('[data-action=vpn-preset]').count(),0);
 const selector=find('[name=deviceCipher]');
 assert.equal(await selector.inputValue(),methods[0]);
 await selector.selectOption(methods[1]);
 await submit();
 await until(fingerprint);
 await submit();
 await find('#vps-secret').fill(crypto.randomUUID());
 await submit();
 await until('Install & verify');
 await submit();
 await until('Get profile');
 const downloads=[];
 p.on('download',download=>downloads.push(download));
 const invalid=[{method:methods[2]},{key:Buffer.alloc(32,7).toString('base64')},
  {key:Buffer.alloc(16).toString('base64')},{extra:'unknown'}];
 for(const bad of invalid){
  payload={...profile,...bad};
  await click('vpn-profile');
  await click('vpn-download');
  await until('Cannot prepare this private profile.');
 }
 assert.equal(downloads.length,0);
 payload=profile;
 const next=p.waitForEvent('download');
 await click('vpn-profile');
 await click('vpn-download');
 const data=await readFile(await (await next).path(),'utf8');
 assert.ok(data===JSON.stringify(profile));
 assert.ok(!(await p.content()).includes(profile.key));
 assert.deepEqual(calls,['discover','save-plan','preflight','install',...invalid.map(()=>'export'),'export']);
 assert.deepEqual(errors,[]);
});

test('ChaCha20 device profile requires the same v2 method and 32 key bytes',async t=>{
 const device={...saved,device:true,method:methods[2]};
 const payload={format:'waymesh-client/v2',server,port:device.port,method:device.method,key:Buffer.alloc(32,3).toString('base64')};
 const {p,click,until,calls,errors}=await open(t,vpn({installations:[device]}),async name=>{
  assert.equal(name,'export');
  return payload;
 });
 await until('ChaCha20-Poly1305');
 await click('vpn-profile');
 const next=p.waitForEvent('download');
 await click('vpn-download');
 assert.ok(await readFile(await (await next).path(),'utf8')===JSON.stringify(payload));
 assert.ok(!(await p.content()).includes(payload.key));
 assert.deepEqual(calls,['export']);
 assert.deepEqual(errors,[]);
});

test('a skipped batch result has no installed channel and cannot trigger auto-connect',async t=>{
 const state=vpn();
 const {find,click,submit,until,calls,errors}=await open(t,state,async(name,input)=>{
  if(name==='discover')return {fingerprint};
  assert.equal(name,'batch');
  assert.equal(input.channels.length,3);
  const results=input.channels.map((c,i)=>({...c,id:i?null:saved.id,status:'failed',error:i?'Skipped':'Host key changed'}));
  state.installations=[{...saved,...results[0]}];
  return {results};
 });
 await find('[name=server]').fill(server);
 await click('vpn-mode','advanced');
 await click('vpn-preset','3');
 await submit();
 await until(fingerprint);
 await submit();
 await find('#vps-secret').fill(crypto.randomUUID());
 await submit();
 await find('[name=connectFirst]').check();
 await submit();
 await until('Verified 0 / 3');
 await until('Skipped');
 assert.equal(await find('[data-relay]').count(),1);
 assert.equal(await find('[data-action=vpn-connect]').count(),0);
 assert.deepEqual(calls,['discover','save-plan','preflight','batch']);
 assert.deepEqual(errors,[]);
});

test('lost batch reply preserves saved channels without reconnecting or leaking credentials',async t=>{
 const state=vpn(),secret=crypto.randomUUID();
 const {p,find,click,submit,until,calls,errors}=await open(t,state,name=>{
  assert.equal(name,'discover');
  return {fingerprint};
 });
 await p.route(/\/api\/vps\/batch$/,route=>{
  const {password,channels}=route.request().postDataJSON();
  assert.ok(password===secret&&channels.length===3);
  state.installations=[saved,{...saved,id:crypto.randomUUID(),port:24466,status:'pending'}];
  return route.fulfill({contentType:'application/json',body:'{"results":['});
 },{times:1});
 await find('[name=server]').fill(server);
 await click('vpn-mode','advanced');
 await click('vpn-preset','3');
 await submit();
 await until(fingerprint);
 await submit();
 await find('#vps-secret').fill(secret);
 await submit();
 await find('[name=connectFirst]').check();
 await submit();
 await until('Request interrupted. Check status before retrying.');
 await until('Pending verification');
 assert.equal(await find('.outcomes,#vps-secret,.pool').count(),0);
 assert.equal(await find('[data-action=vpn-connect]:enabled').count(),1);
 assert.ok(!(await p.content()).includes(secret));
 assert.deepEqual(calls,['discover','save-plan','preflight']);
 assert.deepEqual(errors,[]);
});

test('a same-port rotation invalidates the open removal before submission',async t=>{
 const record={...saved,generation:2};
 const state=vpn({installations:[record]});
 const {find,click,submit,until,calls,errors}=await open(t,state,name=>{
  assert.equal(name,'discover');
  return {fingerprint};
 });
 await click('vpn-remove');
 await until(fingerprint);
 await submit();
 await find('#vps-secret').fill(crypto.randomUUID());
 await find('input[type=checkbox]').check();
 record.generation++;
 await click('vpn-refresh');
 await until('Server state changed. Review saved channels before retrying.');
 assert.equal(await find('#vps-secret').count(),0);
 assert.deepEqual(calls,['discover']);
 assert.deepEqual(errors,[]);
});

test('an unconfirmed removal only offers a fresh pinned removal, never a reinstall',async t=>{
 const record={...saved,device:true,generation:7};
 const state=vpn({installations:[record]});
 const first=crypto.randomUUID(),fresh=crypto.randomUUID();
 const {p,find,click,submit,until,calls,errors}=await open(t,state,(name,input)=>{
  if(name==='discover')return {fingerprint};
  assert.equal(name,'remove');
  assert.ok(input.password===fresh&&input.id===record.id&&input.fingerprint===fingerprint);
  assert.equal(input.expected_generation,record.generation);
  state.installations=[];
  return {ok:true};
 });
 await p.route(/\/api\/vps\/remove$/,route=>{
  assert.ok(route.request().postDataJSON().password===first);
  assert.equal(route.request().postDataJSON().expected_generation,record.generation);
  Object.assign(record,{status:'failed',removal_pending:true,error:'Retry Remove.'});
  return route.fulfill({contentType:'application/json',body:'{"ok":'});
 },{times:1});
 for(const password of [first,fresh]){
  await click('vpn-remove');
  await until(fingerprint);
  await submit();
  assert.equal(await find('#vps-secret').inputValue(),'');
  await find('#vps-secret').fill(password);
  await find('input[type=checkbox]').check();
  await submit();
  if(password===first){
   await until('Request interrupted. Check status before retrying.');
   await until('Removal unconfirmed');
   await until('Retry Remove.');
   assert.equal(await find('[data-action=vpn-retry],[data-action=vpn-profile]').count(),0);
   assert.ok(!(await p.content()).includes(first));
  }
 }
 await find('[name=server]').waitFor();
 assert.ok(!(await p.content()).includes(fresh));
 assert.deepEqual(calls,['discover','discover','remove']);
 assert.deepEqual(errors,[]);
});
