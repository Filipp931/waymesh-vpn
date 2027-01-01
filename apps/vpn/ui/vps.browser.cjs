// Real owner login, embedded assets and CSP. All VPS calls stop in Chromium.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {readFile}=require('node:fs/promises');
const {fixture}=require('./browser-fixture.cjs');

const fingerprint='SHA256:'+'A'.repeat(43),server='198.51.100.10';
const saved={server,port:24465,ssh_port:22,fingerprint,device:false,status:'ready',id:crypto.randomUUID()};
const vpn=(overrides={})=>({
 relay_available:true,worker_available:true,busy:false,active_id:null,
 connection:'disconnected',installations:[],error:null,...overrides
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
    return route.fulfill({json:state});
   }
   assert.equal(request.method(),'POST');
   const name=url.pathname.split('/').at(-1);
   calls.push(name);
   const response=await post(name,request.postDataJSON());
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
 await until('Private and shared (CGNAT) addresses are unsupported.');
 await find('[name=server]').fill(server);
 await submit();
 await until(fingerprint);
 assert.equal(await find('#vps-secret').count(),0);
 assert.deepEqual(calls,['discover']);
 await submit();
 await until('Install & connect');
 await find('#vps-secret').fill(secret);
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
 assert.deepEqual(calls,['discover','install','connect','disconnect']);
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
 assert.deepEqual(calls,['probe','discover','discover','install','discover','remove']);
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
 await submit();
 await until(fingerprint);
 await submit();
 await find('#vps-secret').fill(crypto.randomUUID());
 await submit();
 await until('Get profile');
 assert.deepEqual(calls,['discover','install']);
 await p.setViewportSize({width:375,height:812});
 await click('vpn-profile');
 await fits();
 assert.deepEqual(calls,['discover','install']);
 const next=p.waitForEvent('download');
 await click('vpn-download');
 const download=await next;
 assert.equal(download.suggestedFilename(),'waymesh-24466.waymesh');
 const data=await readFile(await download.path(),'utf8');
 assert.ok(data===JSON.stringify({format:'waymesh-client/v1',server,port:device.port,key}));
 assert.ok(!(await p.content()).includes(key));
 assert.ok(await p.evaluate(()=>!localStorage.length&&!sessionStorage.length));
 assert.deepEqual(calls,['discover','install','export']);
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
 assert.deepEqual(calls,[]);
});
