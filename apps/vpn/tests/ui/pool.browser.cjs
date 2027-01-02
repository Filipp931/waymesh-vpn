// Real embedded console, owner login and CSP. No VPS request leaves Chromium.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {join}=require('node:path');
const {fixture,fulfillVps}=require('./browser-fixture.cjs');

const methods=['2022-blake3-aes-256-gcm','2022-blake3-aes-128-gcm','2022-blake3-chacha20-poly1305'];
const channel=i=>({
 id:crypto.randomUUID(),device:false,status:'ready',ssh_port:22,change_pending:null,
 server:i<2?'198.51.100.10':'203.0.113.20',port:24465+i,method:methods[i%3],
 probe_ms:44+i,probed_at:1798808400
});
const idle={connection:'disconnected',active_id:null,pool:null,busy:false,error:null};
const stateFor=installations=>({...idle,worker_available:true,relay_available:true,installations,trial_pending:[]});
const starting=(ids,mode)=>({
 active_id:ids[0],connection:'connecting',busy:true,
 pool:{mode,channels:ids.map(id=>({id,healthy:null})),active_id:null,latency_ms:null,checked_at:null,switches:0,history:[]}
});
function report(state,reason,index,health,switches=0){
 const {pool}=state,from_id=pool.active_id,to_id=pool.channels[index]?.id??null;
 const at=1798808400+pool.history.length*10;
 Object.assign(state,{busy:false,connection:to_id?'connected':'outage'});
 Object.assign(pool,{active_id:to_id,latency_ms:to_id?52:null,switches});
 if(reason!=='stale')pool.checked_at=at;
 pool.channels.forEach((c,i)=>c.healthy=health[i]);
 pool.history.unshift({at,reason,from_id,to_id});
}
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
   const name=url.pathname.split('/').at(-1),input=request.postDataJSON();
   calls.push({name,input});
   const response=await post(name,input);
   return route.fulfill({json:response,status:response.error?502:200});
  });
 });
 const select=async id=>owner.find('#vpn-pool-add').selectOption(id);
 const capture=async name=>{
  if(process.env.WAYMESH_POOL_PREVIEW)
   await owner.p.screenshot({path:join(process.env.WAYMESH_POOL_PREVIEW,name+'.png')});
 };
 const refresh=async label=>{await owner.click('vpn-refresh');await owner.until(label)};
 return {...owner,calls,select,capture,refresh};
}

test('explicit ordered pool, same and different hosts, failover, outage, recovery and stable disconnect handle',async t=>{
 const [a,b,c]=[0,1,2].map(channel);
 const state=stateFor([a,b,c,{...channel(3),device:true},{...channel(4),status:'pending'},{...channel(5),status:'failed'}]);
 const ids=[b.id,a.id,c.id],gate=Promise.withResolvers(),request=Promise.withResolvers();
 const {p,find,click,until,fits,errors,calls,select,capture,refresh}=await open(t,state,async(name,input)=>{
  if(name==='pool'){
   Object.assign(state,starting(input.ids,input.mode));
   request.resolve();
   await gate.promise;
   return {ok:true};
  }
  assert.equal(name,'disconnect');
  Object.assign(state,idle);
  return {ok:true};
 });
 const available=()=>find('#vpn-pool-add option:not([value=""])').evaluateAll(options=>options.map(o=>o.value));
 assert.deepEqual(await available(),[a.id,b.id,c.id]);
 await select(a.id);
 assert.deepEqual(await available(),[b.id,c.id]);
 assert.ok(await find('[data-action=vpn-pool-connect]').isDisabled());
 await select(b.id);
 await until('All channels share one VPS. Add another VPS to cover a host failure.');
 await select(c.id);
 await click('vpn-pool-mode','priority');
 await click('vpn-pool-up',b.id);
 assert.deepEqual(await find('[data-member]').evaluateAll(nodes=>nodes.map(n=>n.dataset.member)),ids);
 await fits();
 await click('theme');
 await click('language');
 await fits();
 const oneLine=()=>find('[data-action=vpn-pool-mode]').evaluateAll(buttons=>buttons.every(b=>b.scrollHeight<40));
 assert.ok(await oneLine());
 await capture('pool');
 await p.setViewportSize({width:320,height:820});
 await fits();
 assert.ok(await oneLine());
 await click('vpn-refresh');
 assert.deepEqual(calls,[]);
 try{
  await click('vpn-pool-connect');
  await request.promise;
  assert.deepEqual(calls,[{name:'pool',input:{ids,mode:'priority'}}]);
  await refresh('Подключение…');
  assert.equal(await find('.pool-path.live,.relay.current,.tunnel-on').count(),0);
  assert.ok(await find('[data-action=vpn-disconnect]').isEnabled());
  assert.equal(await find('[data-action=vpn-connect]').count(),0);
  await fits();
  report(state,'selected',0,[true,true,true]);
 }finally{gate.resolve()}
 await until('VPN подключён');
 await until('TCP + UDP · 52 мс');
 await p.setViewportSize({width:1366,height:900});
 report(state,'failover',2,[false,false,true],1);
 await refresh('Переход на резервный канал');
 await find('#notice').getByText('Переход на резервный канал').waitFor();
 assert.equal(await find('.relay.current').getAttribute('data-relay'),c.id);
 assert.equal(await find('.pool-path.live').getAttribute('data-path'),c.id);
 assert.match(await find('.lead').textContent(),/203\.0\.113\.20:24467/);
 assert.equal(await find('[data-action=vpn-disconnect]').getAttribute('data-value'),b.id);
 await capture('pool-failover');
 await find('#vpn-events summary').click();
 assert.equal(await find('#vpn-events li').count(),2);
 report(state,'outage',null,[false,false,false],1);
 await refresh('Ожидаем восстановления VPN');
 assert.equal(await find('#vpn-events[open] li').count(),3);
 assert.equal(await find('.pool-path.live,.relay.current,.tunnel-on').count(),0);
 assert.ok(await find('[data-action=vpn-disconnect]').isEnabled());
 assert.equal(await find('[data-action=vpn-probe]:enabled').count(),0);
 await click('theme');
 await click('language');
 await until('Waiting for VPN recovery');
 assert.equal(await find('#notice').textContent(),'All channels down');
 await fits();
 await capture('pool-outage');
 await p.setViewportSize({width:360,height:800});
 await find('#vpn-events summary').click();
 await fits();
 report(state,'recovered',1,[false,true,false],2);
 await refresh('VPN recovered');
 await find('#notice').getByText('VPN recovered').waitFor();
 assert.equal(await find('.pool-path.live').getAttribute('data-path'),a.id);
 report(state,'restored',1,[true,true,false],2);
 await refresh('Backup restored');
 await click('vpn-disconnect');
 await until('VPN disconnected');
 assert.equal(await find('#notice').textContent(),'');
 assert.deepEqual(calls.slice(1),[{name:'disconnect',input:{id:b.id}}]);
 assert.ok(await p.evaluate(()=>!localStorage.length&&!sessionStorage.length));
 assert.deepEqual(errors,[]);
});

test('selection limit, changed eligibility, modes and refused launch never connect implicitly',async t=>{
 const state=stateFor(Array.from({length:9},(_,i)=>channel(i)));
 const ids=state.installations.map(c=>c.id);
 const {p,find,click,until,fits,calls,errors,select}=await open(t,state,async()=>({error:'<em>Launch refused</em>'}));
 for(const id of ids.slice(0,6))await select(id);
 assert.ok(await find('#vpn-pool-add').isDisabled());
 await click('vpn-pool-drop',ids[0]);
 await select(ids[8]);
 await click('vpn-pool-down',ids[1]);
 state.installations[2].status='failed';
 await click('vpn-refresh');
 await until('5 / 6');
 assert.equal(await find('[data-member="'+ids[2]+'"]').count(),0);
 assert.deepEqual(calls,[]);
 await click('vpn-pool-connect');
 await until('<em>Launch refused</em>');
 assert.equal(await find('em').count(),0);
 await click('vpn-pool-mode','round_robin');
 await until('Rotate through available channels at intervals of at least 60 seconds. Failures trigger an earlier switch.');
 await p.setViewportSize({width:360,height:840});
 await fits();
 await click('vpn-pool-connect');
 await until('<em>Launch refused</em>');
 const order=[ids[1],ids[3],ids[4],ids[5],ids[8]];
 assert.deepEqual(calls,['quality','round_robin'].map(mode=>({name:'pool',input:{mode,ids:order}})));
 assert.deepEqual(errors,[]);
});

test('a stale worker report clears the live path and keeps explicit shutdown available',async t=>{
 const state=stateFor([channel(0),channel(1)]);
 const ids=state.installations.map(r=>r.id);
 Object.assign(state,starting(ids,'round_robin'));
 report(state,'selected',0,[true,true]);
 const {find,click,until,calls,errors,refresh}=await open(t,state,async()=>{
  Object.assign(state,idle);
  return {ok:true};
 });
 await until('VPN connected');
 report(state,'round_robin',1,[true,true],1);
 await refresh('Scheduled rotation');
 report(state,'stale',null,[null,null],1);
 await refresh('Status overdue');
 await until('Waiting for VPN recovery');
 assert.equal(await find('.tunnel-on,.relay.current,.pool-path.live').count(),0);
 assert.equal(await find('.pool-path').getByText('No recent data').count(),2);
 assert.ok(!(await find('.pool').textContent()).includes('52 ms'));
 assert.deepEqual(calls,[]);
 await click('vpn-disconnect');
 await until('VPN disconnected');
 assert.deepEqual(calls,[{name:'disconnect',input:{id:ids[0]}}]);
 assert.deepEqual(errors,[]);
});

test('a single channel outage and an unsupported build never offer a pool',async t=>{
 const state=stateFor([channel(0),{...channel(1),device:true}]);
 const id=state.installations[0].id;
 const {find,click,until,calls,errors,refresh}=await open(t,state,async()=>{
  Object.assign(state,idle,{worker_available:false,installations:[channel(2),channel(3)]});
  return {ok:true};
 });
 await until('Connect');
 assert.equal(await find('.pool').count(),0);
 Object.assign(state,{active_id:id,connection:'outage'});
 await refresh('Waiting for VPN recovery');
 assert.equal(await find('.tunnel-on,.pool').count(),0);
 await click('vpn-disconnect');
 await until('VPN disconnected');
 assert.equal(await find('.pool,[data-action=vpn-connect]').count(),0);
 assert.deepEqual(calls,[{name:'disconnect',input:{id}}]);
 assert.deepEqual(errors,[]);
});

test('disconnect while awaiting approval holds the lease until shutdown completes',async t=>{
 const state=stateFor([channel(0),channel(1)]);
 const ids=state.installations.map(r=>r.id);
 const started=Promise.withResolvers(),stop=Promise.withResolvers(),done=Promise.withResolvers();
 const {find,click,select,until,calls,errors,refresh}=await open(t,state,async(name,input)=>{
  if(name==='pool'){
   Object.assign(state,starting(input.ids,input.mode));
   started.resolve();
   await done.promise;
   return {error:'Connection cancelled.'};
  }
  assert.equal(name,'disconnect');
  state.connection='disconnecting';
  stop.resolve();
  await done.promise;
  Object.assign(state,idle);
  return {ok:true};
 });
 try{
  for(const id of ids)await select(id);
  await click('vpn-pool-connect');
  await started.promise;
  await refresh('Connecting…');
  await click('vpn-disconnect');
  await stop.promise;
  await refresh('Disconnecting…');
  assert.ok(await find('[data-action=vpn-disconnect]').isDisabled());
  assert.equal(await find('[data-action=vpn-pool-connect],.tunnel-on').count(),0);
 }finally{done.resolve()}
 await until('VPN disconnected');
 await until('Connection cancelled.');
 assert.deepEqual(calls,[{name:'pool',input:{ids,mode:'quality'}},{name:'disconnect',input:{id:ids[0]}}]);
 assert.deepEqual(errors,[]);
});

test('priority may start on a backup, a failed status read hides old health without reconnecting',async t=>{
 const state=stateFor([channel(0),channel(1)]);
 const ids=state.installations.map(r=>r.id);
 Object.assign(state,starting(ids,'priority'));
 report(state,'selected',1,[false,true]);
 const {p,find,refresh,calls,errors}=await open(t,state,()=>assert.fail());
 await find('.pool-event').getByText('Started on a backup').waitFor();
 await p.route(/\/api\/vps$/,route=>route.fulfill({status:503,json:{error:'No status'}}),{times:1});
 await refresh('Status unavailable');
 assert.equal(await find('.pool-path.live,.pool-event,.relay.current,.tunnel-on').count(),0);
 assert.ok(await find('[data-action=vpn-disconnect]').isEnabled());
 await refresh('VPN connected');
 report(state,'priority',0,[true,true],1);
 await refresh('Returned to a higher priority');
 assert.equal(await find('.pool-path.live').getAttribute('data-path'),ids[0]);
 assert.deepEqual(calls,[]);
 assert.deepEqual(errors,[]);
});

test('disconnect after failover and total outage survives a truncated status response',async t=>{
 const state=stateFor([channel(0),channel(1)]);
 const ids=state.installations.map(r=>r.id);
 Object.assign(state,starting(ids,'priority'));
 report(state,'selected',0,[true,true]);
 const {p,find,click,refresh,until,calls,errors}=await open(t,state,async()=>{
  Object.assign(state,idle);
  return {ok:true};
 });
 report(state,'failover',1,[false,true],1);
 await refresh('Switched to a backup');
 report(state,'outage',null,[false,false],1);
 await refresh('Waiting for VPN recovery');
 assert.equal(await find('[data-action=vpn-disconnect]').getAttribute('data-value'),ids[0]);
 await p.route(/\/api\/vps$/,route=>route.fulfill({contentType:'application/json',body:'{"active_id":'}),{times:1});
 await refresh('Status unavailable');
 assert.equal(await find('#notice').textContent(),'');
 assert.equal(await find('.pool-path.live,.pool-event,.relay.current,.tunnel-on').count(),0);
 await click('vpn-disconnect');
 await until('VPN disconnected');
 assert.deepEqual(calls,[{name:'disconnect',input:{id:ids[0]}}]);
 assert.deepEqual(errors,[]);
});

test('a single channel is live only between confirmed readiness and shutdown',async t=>{
 const state=stateFor([channel(0)]);
 const id=state.installations[0].id;
 Object.assign(state,{active_id:id,connection:'connecting',busy:true});
 const {find,click,refresh,until,calls,errors}=await open(t,state,async()=>{
  Object.assign(state,{connection:'disconnecting'});
  return {ok:true};
 });
 await until('Connecting…');
 assert.equal(await find('.tunnel-on,.relay.current,.pool').count(),0);
 Object.assign(state,{connection:'connected',busy:false});
 await refresh('VPN connected');
 assert.equal(await find('.relay.current').getAttribute('data-relay'),id);
 await click('vpn-disconnect');
 await until('Disconnecting…');
 assert.equal(await find('.tunnel-on,.relay.current,.pool').count(),0);
 assert.ok(await find('[data-action=vpn-disconnect]').isDisabled());
 Object.assign(state,idle,{connection:'failed',error:'Shutdown failed.'});
 await refresh('Tunnel failed');
 await until('Shutdown failed.');
 assert.equal(await find('[data-action=vpn-disconnect]').count(),0);
 assert.deepEqual(calls,[{name:'disconnect',input:{id}}]);
 assert.deepEqual(errors,[]);
});
