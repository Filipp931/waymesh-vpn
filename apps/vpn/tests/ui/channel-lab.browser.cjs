// Synthetic SSH, VPS and worker only. Exercise the embedded UI under its real CSP.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {join}=require('node:path');
const {fixture,fulfillVps,savedSetup,activateSetup}=require('./browser-fixture.cjs');
const server='32.10.0.1',port=24465,ssh_port=22,fingerprint='SHA256:'+'A'.repeat(43);
const methods=['2022-blake3-aes-256-gcm','2022-blake3-aes-128-gcm','2022-blake3-chacha20-poly1305','vless-tls'];
const auto=[methods[0],methods[3],'hysteria2','wireguard'];
const record=fields=>({server,port,ssh_port,fingerprint,method:methods[0],id:crypto.randomUUID(),
 role:'direct',status:'ready',generation:1,device:false,changeable:true,change_pending:null,...fields});
const socket=port=>({port,state:'free',firewall:'unknown'});
const scan=ports=>({os:'debian',x86_64:true,systemd:true,root:true,space:true,paths:true,busy:false,
 apt:true,indexes:true,missing:[],packages:[],suggested:ports.includes(20000)?[]:[socket(20000)],ports:ports.map(socket)});
const result=(input,overrides={})=>({cleanup_confirmed:true,results:[{id:crypto.randomUUID(),
 ...input.channels[input.index],tcp_ms:45-input.index,udp_ms:48-input.index,median_ms:49-input.index,
 cleanup_confirmed:true,...overrides}]});
async function open(t,fields,respond,inventory){
 const state={relay_available:true,worker_available:true,busy:false,active_id:null,trial_pending:[],
  connection:'disconnected',installations:[],drafts:[],...fields};
 const calls=[],secret=crypto.randomUUID(),uuid=crypto.randomUUID();
 const page=await fixture(t,async p=>{
  await p.route(/\/api\/vps(?:\/.*)?$/,async route=>{
   const request=route.request(),url=new URL(request.url());
   assert.ok(request.headers().authorization?.startsWith('Bearer '));
   assert.ok(!url.search&&!request.url().includes(secret)&&!request.url().includes(uuid));
   if(url.pathname==='/api/vps')return fulfillVps(route,state);
   const name=url.pathname.split('/').at(-1),input=request.postDataJSON();
   calls.push(name);
   if(name==='discover'){
    assert.deepEqual(input,{server,ssh_port});
    return route.fulfill({json:{fingerprint}});
   }
   if(name==='save-plan')return route.fulfill({json:savedSetup(state,input)});
   if(['install','batch'].includes(name))activateSetup(state,input);
   if(name!=='connect'){
    assert.equal(input.fingerprint,fingerprint);
    assert.ok(input.password===secret&&!input.private_key||input.private_key===secret&&!input.password);
   }
   if(name==='preflight'){
    const channels=state.drafts[0].channels;
    assert.ok(!('vless_ports' in input));
    if(inventory)return route.fulfill({json:inventory(input,channels)});
    assert.deepEqual(input.ports,channels.map(c=>c.port));
    assert.deepEqual(input.engine_channels??[],channels.filter(c=>!methods.slice(0,3).includes(c.method)));
    return route.fulfill({json:scan(input.ports)});
   }
   const data=await respond(name,input,state,uuid);
   if(data==='timeout')return route.abort('timedout');
   if(!data)return route.abort();
   return route.fulfill({json:data,status:data.error?502:200});
  });
 });
 const {find,p,submit,until}=page;
 const inspect=async()=>{
  await find('[name=server]').fill(server);
  await submit();await until(fingerprint);
  assert.equal(await find('#vps-secret').count(),0);
  await submit();await find('#vps-secret').fill(secret);
  await submit();await find('#vpn-inspection').waitFor();
 };
 const confirm=async()=>{
  await until(fingerprint);
  assert.equal(await find('[data-lab-secret]').count(),0);
  await submit();
  const field=find('[data-lab-secret][name=password]');
  assert.equal(await field.inputValue(),'');
  await field.fill(secret);
 };
 const privateState=async()=>{
  const text=await p.content();
  assert.ok(!text.includes(secret)&&!text.includes(uuid));
  assert.ok(await p.evaluate(()=>!localStorage.length&&!sessionStorage.length&&
   ![...document.querySelectorAll('[data-lab-secret]')].some(field=>!!field.value)));
 };
 const preview=async name=>{
  const dir=process.env.WAYMESH_SHOT||process.env.WAYMESH_LAB_PREVIEW;
  if(dir)await p.screenshot({fullPage:true,path:join(dir,name+'.png')});
 };
 return {...page,inspect,confirm,privateState,preview,secret,uuid,state,calls};
}

test('Auto previews and ranks catalog defaults on one port, then replaces and rechecks the approved plan',async t=>{
 let original;
 const {find,p,click,calls,inspect,submit,until,fits,errors,privateState,preview}=await open(t,{},(name,input,state)=>{
  if(name==='trial'){
   original??=state.drafts[0].id;
   assert.equal(original,input.setup_id);
   assert.deepEqual(input.channels,auto.map(method=>({port,method})));
   return result(input,input.index===1?{udp_ms:null,median_ms:null}:{});
  }
  if(name==='install'){
   assert.notEqual(input.setup_id,original);
   assert.equal(input.method,'wireguard');
   assert.equal(input.port,port);
   state.installations=[record({method:input.method})];
   return {id:state.installations[0].id};
  }
  assert.equal(name,'connect');
  assert.equal(input.id,state.installations[0].id);
  return {ok:true};
 });
 assert.equal(await find('[data-value=simple]').getAttribute('aria-pressed'),'true');
 await inspect();
 await until('Test channels');
 await until('Ready for trials');
 await until('Upload to VPS · 160 MiB');
 assert.equal(await find('.lab-preview span').textContent(),'AES-256-GCM · VLESS TLS · Hysteria 2 · WireGuard');
 await preview('catalog-auto');
 assert.deepEqual(calls,['discover','save-plan','preflight']);
 await submit();
 await until('Install & connect');
 await until('Fastest verified option');
 await preview('auto-selection');
 await click('vpn-lab-details');
 assert.equal(await find('[data-lab-row]').count(),4);
 assert.equal(await find('[data-lab-row="3"] [data-lab=use]').inputValue(),'primary');
 assert.match(await find('[data-lab-row="1"]').textContent(),/Incomplete/);
 assert.match(await find('[data-lab-row="3"]').textContent(),/UDP 45 ms/);
 assert.deepEqual(calls.slice(3),Array(4).fill('trial'));
 await privateState();
 await click('language');await click('theme');await preview('channel-lab');
 await p.setViewportSize({width:360,height:800});await fits();
 await preview('channel-lab-mobile');
 await click('language');await submit();
 await until('TCP and UDP verified');
 assert.deepEqual(calls.slice(7),['save-plan','preflight','install','connect']);
 assert.deepEqual(errors,[]);
});

test('Only Test all starts all catalog rows, even after manual edits. Both locales preview upload cost',async t=>{
 const indexes=[];
 const {p,state,find,click,calls,inspect,until,preview,fits,errors}=await open(t,{},(name,input,state)=>{
  assert.equal(name,'trial');
  assert.equal(input.index,indexes.length);
  assert.deepEqual(input.channels,state.methods.map(({method,auto})=>({port:auto?port:20000,method})));
  indexes.push(input.index);
  return result(input);
 });
 assert.equal(state.methods.length,13);
 await inspect();await click('vpn-open-lab');
 await find('[data-lab=all]').click();
 await until('Upload to VPS · 520 MiB');
 assert.match(await find('.lab-preview span').textContent(),/Sail\/1 \(experimental\)/);
 assert.equal(await find('[data-lab-row]').count(),13);
 assert.equal(await find('[data-lab=protocol]').first().locator('option').count(),11);
 assert.equal(await find('[data-lab=cipher]').count(),3);
 assert.equal(await find('[data-action=vpn-trial]').getAttribute('data-value'),'all');
 await find('[data-lab=test]').last().uncheck();
 await until('Test selected');await until('Upload to VPS · 480 MiB');
 await find('[data-lab=test]').last().check();
 await until('Test all');await until('Upload to VPS · 520 MiB');
 await find('[data-lab=auto]').click();
 await until('Upload to VPS · 160 MiB');
 for(let i=4;i<13;i++)await find('[data-lab=add]').click();
 await until('Test all');await until('Upload to VPS · 520 MiB');
 await find('[data-lab=all]').click();
 await click('language');
 await until('Проверить все');await until('Отправка на VPS · 520 МиБ');
 assert.match(await find('.lab-preview span').textContent(),/Sail\/1 \(экспериментальный\)/);
 await fits();await preview('catalog-all');
 await p.setViewportSize({width:360,height:800});await fits();
 await find('[data-action=vpn-trial]').evaluate(button=>button.scrollIntoView({block:'center'}));
 assert.ok(await find('[data-action=vpn-trial]').evaluate(button=>button.getBoundingClientRect().bottom<=innerHeight));
 assert.ok(await find('.lab-preview').evaluate(card=>card.getBoundingClientRect().top>=0));
 assert.deepEqual(calls,['discover','save-plan','preflight']);
 await click('vpn-trial','all');
 await until('Установить и проверить');
 assert.equal(await find('[data-lab-row="12"] [data-lab=use]').inputValue(),'primary');
 assert.equal(await find('[data-lab-row="11"] [data-lab=use]').inputValue(),'backup');
 assert.deepEqual(indexes,Array.from({length:13},(_,i)=>i));
 assert.deepEqual(errors,[]);
});

test('The owner catalog controls Auto membership, label escaping and upload estimates',async t=>{
 const {state,find,p,click,calls,inspect,submit,until,errors}=await open(t,{},(name,input)=>{
  assert.equal(name,'trial');
  assert.deepEqual(input.channels,[{port,method:'tuic'},{port,method:'vmess'}]);
  return result(input);
 },(input,channels)=>{
  assert.deepEqual(channels,[{port,method:'tuic'}]);
  assert.deepEqual(input.ports,[port]);
  assert.ok(!Object.hasOwn(input,'engine_channels')); // TUIC + VMess need both sockets
  return scan(input.ports);
 });
 state.methods.reverse();
 for(const c of state.methods)c.auto=['tuic','vmess'].includes(c.method);
 state.methods.find(c=>c.method==='tuic').label='<img src=oops>';
 state.relay_bytes=1234;
 await click('vpn-refresh');
 await until('Upload to VPS · 2468 bytes');
 assert.equal(await find('.lab-preview span').textContent(),'<img src=oops> · VMess');
 assert.equal(await p.locator('.lab-preview img').count(),0);
 await click('vpn-mode','manual');await click('vpn-role','device');
 assert.equal(await find('[name=deviceCipher]').inputValue(),methods[0]);
 await click('vpn-role','pc');await find('[name=protocol]').selectOption('wireguard');
 await click('vpn-mode','simple');
 await inspect();await until('Upload to VPS · 2468 bytes');
 await submit();await until('Install & connect');
 assert.deepEqual(calls,['discover','save-plan','preflight','trial','trial']);
 assert.deepEqual(errors,[]);
});

for(const outer of ['tcp','udp']){
 test('Auto offers only '+outer.toUpperCase()+' candidates when UFW denies a combined listener',async t=>{
  const allowed=outer==='tcp'?['vless-tls']:['hysteria2','wireguard'];
  const checks=[];
  const {p,state,find,click,calls,inspect,submit,until,fits,errors}=await open(t,{},(name,input)=>{
   assert.equal(name,'trial');
   assert.deepEqual(input.channels,allowed.map(method=>({port,method})));
   return result(input);
  },input=>{
   assert.deepEqual(input.ports,[port]);
   assert.deepEqual(Object.keys(input).sort(),[...(input.engine_channels?['engine_channels']:[]),'fingerprint','password','ports','server','ssh_port']);
   const method=input.engine_channels?.[0]?.method??methods[0];
   if(input.engine_channels)assert.deepEqual(input.engine_channels,[{port,method}]);
   const transport=state.methods.find(c=>c.method===method).transport;
   checks.push(transport);
   return {...scan([port]),suggested:[],ports:[{port,state:'free',firewall:transport===outer?'allowed':'restricted'}]};
  });
  await inspect();await until('Action needed');
  assert.equal(await find('[data-vps] button.primary').count(),0);
  await click('vpn-open-lab');await until('Test selected');
  assert.deepEqual(checks,['tcp+udp','tcp','udp']);
  const rows=find('[data-lab-row]');
  assert.deepEqual(await rows.locator('[data-lab=test]').evaluateAll(list=>list.map(c=>c.checked)),auto.map(m=>allowed.includes(m)));
  const hints=await rows.locator('[data-lab-hint]').allTextContents();
  assert.match(hints[1],/^TCP free · UFW/);assert.match(hints[2],/^UDP free · UFW/);
  assert.equal(hints.filter(s=>s.includes('Allowed')).length,allowed.length);
  await rows.first().locator('[data-lab=test]').check();
  await click('vpn-trial');
  await until('Choose free ports or uncheck rows with blocked listeners or UFW rules.');
  assert.deepEqual(calls,['discover','save-plan','preflight','preflight','preflight']);
  await rows.first().locator('[data-lab=test]').uncheck();
  await p.setViewportSize({width:360,height:800});await fits();
  await click('vpn-trial');await until('Install & connect');
  assert.deepEqual(calls.slice(5),allowed.map(()=>'trial'));
  await click('vpn-cancel');await click('vpn-add');await click('vpn-role','pc');
  for(const c of state.methods)c.auto=c.transport===outer;
  await click('vpn-refresh');
  await p.getByText('Upload to VPS · '+(state.methods.filter(c=>c.auto).length*40)+' MiB',{exact:true}).waitFor();
  assert.match(await find('summary:has(#relay-value)').textContent(),new RegExp(' · '+outer.toUpperCase()+'$'));
  await find('summary:has(#relay-value)').click();
  assert.equal(await find('[name=port]').locator('..').textContent(),'VPN · '+outer.toUpperCase());
  assert.deepEqual(errors,[]);
 });
}

test('A direct batch may repeat a method across ports, wizard comparisons reject duplicate methods',async t=>{
 const channels=[{port,method:'vmess'},{port:port+1,method:'vmess'},{port:port+2,method:'tuic'},{port:port+3,method:methods[0]}];
 const {p,find,click,calls,inspect,submit,until,fits,errors}=await open(t,{},(name,input,state)=>{
  assert.equal(name,'batch');assert.deepEqual(input.channels,channels);
  state.installations=input.channels.map(record);return {results:state.installations};
 },input=>{
  assert.deepEqual(input.ports,channels.map(c=>c.port));
  assert.deepEqual(input.engine_channels,channels.slice(0,3));
  return {...scan(input.ports),ports:input.ports.map((p,i)=>({...socket(p),firewall:i===2?'unknown':'allowed'}))};
 });
 await click('vpn-mode','advanced');await click('vpn-preset','3');await click('vpn-append');
 for(const [i,c] of channels.entries())await find('[name=protocol]').nth(i).selectOption(c.method);
 await inspect();
 assert.deepEqual(await find('[data-ufw]').allTextContents(),['TCP Allowed','TCP Allowed','UDP Unknown','TCP + UDP Allowed']);
 await until('UFW is inactive, unavailable or could not be read. Inbound access is unconfirmed.');
 await click('language');await p.setViewportSize({width:360,height:800});await fits();
 await click('vpn-open-lab');await click('vpn-trial');
 await until('В мастере каждый метод проверяется один раз. Чтобы сравнить его на разных портах, откройте «Профи».');
 assert.deepEqual(calls,['discover','save-plan','preflight']);
 await click('vpn-close-lab');await submit();await until('Проверено 4 / 4');
 assert.deepEqual(calls,['discover','save-plan','preflight','batch']);assert.deepEqual(errors,[]);
});

test('Manual comparison invalidates changed measurements, ranks ties, excludes rows and saves ordered backups',async t=>{
 let round=0;
 const {find,click,calls,inspect,submit,until,errors}=await open(t,{},(name,input,state)=>{
  if(name==='trial'){
   if(!input.index)round++;
   return result(input,{median_ms:60,tcp_ms:55,udp_ms:round===1?55:57-input.index});
  }
  assert.equal(name,'batch');
  assert.deepEqual(input.channels,[{port:20000,method:'wireguard'},{port,method:methods[0]}]);
  state.installations=input.channels.map(record);
  return {results:state.installations};
 });
 await click('vpn-mode','manual');await inspect();await click('vpn-open-lab');
 assert.equal(await find('form[data-vps] .primary').count(),0);
 await click('vpn-trial');
 await until('Install & connect');
 const row=i=>find('[data-lab-row="'+i+'"]');
 assert.equal(await row(0).locator('[data-lab=use]').inputValue(),'primary');
 await row(0).locator('[data-lab=port]').fill('20000');
 assert.doesNotMatch(await row(0).textContent(),/55 ms/);
 assert.ok(await row(0).locator('[data-lab=use]').inputValue()==='');
 await row(0).locator('[data-lab=port]').fill(String(port));
 await row(0).locator('[data-lab=use]').selectOption('primary');
 assert.equal(await find('form .primary').count(),0);
 await row(1).locator('[data-lab=test]').uncheck();
 await row(2).locator('[data-lab=remove]').click();
 await find('[data-lab=add]').click();
 await row(3).locator('[data-lab=test]').uncheck();
 await row(2).locator('[data-lab=port]').fill('20000');
 await click('vpn-trial');
 await until('Install & verify');
 assert.equal(await row(2).locator('[data-lab=use]').inputValue(),'primary');
 assert.equal(await row(0).locator('[data-lab=use]').inputValue(),'backup');
 assert.ok(!await find('[name=connectFirst]').isChecked());
 await submit();await until('Verified 2 / 2');
 assert.equal(await find('[data-member]').count(),2);
 assert.equal(await find('[data-value=priority]').getAttribute('aria-pressed'),'true');
 assert.deepEqual(calls.slice(3),[...Array(6).fill('trial'),'save-plan','preflight','batch']);
 assert.deepEqual(errors,[]);
});

test('Rerun keeps explicit roles, drops old scores and cannot install via Enter in a port field',async t=>{
 let round=0;
 const {p,find,click,calls,inspect,until,errors}=await open(t,{},(name,input)=>{
  assert.equal(name,'trial');
  if(input.index===0)round++;
  return result(input,round===3?{median_ms:null,udp_ms:null}:{median_ms:40+input.index});
 });
 const row=(i,n)=>find('[data-lab-row="'+i+'"] [data-lab="'+n+'"]');
 await inspect();await click('vpn-open-lab');
 await row(2,'port').fill('20000');await row(3,'port').fill('20000');
 await click('vpn-trial');await until('Install & verify');
 await row(1,'use').selectOption('primary');await row(3,'use').selectOption('backup');
 await row(2,'port').press('Enter');
 await click('theme');await click('language');await click('language');
 assert.deepEqual(calls.slice(3),Array(4).fill('trial'));
 await click('vpn-trial');await until('Install & verify');
 assert.deepEqual(await find('[data-lab=use]').evaluateAll(list=>list.map(e=>e.value)),['','primary','','backup']);
 assert.match(await find('#lab-next').textContent(),/Primary · VLESS TLS · 24465.*Backups · 20000/s);
 await row(0,'protocol').selectOption('vmess');
 assert.equal(await find('[data-lab-row="0"] .lab-result .accent').count(),0);
 assert.equal(await find('[data-lab-row="1"] .lab-result .accent').count(),1);
 for(const i of [0,1,2])await row(i,'test').uncheck();
 await click('vpn-trial');await until('No channel passed both checks. Edit the candidates and try again.');
 assert.equal(await find('.lab-result .accent').count(),0);
 await row(1,'test').check();await row(1,'use').selectOption('primary');
 assert.equal(await find('form[data-vps] button.primary').count(),0);
 await row(1,'port').press('Enter');await p.keyboard.press('Tab');
 assert.deepEqual(calls.slice(3),Array(9).fill('trial'));assert.deepEqual(errors,[]);
});

test('A stale catalog after a comparison removes both results and any installation action',async t=>{
 const {find,state,click,calls,inspect,submit,until,privateState,errors}=await open(t,{},(name,input)=>{
  assert.equal(name,'trial');return result(input);
 });
 await inspect();await submit();await until('Install & connect');
 state.methods=state.methods.filter(m=>m.method!=='wireguard');
 await click('vpn-refresh');
 await until('Channel methods changed. Review the saved settings again.');
 assert.equal(await find('[data-vps],.lab-result').count(),0);
 assert.deepEqual(calls.slice(3),Array(4).fill('trial'));await privateState();assert.deepEqual(errors,[]);
});

test('Reusing a TCP suggestion for UDP declares the port, checks UFW again and blocks a denied listener',async t=>{
 const inventories=[];
 const {find,state,click,calls,inspect,until,errors}=await open(t,{},(name,input)=>{
  assert.equal(name,'trial');
  assert.deepEqual(input.channels,[{port,method:'tuic'}]);
  return result(input);
 },input=>{
  inventories.push(input.engine_channels??[]);
  if(input.ports[0]===20000){
   assert.deepEqual(input.engine_channels,[{port:20000,method:'tuic'}]);
   return {...scan(input.ports),ports:[{port:20000,state:'free',firewall:'restricted'}]};
  }
  return scan(input.ports);
 });
 await click('vpn-mode','manual');await find('[name=protocol]').selectOption('vmess');
 await inspect();const original=state.drafts[0].id;
 await click('vpn-open-lab');await until('Test selected');
 assert.deepEqual(inventories,[[{port,method:'vmess'}],[],[{port,method:'hysteria2'}]]);
 const rows=find('[data-lab-row]');
 const row=rows.first();
 for(let i=1;i<5;i++)await rows.nth(i).locator('[data-lab=test]').uncheck();
 await row.locator('[data-lab=protocol]').selectOption('tuic');
 await row.locator('[data-lab=port]').fill('20000');
 await click('vpn-trial');
 await until('Choose free ports or uncheck rows with blocked listeners or UFW rules.');
 assert.notEqual(state.drafts[0].id,original);
 assert.deepEqual(state.drafts[0].channels,[{port:20000,method:'tuic'}]);
 assert.match(await row.locator('[data-lab-hint]').textContent(),/UDP free · UFW · Review rules/);
 assert.equal(calls.includes('trial'),false);
 await row.locator('[data-lab=port]').fill(String(port));
 assert.match(await row.locator('[data-lab-hint]').textContent(),/UDP · UFW · Check needed/);
 await click('vpn-trial');await until('Install & connect');
 assert.deepEqual(calls.slice(-3),['save-plan','preflight','trial']);
 assert.deepEqual(errors,[]);
});

for(const action of ['retry','install']){
 test('New pending cleanup in a second tab blocks '+action+' after a completed comparison',async t=>{
  const {find,state,click,calls,inspect,submit,until,privateState,errors}=await open(t,{},(name,input)=>{
   assert.equal(name,'trial');return result(input);
  });
  await inspect();await click('vpn-open-lab');await click('vpn-trial');
  await until('Install & connect');
  state.trial_pending=[{id:crypto.randomUUID(),server,ssh_port,port,fingerprint}];
  if(action==='retry')await click('vpn-trial');else await submit();
  await find('[data-action=vpn-cleanup]:enabled').waitFor();
  assert.equal(await find('[data-vps],.lab-result').count(),0);
  assert.ok(await find('[data-action=vpn-resume]').isDisabled());
  assert.deepEqual(calls.slice(3),Array(4).fill('trial'));
  await privateState();assert.deepEqual(errors,[]);
 });
}

for(const scenario of ['en','ru','other error','pending','lost status']){
 test('Wizard trial port conflict after preflight · '+scenario,async t=>{
  const known='The required relay port is already in use. Review the saved installation.';
  const indexes=[];
  const {p,state,find,click,calls,inspect,submit,until,secret,privateState,errors,fits}=await open(t,{},(name,input,state)=>{
   assert.equal(name,'trial');
   indexes.push(input.index);
   if(input.index!==1||indexes.length>2)return result(input);
   if(scenario==='pending')state.trial_pending=[{id:crypto.randomUUID(),server,ssh_port,port,fingerprint}];
   if(scenario==='lost status')delete state.trial_pending;
   return {error:known+(scenario==='other error'?'<img id="unsafe-trial" onerror="alert(1)">':'')};
  });
  if(scenario==='ru')await click('language');
  await inspect();
  const saved=structuredClone(state.drafts);
  await submit();
  if(scenario==='pending'){
   await find('[data-action=vpn-cleanup]:enabled').waitFor();
   assert.ok(await find('[data-action=vpn-resume]').isDisabled());
  }else if(scenario==='lost status')await until('Status unavailable');
  else await find('form[data-vps="2"] .primary:enabled').waitFor();
  const text=(await find('.vpn [role=alert]').allTextContents()).join(' ');
  assert.ok(!(await p.content()).includes('unsafe-trial'));
  assert.ok(!text.includes(known));
  assert.deepEqual(indexes,[0,1]);
  assert.deepEqual(calls,['discover','save-plan','preflight','trial','trial']);
  assert.deepEqual(state.drafts,saved);
  if(scenario==='en'||scenario==='ru'){
   assert.match(text,scenario==='ru'?/Сравнение остановлено.*Порт 24465 занят.*другая служба.*TCP.*около минуты/:
    /Comparison stopped.*Port 24465 is in use.*Another service.*TCP.*about a minute/);
   assert.doesNotMatch(text,/cleanup|очистк/i);
   await p.setViewportSize({width:360,height:800});await fits();
   await submit();await until(fingerprint);await submit();
   assert.equal(await find('#vps-secret').inputValue(),'');
   await find('#vps-secret').fill(secret);await submit();await find('#vpn-inspection').waitFor();
   assert.deepEqual(calls.slice(5),['discover','preflight']);
   if(scenario==='en'){
    await submit();await until('Install & connect');
    assert.deepEqual(indexes,[0,1,0,1,2,3]);
    assert.deepEqual(calls.slice(7),Array(4).fill('trial'));
   }
   assert.deepEqual(state.drafts,saved);
  }else{
   assert.match(text,/Trial interrupted.*confirm cleanup/);
   assert.doesNotMatch(text,/Port 24465 is in use/);
  }
  await privateState();assert.deepEqual(errors,[]);
 });
}

test('An uncertain trial stops the sequence and recovery survives a reload without a plan or payload',async t=>{
 const id=crypto.randomUUID();
 const {p,find,click,calls,inspect,submit,confirm,privateState,errors,preview,password,state,fits,until}=await open(t,{},(name,input,state)=>{
  if(name==='trial'){
   assert.equal(input.index,0);
   state.trial_pending=[{id,server,ssh_port,fingerprint,port}];
   return result(input,{cleanup_confirmed:false,id});
  }
  assert.equal(name,'trial-cleanup');
  assert.equal(input.id,id);
  assert.deepEqual(Object.keys(input).sort(),['fingerprint','id','password','server','ssh_port']);
  state.trial_pending=[];
  return {ok:true,cleanup_confirmed:true};
 });
 await inspect();await submit();
 const retry=find('[data-action=vpn-cleanup]');
 await retry.waitFor();
 assert.equal(await find('form[data-vps]').count(),0);
 assert.ok(await find('[data-action=vpn-resume]').isDisabled());
 assert.deepEqual(calls,['discover','save-plan','preflight','trial']);
 state.relay_available=false;state.drafts=[];
 await p.reload();
 await find('[name=password]').fill(password);await submit();await retry.waitFor({timeout:15000});
 await click('language');await preview('cleanup');
 await p.setViewportSize({width:360,height:800});await fits();
 await retry.click();await confirm();await submit();
 await until('Очистка подтверждена.');
 await retry.waitFor({state:'detached'});
 assert.deepEqual(calls.slice(4),['discover','trial-cleanup']);
 await privateState();
 assert.deepEqual(errors,[]);
});

test('Channel edit rotates write-only VLESS identity on its original port and reconciles a lost reply once',async t=>{
 const installed=record({method:methods[3]}),change_id=crypto.randomUUID();
 const {p,find,click,calls,submit,until,confirm,privateState,preview,errors,uuid,secret,fits}=await open(t,{installations:[installed]},(name,input,state,uuid)=>{
  assert.equal(input.id,installed.id);assert.equal(input.expected_generation,1);
  if(name==='change'){
   assert.ok(input.credential_uuid===uuid&&!Object.hasOwn(input,'vless_uuid'));assert.equal(input.rotate_key,true);
   assert.equal(input.new_port,port);assert.equal(input.method,methods[3]);
   installed.change_pending={change_id,new_port:port,rotate_key:true,method:methods[3]};
   installed.status='pending';
   return null;
  }
  assert.equal(name,'reconcile');assert.equal(input.change_id,change_id);
  assert.deepEqual(Object.keys(input).sort(),['change_id','expected_generation','fingerprint','id','password']);
  Object.assign(installed,{generation:2,status:'ready',change_pending:null});
  return {id:installed.id,generation:2,outcome:'committed',verified:true,profiles_invalidated:false};
 });
 await click('language');await click('vpn-change');await confirm();
 await find('[name=rotate_key]').check();
 await find('[name=password]').fill('');
 await preview('change-channel');
 await find('[name=credential_uuid]').fill(uuid);
 await p.keyboard.press('Escape');
 await privateState();
 assert.deepEqual(calls,['discover']);
 await click('language');await click('vpn-change');await confirm();
 await find('[name=rotate_key]').check();
 assert.equal(await find('[name=credential_uuid]').inputValue(),'');
 await find('[name=credential_uuid]').fill('invalid');await submit();
 await until('Enter a new random UUIDv4 with hyphens.');
 await privateState();
 await find('[name=credential_uuid]').fill(uuid);
 await find('[name=password]').fill(secret);
 await submit();
 await until('Recover channel');
 await privateState();
 assert.ok(await find('[data-action=vpn-remove]').isDisabled());
 assert.ok(await find('[data-action=vpn-probe]').isDisabled());
 await p.setViewportSize({width:360,height:800});
 await fits();await click('vpn-change');await confirm();
 assert.equal(await find('[name=credential_uuid]').count(),0);
 await fits();await submit();
 await until('Changes saved. Channel verified.');
 await privateState();
 assert.deepEqual(calls,['discover','discover','change','discover','reconcile']);
 assert.deepEqual(errors,[]);
});

test('Credential replacement is scoped to the current method, rotation and owner action',async t=>{
 const installed=record({}),changes=[];
 let expected;
 const {p,state,find,click,submit,confirm,privateState,until,calls,uuid,secret,fits,errors}=await open(t,{installations:[installed]},(name,input)=>{
  assert.equal(name,'change');
  const {password,credential_uuid,...publicFields}=input;
  assert.ok(password===secret&&credential_uuid===expected.credential);
  assert.equal(Object.hasOwn(input,'credential_uuid'),!!expected.credential);
  assert.deepEqual(publicFields,{id:installed.id,expected_generation:installed.generation,fingerprint,
   method:expected.method,new_port:expected.port,rotate_key:expected.rotate,acknowledge_profiles:false});
  changes.push(input.method);
  Object.assign(installed,{method:input.method,port:input.new_port,generation:installed.generation+1});
  return {id:installed.id,generation:installed.generation,outcome:'committed',verified:true,profiles_invalidated:false};
 });
 const protocol=find('[name=protocol]'),rotate=find('[name=rotate_key]'),field=find('[name=credential_uuid]');
 const edit=async()=>{await click('vpn-change');await confirm()};
 const apply=async change=>{
  expected=change;
  const count=changes.length;
  await submit();await find('#modal').waitFor({state:'hidden'});
  await find('[data-action=vpn-change]:enabled').waitFor();
  assert.equal(changes.length,count+1);
  await privateState();
 };
 await edit();
 assert.equal(await field.getAttribute('type'),'password');
 assert.equal(await field.getAttribute('autocomplete'),'off');
 assert.equal(await find('[name=vless_uuid]').count(),0);
 await rotate.check();
 for(const c of state.methods){
  if(c.device)await find('[name=method]').selectOption(c.method);
  else await protocol.selectOption(c.method);
  assert.equal(await field.isVisible(),['vless-tls','vmess','tuic'].includes(c.method));
  assert.equal(await field.isDisabled(),!c.custom_uuid);
  assert.ok((await find('[data-inbound]').textContent()).endsWith(' · '+c.transport.toUpperCase().replace('+',' + ')));
 }
 await protocol.selectOption('vless-tls');await field.fill(uuid);
 await protocol.selectOption('tuic');
 assert.equal(await field.inputValue(),'');
 await field.fill(uuid);await protocol.selectOption('vmess');
 assert.equal(await field.inputValue(),'');
 assert.ok(await rotate.isDisabled()&&await rotate.isChecked());
 for(const bad of [uuid.replaceAll('-',''),uuid.slice(0,14)+'1'+uuid.slice(15),uuid.slice(0,19)+'7'+uuid.slice(20),installed.id.toUpperCase()]){
  await field.fill(bad);await submit();
  await until('Enter a new random UUIDv4 with hyphens.');
  await privateState();
  assert.deepEqual(calls,['discover']);
  await find('[name=password]').fill(secret);
 }
 await field.fill(uuid);await apply({method:'vmess',port,rotate:true,credential:uuid});
 await edit();assert.ok(await field.isHidden());
 await rotate.check();await field.fill(uuid);await rotate.uncheck();
 assert.ok(await field.isHidden());assert.equal(await field.inputValue(),'');
 await find('[name=new_port]').fill('24500');await apply({method:'vmess',port:24500,rotate:false});
 await edit();await protocol.selectOption('tuic');
 await find('[name=password]').fill('');
 if(process.env.WAYMESH_EDITOR_PREVIEW)
  await p.screenshot({path:join(process.env.WAYMESH_EDITOR_PREVIEW,'editor-methods.png')});
 await p.setViewportSize({width:360,height:800});await fits();
 await find('[name=password]').fill(secret);
 const fresh=crypto.randomUUID().toUpperCase();
 await field.fill(fresh);await apply({method:'tuic',port:24500,rotate:true,credential:fresh});
 await edit();await rotate.check();
 await apply({method:'tuic',port:24500,rotate:true});
 await edit();await rotate.check();await field.fill(uuid);
 await protocol.selectOption('wireguard');assert.ok(await field.isHidden());
 await apply({method:'wireguard',port:24500,rotate:true});
 assert.deepEqual(changes,['vmess','vmess','tuic','tuic','wireguard']);
 assert.deepEqual(errors,[]);
});

test('A device compares SS only and requires explicit profile replacement and rotation when switching ciphers',async t=>{
 const installed=record({device:true});
 const {p,find,click,calls,inspect,submit,until,confirm,privateState,secret,errors}=await open(t,{},(name,input,state)=>{
  if(name==='trial'){
   assert.deepEqual(input.channels,methods.slice(0,3).map(method=>({port,method})));
   return result(input,{median_ms:50+input.index});
  }
  if(name==='install'){
   assert.equal(input.device,true);
   state.installations=[installed];
   return {id:installed.id};
  }
  assert.equal(name,'change');
  assert.equal(input.method,methods[2]);assert.equal(input.new_port,24466);
  assert.ok(input.acknowledge_profiles&&input.rotate_key);
  assert.ok(!('credential_uuid' in input)&&!('vless_uuid' in input));
  Object.assign(installed,{port:24466,method:methods[2],generation:2});
  return {id:installed.id,generation:2,outcome:'committed',verified:true,profiles_invalidated:true};
 });
 await click('vpn-role','device');
 await inspect();await until('Upload to VPS · 120 MiB');
 await click('vpn-open-lab');
 assert.equal(await find('[data-lab=all]').count(),0);
 assert.equal(await find('[data-lab-row]').count(),3);
 await click('vpn-close-lab');await submit();await until('Install & verify');
 assert.equal(await find('[data-lab=protocol]').count(),0);
 await submit();await click('vpn-change');await confirm();
 assert.equal(await find('[name=protocol]').count(),0);
 await find('[name=new_port]').fill('24466');
 await find('[name=method]').selectOption(methods[2]);
 assert.ok(await find('[name=rotate_key]').isDisabled());
 assert.ok(await find('[name=rotate_key]').isChecked());
 await submit();
 assert.equal(calls.at(-1),'discover');
 await find('[name=acknowledge_profiles]').check();
 await find('[name=auth]').selectOption('private_key');
 assert.equal(await find('[name=password]').inputValue(),'');
 await find('[name=private_key]').fill(secret);
 await submit();
 await until('Changes saved. Channel verified. Replace all device profiles.');
 await privateState();
 assert.equal(calls.at(-1),'change');
 assert.equal(await p.locator('[data-action=vpn-profile]').count(),1);
 assert.deepEqual(errors,[]);
});

test('Stop waits for the current trial and never sends the next index or reuses the SSH secret',async t=>{
 const running=Promise.withResolvers(),release=Promise.withResolvers();
 const {find,click,calls,inspect,submit,until,privateState,errors}=await open(t,{},async(name,input)=>{
  assert.equal(name,'trial');running.resolve();
  await release.promise;
  return result(input);
 });
 await inspect();
 try{
  await submit();await running.promise;
  await click('vpn-stop');
  assert.equal(await find('[data-action=vpn-trial]').count(),0);
 }finally{release.resolve()}
 await until('Check SSH fingerprint');
 await privateState();
 assert.deepEqual(calls,['discover','save-plan','preflight','trial']);
 assert.deepEqual(errors,[]);
});

test('Leaving VPN stops dispatch immediately even when loading the Pro tab stalls',async t=>{
 const started=Promise.withResolvers(),reply=Promise.withResolvers(),loading=Promise.withResolvers(),loaded=Promise.withResolvers();
 const {p,find,click,calls,inspect,submit,privateState,errors}=await open(t,{},async(name,input)=>{
  assert.equal(name,'trial');started.resolve();
  await reply.promise;
  return result(input);
 });
 await p.route('**/api/pro',async route=>{
  loading.resolve();await loaded.promise;await route.continue();
 });
 try{
  await inspect();await submit();await started.promise;
  await click('pro');await loading.promise;
  reply.resolve();
  await find('.vpn .work').waitFor({state:'detached'});
 }finally{reply.resolve();loaded.resolve()}
 await find('.pro').waitFor();await click('vpn');
 await find('[data-action=vpn-resume]').waitFor();
 assert.deepEqual(calls,['discover','save-plan','preflight','trial']);
 await privateState();assert.deepEqual(errors,[]);
});

test('Cleanup blocks only the affected VPS, including probes, profiles and pools. Missing status cannot reopen it',async t=>{
 const waiting={id:crypto.randomUUID(),server,ssh_port,port:23000,fingerprint};
 const pending=[waiting],another=record({server:'32.10.0.2'});
 const {p,state,click,calls,find,until,errors}=await open(t,{trial_pending:pending,
  installations:[record({}),record({port:24500,device:true}),another]},()=>assert.fail('Unexpected mutation'));
 for(const action of ['connect','probe','profile','change','remove','another']){
  const buttons=find('[data-relay] [data-action="vpn-'+action+'"]:enabled');
  assert.deepEqual(await buttons.evaluateAll(nodes=>nodes.map(n=>n.dataset.value)),action==='profile'?[]:[another.id]);
 }
 assert.equal(await find('[data-action=vpn-all]').textContent(),'Check all (1)');
 assert.equal(await find('#vpn-pool-add').count(),0);
 delete state.trial_pending;
 await click('vpn-refresh');await until('Status unavailable');
 assert.equal(await find('[data-action=vpn-cleanup]').isDisabled(),true);
 assert.equal(await find('[data-action=vpn-connect]:enabled').count(),0);
 state.trial_pending=pending;
 await click('vpn-refresh');await until('VPN disconnected');
 await p.locator('[data-action=vpn-cleanup]:enabled').waitFor();
 assert.deepEqual(calls,[]);assert.deepEqual(errors,[]);
});

test('A missing method locks channel edits and draft reuse without hiding trial recovery',async t=>{
 const other={server:'32.10.0.2',id:crypto.randomUUID(),ssh_port,port:23000,fingerprint};
 const saved=record({method:'tuic'});
 const plan={server,ssh_port,fingerprint,id:crypto.randomUUID(),channels:[{port:24000,method:'tuic'}],
  setup:{batch:false,device:false,role:'direct'}};
 const {state,find,click,calls,errors}=await open(t,{installations:[saved],drafts:[plan],trial_pending:[other]},()=>assert.fail());
 assert.ok(await find('[data-action=vpn-change]').isEnabled());
 state.methods=state.methods.filter(c=>c.method!=='tuic');
 await click('vpn-refresh');
 await find('[data-action=vpn-change]:disabled').waitFor();
 assert.ok(await find('[data-action=vpn-edit-plan]').isDisabled());
 assert.ok(await find('[data-action=vpn-resume]').isDisabled());
 assert.ok(await find('[data-action=vpn-cleanup]').isEnabled());
 assert.deepEqual(calls,[]);
 assert.deepEqual(errors,[]);
});

test('Manual desktop can install VLESS without trials. Device setup never inherits VLESS',async t=>{
 const {find,click,calls,inspect,submit,until,errors}=await open(t,{},(name,input,state)=>{
  if(name==='install'){
   assert.equal(input.method,methods[3]);assert.equal(input.device,false);
   state.installations=[record({method:methods[3]})];
   return {id:state.installations[0].id};
  }
  assert.equal(name,'connect');
  return {ok:true};
 });
 await click('vpn-mode','manual');
 await find('[name=protocol]').selectOption(methods[3]);
 await click('vpn-role','device');
 assert.equal(await find('[name=protocol]').count(),0);
 assert.equal(await find('[name=deviceCipher] option').count(),3);
 await click('vpn-role','pc');
 assert.equal(await find('[name=protocol]').inputValue(),methods[3]);
 await inspect();await until('TCP free');await until('Preliminary trials');
 await submit();await until('TCP and XUDP verified');
 assert.deepEqual(calls,['discover','save-plan','preflight','install','connect']);
 assert.deepEqual(errors,[]);
});

test('Absent listener and failed exchanges never become a verified selection or an automatic install',async t=>{
 const {find,click,inspect,submit,until,calls,privateState,errors}=await open(t,{},(name,input)=>{
  assert.equal(name,'trial');
  return result(input,{tcp_ms:null,udp_ms:null,median_ms:null});
 });
 await inspect();await submit();
 await until('No channel passed both checks. Edit the candidates and try again.');
 assert.equal(await find('[data-lab-row] .lab-result .error').count(),4);
 assert.equal(await find('[data-lab-row][data-use=primary]').count(),0);
 await find('[data-lab-row="0"] [data-lab=use]').selectOption('primary');
 assert.equal(await find('form[data-vps] .primary').count(),0);
 await click('vpn-cancel');await privateState();
 assert.deepEqual(calls,['discover','save-plan','preflight',...Array(4).fill('trial')]);
 assert.deepEqual(errors,[]);
});

test('Escaping an outstanding edit keeps controls locked through its lost response and fresh status',async t=>{
 const started=Promise.withResolvers(),reply=Promise.withResolvers();
 const item=record({}),change_id=crypto.randomUUID();
 const {p,find,click,calls,submit,confirm,privateState,until,errors}=await open(t,{installations:[item]},async(name,input)=>{
  assert.equal(name,'change');assert.equal(input.rotate_key,false);
  assert.equal(input.new_port,26000);started.resolve();
  await reply.promise;
  item.change_pending={change_id,new_port:26000,method:item.method,rotate_key:false};
  item.status='pending';
  return null;
 });
 await click('vpn-change');await confirm();
 await find('[name=protocol]').selectOption(methods[3]);
 await find('[name=credential_uuid]').fill(crypto.randomUUID());
 await find('[name=protocol]').selectOption(methods[0]);
 assert.equal(await find('[name=rotate_key]').isChecked(),false);
 assert.equal(await find('[name=credential_uuid]').inputValue(),'');
 await find('[name=new_port]').fill('26000');
 try{
  await submit();await started.promise;
  await p.keyboard.press('Escape');
  await find('#modal').waitFor({state:'hidden'});
  assert.equal(await find('[data-action=vpn-connect]').isDisabled(),true);
  assert.equal(await find('[data-action=vpn-change]').isDisabled(),true);
 }finally{reply.resolve()}
 await until('Recover channel');
 assert.equal(await find('[data-action=vpn-remove]').isDisabled(),true);
 assert.deepEqual(calls,['discover','change']);await privateState();assert.deepEqual(errors,[]);
});

test('Trial timeout, an injected SSH error, an occupied port and an incomplete cleanup require fresh owner action',async t=>{
 let attempt=0;
 const {click,find,state,calls,inspect,submit,confirm,privateState,until,errors}=await open(t,{},(name,input,state)=>{
  if(name==='trial'){
   state.trial_pending=[{id:crypto.randomUUID(),server,ssh_port,port,fingerprint}];
   return 'timeout';
  }
  assert.equal(name,'trial-cleanup');
  assert.equal(input.id,state.trial_pending[0].id);
  if(++attempt===1)return {error:'Injected remote failure '+input.password};
  if(attempt===2)return {ok:true,cleanup_confirmed:false};
  if(attempt<=4)return {error:'Cleanup unconfirmed. A listener still occupies the trial port. '+input.password};
  state.trial_pending=[];
  return {ok:true,cleanup_confirmed:true};
 });
 await inspect();await submit();
 for(let i=0;i<5;i++){
  await find('[data-action=vpn-cleanup]:enabled').waitFor();
  assert.equal(await find('[data-action=vpn-resume]').isDisabled(),true);
  await privateState();
  await click('vpn-cleanup');await confirm();await submit();
  if(i===2||i===3){
   await until(i===2?'Cleanup unconfirmed. Another service may be listening on the port. Check the VPS before retrying.':
    'Очистка не подтверждена. Порт может занимать другая служба. Проверьте VPS перед повтором.');
   await privateState();
   await click('language');
  }
 }
 await until('Cleanup confirmed.');
 assert.equal(await find('[data-action=vpn-resume]').isEnabled(),true);
 assert.equal(state.trial_pending.length,0);
 assert.deepEqual(calls,['discover','save-plan','preflight','trial',...Array(5).fill(['discover','trial-cleanup']).flat()]);
 await privateState();assert.deepEqual(errors,[]);
});
