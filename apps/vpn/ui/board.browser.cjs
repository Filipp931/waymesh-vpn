// Run with Node 24, Playwright and a freshly built vpn binary.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {chromium}=require('playwright');
const {spawn,execFileSync}=require('node:child_process');
const {copyFileSync,mkdtempSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {once}=require('node:events');
const {createInterface}=require('node:readline');

async function fixture(t){
 const work=mkdtempSync(join(tmpdir(),'waymesh-ui-'));
 const suffix=process.platform==='win32'?'.exe':'';
 const bin=join(work,'vpn'+suffix);
 const dir=join(work,'data');
 const password=crypto.randomUUID();
 let server,browser;
 t.after(async()=>{
  await browser?.close();
  if(server&&server.exitCode===null){
   const closed=once(server,'close');
   server.kill();
   await closed;
  }
  rmSync(work,{force:true,recursive:true});
 });
 copyFileSync(process.env.WAYMESH_BIN||resolve(__dirname,'../../../target/debug/vpn'+suffix),bin);
 execFileSync(bin,['init','--stdin','--data-dir',dir],{input:password,windowsHide:true});
 server=spawn(bin,['serve','--port','0','--data-dir',dir],{windowsHide:true});
 const lines=createInterface({input:server.stdout});
 const [ready]=await once(lines,'line',{signal:AbortSignal.timeout(15000)});
 const origin=new URL(ready.split(' ').at(-1)).origin;
 browser=await chromium.launch({channel:process.env.WAYMESH_BROWSER||undefined,headless:true});
 const p=await browser.newPage({locale:'en-US',viewport:{width:1366,height:900}});
 p.setDefaultTimeout(5000);
 const errors=[];
 p.on('pageerror',err=>errors.push(err.message));
 p.on('request',req=>assert.ok(req.url().startsWith(origin+'/')));
 p.on('dialog',dialog=>dialog.accept());
 const find=s=>p.locator(s);
 const click=(action,id)=>find('[data-action="'+action+'"]'+(id===undefined?'':'[data-value="'+id+'"]')).first().click();
 const submit=()=>find('form .primary').click();
 const until=text=>p.getByText(text,{exact:true}).first().waitFor();
 const share=async(id,pct)=>find('[data-channel="'+id+'"]').getByText(pct+'%',{exact:true}).waitFor();
 const fits=async()=>assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 await p.goto(origin);
 await find('[name=password]').fill(password);
 await submit();
 await share(1,70);
 return {p,origin,password,browser,find,click,submit,until,share,fits,errors};
}

// Hold the actual response after the server has committed the request.
async function holdResponse(p,path){
 const ready=Promise.withResolvers(),release=Promise.withResolvers();
 await p.route('**/api/'+path,async route=>{
  try{
   const response=await route.fetch();
   ready.resolve();
   await release.promise;
   await route.fulfill({response});
  }catch(error){ready.reject(error)}
 },{times:1});
 return {ready:ready.promise,release:release.resolve};
}

test('embedded planner, publication and owner access against the real service',async t=>{
 const {p,origin,find,click,submit,until,share,fits,errors}=await fixture(t);
 await share(2,30);
 await share(3,100);
 await fits();
 if(process.env.WAYMESH_SHOT){
  await click('language');
  await p.screenshot({path:join(process.env.WAYMESH_SHOT,'board.png'),fullPage:true});
  await click('language');
 }
 await click('fail',3);
 await share(4,100);
 await click('break','1-4');
 await share(2,100);
 await click('fail',4);
 await find('.sim .error').getByText('100%').waitFor();
 await click('clear');
 await share(1,70);
 await click('stage',0);
 await find('[name="weight0"]').fill('60');
 await find('[name="weight1"]').fill('40');
 await submit();
 await share(1,60);
 await click('preview');
 await find('dialog').getByText('60%').waitFor();
 await submit();
 await until('Revision 2');
 await click('reload');
 await share(1,60);
 await click('json');
 const copy=JSON.parse(await find('textarea').inputValue());
 copy.policy.groups[0].stages[0].members[0].weight=101;
 await find('textarea').fill(JSON.stringify(copy));
 await submit();
 await find('#problem:not(:empty)').waitFor();
 await click('close');
 await share(1,60);
 await click('edges');
 await find('[name="1-3"]').uncheck();
 await submit();
 await share(4,60);
 await click('new-stage');
 await click('add-member');
 await submit();
 await share(5,100);
 await click('stage',2);
 await click('remove-stage');
 await share(4,60);
 await click('simple');
 await submit();
 await share(1,100);
 await find('#group').selectOption('guests');
 await share(5,100);
 await click('reload');
 await share(5,100);
 await p.setViewportSize({width:375,height:812});
 await click('language');
 await click('theme');
 await find('#group').selectOption('family');
 await share(1,60);
 await fits();
 if(process.env.WAYMESH_SHOT)await p.screenshot({path:join(process.env.WAYMESH_SHOT,'mobile.png'),fullPage:true});
 await click('access');
 await click('group-create');
 await find('[name=name]').fill('Home');
 await submit();
 await until('Home');
 await click('group-create');
 await find('[name=name]').fill('Visitors');
 await find('[name=policy_group]').selectOption('guests');
 await submit();
 await until('Visitors');
 await click('person-create');
 await find('[name=name]').fill('Test member');
 await submit();
 await until('Test member');
 await click('move');
 await find('[name=group_id]').selectOption({index:1});
 await submit();
 await find('dialog').waitFor({state:'hidden'});
 await click('invite');
 await submit();
 const link=await find('#invite-link').inputValue();
 assert.ok(link.startsWith(origin+'/#invite='));
 await fits();
 await click('cancel-invite');
 await find('dialog').waitFor({state:'hidden'});
 await click('logout');
 await find('[name=password]').waitFor();
 assert.deepEqual(errors,[]);
});

test('a concurrent save cannot be silently overwritten during reload',async t=>{
 const {p,origin,password,browser,find,click,submit,until,share,errors}=await fixture(t);
 const other=await browser.newPage({locale:'en-US'});
 other.setDefaultTimeout(5000);
 await other.goto(origin);
 await other.locator('[name=password]').fill(password);
 const send=()=>other.locator('form .primary').click();
 await send();
 await other.locator('[data-action=json]').click();
 const area=other.locator('textarea');
 const data=JSON.parse(await area.inputValue());
 data.policy.channels.find(c=>c.id===5).name='Concurrent change';
 await area.fill(JSON.stringify(data));
 await send();
 await other.locator('[data-action=preview]').click();
 await send();
 await other.getByText('Revision 2',{exact:true}).waitFor();
 const reload=await holdResponse(p,'state');
 await click('reload');
 await reload.ready;
 try{
  await find('[data-action=stage]').first().evaluate(button=>button.click());
  assert.equal(await find('dialog[open]').count(),0);
 }finally{reload.release()}
 await until('Revision 2');
 await click('stage',0);
 await find('[name=weight0]').fill('60');
 await find('[name=weight1]').fill('40');
 await submit();
 await share(1,60);
 await click('preview');
 await submit();
 await until('Revision 3');
 await click('json');
 const saved=JSON.parse(await find('textarea').inputValue());
 assert.equal(saved.policy.channels.find(c=>c.id===5).name,'Concurrent change');
 await find('textarea').fill(JSON.stringify(data));
 await submit();
 await find('#problem').getByText(/revision mismatch/i).waitFor();
 for(const change of [
  x=>{const members=x.policy.groups[0].stages[0].members;members[0]=Object.values(members[0])},
  x=>{x.policy.groups[0].stages[0].strategy={weighted:null}},
  x=>{x.policy.channels[0]=Object.values(x.policy.channels[0])},
  x=>{x.policy.groups[0].edges[0]=Object.values(x.policy.groups[0].edges[0])},
  x=>{x.health[0]=Object.values(x.health[0])},
  x=>{x.policy.groups[0]=Object.values(x.policy.groups[0])},
  x=>{x.policy.groups[0].stages[0]=Object.values(x.policy.groups[0].stages[0])}
 ]){
  const invalid=structuredClone(saved);
  change(invalid);
  await find('textarea').fill(JSON.stringify(invalid));
  await submit();
  await find('#problem:not(:empty)').waitFor();
 }
 await click('close');
 await share(1,60);
 assert.deepEqual(errors,[]);
});

test('an in-flight invitation stays bound to its recipient and device',async t=>{
 const {p,origin,browser,find,click,submit,until,errors,fits}=await fixture(t);
 await click('access');
 for(const [action,name] of [['group-create','Home'],['person-create','Alice'],['person-create','Bob']]){
  await click(action);
  await find('[name=name]').fill(name);
  await submit();
  await until(name);
 }
 const open=name=>find('.item').filter({hasText:name}).locator('[data-action=invite]').click();
 const held=await holdResponse(p,'invites');
 await open('Alice');
 await submit();
 await held.ready;
 try{
  await p.keyboard.press('Escape');
  await find('[data-action=close]').first().evaluate(b=>b.click());
  await find('.item').filter({hasText:'Bob'}).locator('[data-action=invite]').evaluate(b=>b.click());
  assert.equal(await find('dialog[open] [data-form=invite]').count(),1);
  assert.equal(await find('dialog').getByText('Alice',{exact:true}).count(),1);
 }finally{held.release()}
 await find('#invite-link').waitFor();
 await find('dialog').getByText('Alice',{exact:true}).waitFor();
 await click('cancel-invite');
 // Navigation can still interrupt a locked dialog. A late server reply must
 // cancel only the abandoned invite, without replacing the next link.
 const abandoned=await holdResponse(p,'invites');
 await open('Alice');
 await submit();
 await abandoned.ready;
 try{
  await p.evaluate(()=>{location.hash='device'});
  await until('No device registered');
  await p.evaluate(()=>{location.hash=''});
  await open('Bob');
  await submit();
  await find('#invite-link').waitFor();
 }finally{
  const cancelled=p.waitForResponse('**/api/invites/cancel');
  abandoned.release();
  assert.ok((await cancelled).ok());
 }
 const link=await find('#invite-link').inputValue();
 await find('dialog').getByText('Bob',{exact:true}).waitFor();
 await find('dialog').getByText('Home',{exact:true}).waitFor();
 const guest=await browser.newPage({locale:'en-US'});
 guest.setDefaultTimeout(5000);
 await guest.goto(origin);
 await guest.evaluate(fragment=>{location.hash=fragment},new URL(link).hash);
 await guest.locator('[name=model]').fill('Same\u202e model');
 await guest.locator('[name=os]').fill('Test OS');
 await guest.locator('#enroll .primary').click();
 await guest.getByText('Awaiting approval',{exact:true}).waitFor();
 const id=await guest.locator('details small').textContent();
 await click('cancel-invite');
 await until('Invitation already expired, cancelled or used.');
 assert.equal(await find('#invite-link').count(),0);
 const card=find('.item').filter({has:find('[data-action=approve]')});
 await card.getByText('Bob',{exact:true}).waitFor();
 await card.getByText('Home',{exact:true}).waitFor();
 await card.getByText('Same model',{exact:true}).waitFor();
 await card.locator('summary').click();
 assert.ok((await card.locator('details').textContent()).includes(id));
 await p.setViewportSize({width:375,height:812});
 await fits();
 await click('approve');
 await until('Approved');
 await click('group-create');
 await find('[name=name]').fill('Visitors');
 await submit();
 await until('Visitors');
 await click('person-create');
 await find('[name=name]').fill('Bob');
 await submit();
 const twins=find('.item').filter({has:find('[data-action=move]')}).filter({hasText:'Bob'});
 await twins.nth(1).waitFor();
 const ids=new Set();
 for(const row of await twins.all()){
  await row.locator('summary').click();
  const personId=await row.locator('details small').textContent();
  ids.add(personId);
  await row.locator('[data-action=move]').click();
  await find('dialog').getByText(personId,{exact:true}).waitFor();
  await click('close');
 }
 assert.equal(ids.size,2);
 await fits();
 assert.deepEqual(errors,[]);
});
