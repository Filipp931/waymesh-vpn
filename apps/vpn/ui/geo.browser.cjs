const {test}=require('node:test');
const assert=require('node:assert/strict');
const {join}=require('node:path');
const {fixture}=require('./browser-fixture.cjs');

test('local preview validates numeric addresses without starting a download',async t=>{
 const {p,find,click,share,until,errors,fits}=await fixture(t);
 const paths=[];
 p.on('request',req=>paths.push(new URL(req.url()).pathname));
 await click('routes');
 await share(1,70);
 await click('geo-open');
 await until('No data');
 assert.equal(await find('#geo-auto').isChecked(),false);
 const check=async(ip,expected)=>{
  await find('#geo-check [name=ip]').fill(ip);
  await find('#geo-check button').click();
  await until(expected);
 };
 await check('example.invalid','Enter a numeric IP address and a port from 1 to 65535.');
 await check('32.0.0.1','Via VPN');
 await check('192.168.10.1','Local route');
 await check('2001:db8::1','Blocked');
 await click('language');
 await until('Заблокировано');
 await p.setViewportSize({width:360,height:800});
 await fits();
 await click('access');
 await click('routes');
 await share(1,70);
 assert.equal(await find('#geo-check').count(),0);
 await click('geo-open');
 await until('Нет базы');
 assert.equal(await find('#geo-check [name=ip]').inputValue(),'');
 assert.deepEqual([...new Set(paths.filter(x=>x.startsWith('/api/georu')))],['/api/georu','/api/georu/preview']);
 assert.deepEqual(errors,[]);
});

test('expiry and panel reset discard delayed direct previews',async t=>{
 const now=1800000000;
 const status={automatic:false,updating:false,fresh:true,version:20270114,ranges:7434,
  checked_at:now-60,expires_at:now+5,next_check:null,error:null};
 let hold;
 const {p,find,click,share,until,errors}=await fixture(t,async p=>{
  await p.route('**/api/georu**',async route=>{
   if(route.request().url().endsWith('/preview')){
    const snapshot={...status};
    if(hold){hold.started.resolve();await hold.resume.promise}
    return route.fulfill({json:{decision:'ru_direct',status:snapshot}});
   }
   await route.fulfill({json:status});
  });
 });
 await click('routes');await share(1,70);
 await p.clock.install({time:new Date((now-3600)*1000)});
 await p.clock.pauseAt(new Date(now*1000));
 await click('geo-open');await until('Current');
 await find('#geo-check [name=ip]').fill('32.0.0.1');
 const submit=()=>find('#geo-check button').click();
 await submit();await until('Direct via ISP · preview only');
 const delayPreview=async()=>{
  hold={started:Promise.withResolvers(),resume:Promise.withResolvers()};
  await submit();await hold.started.promise;
 };
 await delayPreview();
 await p.clock.fastForward(5000);
 await until('Out of date');
 await until('Direct routing needs a current registry.');
 hold.resume.resolve();
 await find('#geo-check button:enabled').waitFor();
 await until('Direct routing needs a current registry.');

 status.expires_at=now+3600;
 await delayPreview();
 await click('geo-open');
 status.fresh=false;
 await click('geo-open');await until('Out of date');
 const delayed=p.waitForResponse(r=>r.url().endsWith('/georu/preview'));
 hold.resume.resolve();
 await (await delayed).finished();
 await until('Direct routing needs a current registry.');
 assert.equal(await find('#geo-check [name=ip]').inputValue(),'');
 assert.deepEqual(errors,[]);
});

test('one refresh at a time, daily mode, failed refresh and expiry in both locales',async t=>{
 let status={automatic:true,updating:false,fresh:false,version:null,ranges:0,checked_at:null,expires_at:null,next_check:null,error:null};
 let attempts=0,preview;
 const check=Promise.withResolvers(),release=Promise.withResolvers();
 const {p,find,click,until,share,fits,errors}=await fixture(t,async p=>{
  await p.route('**/api/georu**',async route=>{
   const request=route.request(),url=new URL(request.url());
   assert.equal(url.search,'');
   assert.ok(request.headers().authorization?.startsWith('Bearer '));
   if(url.pathname==='/api/georu/refresh'){
    assert.deepEqual(request.postDataJSON(),{});
    attempts++;
    status={...status,updating:true,next_check:null};
   }else if(url.pathname==='/api/georu/auto'){
    status={...status,automatic:request.postDataJSON().enabled};
   }else if(url.pathname==='/api/georu/preview'){
    preview=request.postDataJSON();
    return route.fulfill({json:{decision:status.fresh?'ru_direct':'tunnel',status}});
   }else{
    assert.equal(url.pathname,'/api/georu');
    assert.equal(request.method(),'GET');
    if(status.updating){
     const now=Math.floor(Date.now()/1000);
     if(attempts===1){
      check.resolve();await release.promise;
      status={...status,updating:false,fresh:true,version:20270101,ranges:8237,checked_at:now,expires_at:now+172800,next_check:now+86400};
     }else{
      status={...status,updating:false,error:'source',next_check:now+300,fresh:attempts===2};
     }
    }
   }
   await route.fulfill({json:status});
  });
 });
 await click('routes');await share(1,70);
 await click('geo-open');await until('No data');
 await find('#geo-auto').uncheck();
 await find('#geo-auto:not(:checked):enabled').waitFor();
 await find('#geo-auto').check();
 await find('#geo-auto:checked:enabled').waitFor();
 await click('geo-refresh');
 await until('Updating…');
 await check.promise;
 assert.equal(await find('[data-action=geo-refresh]').isDisabled(),true);
 await find('[data-action=geo-refresh]').evaluate(el=>el.click());
 assert.equal(attempts,1);
 release.resolve();
 await until('Current');
 await until('20270101');
 await until('8,237');
 await find('#geo-check [name=ip]').fill('32.0.0.1');
 await find('#geo-check [name=port]').fill('8443');
 await find('#geo-check [name=transport]').selectOption('udp');
 await find('#geo-check button').click();
 await until('Direct via ISP · preview only');
 assert.deepEqual(preview,{ip:'32.0.0.1',port:8443,transport:'udp'});
 await click('language');
 await until('Напрямую через провайдера · только модель');
 await until('Обновить GeoRU');await fits();
 if(process.env.WAYMESH_SHOT)await p.screenshot({path:join(process.env.WAYMESH_SHOT,'georu.png'),fullPage:true});
 await click('geo-refresh');
 await find('#geo-source .error').getByText(/Предыдущая версия ещё действует/).waitFor();
 await find('#geo-source small').getByText(/Повтор/).waitFor();
 await until('20270101');await until('Актуальна');
 await click('theme');
 await p.setViewportSize({width:360,height:800});
 await fits();
 if(process.env.WAYMESH_SHOT)await p.screenshot({path:join(process.env.WAYMESH_SHOT,'georu-mobile.png'),fullPage:true});
 await click('language');
 await find('#geo-source .error').getByText(/previous version is still valid/).waitFor();
 await click('geo-refresh');
 await until('Out of date');
 await until('Direct routing needs a current registry.');
 await find('#geo-check button').click();
 await until('Via VPN');
 assert.equal(attempts,3);
 assert.deepEqual(errors,[]);
});
