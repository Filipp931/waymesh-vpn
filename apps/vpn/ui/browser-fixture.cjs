const assert=require('node:assert/strict');
const {chromium}=require('playwright');
const {spawn,execFileSync}=require('node:child_process');
const {copyFileSync,mkdtempSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {once}=require('node:events');
const {createInterface}=require('node:readline');

async function fixture(t,configure){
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
 if(configure)await configure(p);
 await p.goto(origin);
 await find('[name=password]').fill(password);
 await submit();
 await find('nav').waitFor();
 return {p,origin,password,browser,find,click,submit,until,share,fits,errors};
}
module.exports={fixture};
