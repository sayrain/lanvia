// Run against a disposable, off-network Chrome instance using anonymous pipes.
import {spawn} from 'node:child_process'
import {mkdtempSync,rmSync,mkdirSync,writeFileSync,readFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join,resolve} from 'node:path'
import {pathToFileURL} from 'node:url'
import assert from 'node:assert/strict'
import {setTimeout as wait} from 'node:timers/promises'
const own=mkdtempSync(join(tmpdir(),'lanvia-ui-'))
const target=resolve('.build/design')
mkdirSync(target,{recursive:true})
const chrome=spawn(process.env.CHROME||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
 ['--headless','--remote-debugging-pipe','--user-data-dir='+own,'--disable-extensions','--no-first-run','--no-default-browser-check','--disable-sync','--disable-default-apps','--disable-component-update','--disable-background-networking','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND','about:blank'],
 {stdio:['ignore','ignore','pipe','pipe','pipe']})
const pending=new Map()
let serial=0,sessionId,buffer='',errors=[],debug=''
chrome.stderr.on('data',chunk=>{debug+=chunk.toString().slice(0,450)})
chrome.stdio[4].setEncoding('utf8')
chrome.stdio[4].on('data',chunk=>{
 buffer+=chunk
 for(let end;(end=buffer.indexOf('\0'))>=0;){
  const message=JSON.parse(buffer.slice(0,end));buffer=buffer.slice(end+1)
  if(message.id&&pending.has(message.id)){
   const {res,rej,timeout}=pending.get(message.id)
   clearTimeout(timeout);pending.delete(message.id)
   message.error?rej(Error(message.error.message)):res(message.result)
  }else if(message.method==='Runtime.exceptionThrown')errors.push(message.params.exceptionDetails.exception?.description||'JS error')
  else if(message.method==='Network.requestWillBeSent'&&!message.params.request.url.match(/^(file|data|about):/))errors.push('external request')
 }
})
// Wait for the subprocess pipes to drain before removing its private profile.
const exited=new Promise(resolve=>chrome.once('close',code=>{for(const {rej,timeout} of pending.values()){clearTimeout(timeout);rej(Error('Chrome ended '+code))}resolve()}))
const send=(method,params={},session=sessionId)=>new Promise((res,rej)=>{
 const id=++serial
 const timeout=setTimeout(()=>rej(Error('Timeout '+method)),10000)
 pending.set(id,{res,rej,timeout})
 chrome.stdio[3].write(JSON.stringify({id,method,params,sessionId:session})+'\0')
})
async function js(expression){
 const {exceptionDetails,result}=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture:true})
 if(exceptionDetails)throw Error(exceptionDetails.exception?.description||'script error')
 return result.value
}
async function until(expression){
 for(let t=0;t<80;t++){if(await js(expression))return;await wait(50)}
 throw Error('failed '+expression)
}
async function click(selector){
 const [x,y]=await js(`(()=>{const elem=document.querySelector(${JSON.stringify(selector)});if(!elem)throw Error(${JSON.stringify(selector)});elem.scrollIntoView({block:'nearest'});const r=elem.getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()`)
 for(const type of ['mouseMoved','mousePressed','mouseReleased'])await send('Input.dispatchMouseEvent',{type,x,y,button:'left',clickCount:1})
}
async function key(key){
 for(const type of ['keyDown','keyUp'])await send('Input.dispatchKeyEvent',{type,key,code:key,windowsVirtualKeyCode:({Enter:13,Escape:27,ArrowUp:38,ArrowDown:40})[key]})
}
async function shot(name){
 await wait(95)
 const {data}=await send('Page.captureScreenshot',{format:'png'})
 writeFileSync(join(target,name+'.png'),Buffer.from(data,'base64'))
}
const resize=(width,height)=>send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false})
const go=page=>click(`#sidebar [data-value="${page}"]`)
const act=(name,root='')=>click(root+' [data-act="'+name+'"]')
const check=async expression=>assert(await js(expression),expression)
try{
 const {targetId}=await send('Target.createTarget',{url:'about:blank'})
 sessionId=(await send('Target.attachToTarget',{targetId,flatten:true})).sessionId
 for(const domain of ['Page','Runtime','Network'])await send(domain+'.enable')
 await resize(1280,860)
 await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]})
 await send('Page.navigate',{url:pathToFileURL(resolve('design/index.html')).href})
 await until('document.readyState==="complete" && !!document.querySelector(".flow")')
 await js('document.fonts.ready.then(()=>true)')
 await check(`[...document.fonts].some(f=>f.family.replace(/["']/g,"")==="Google Sans" && f.status==="loaded")`)
 await check(`getComputedStyle(document.body).fontFamily.includes("Google Sans")`)
 const pages=['home','nodes','feeds','vpn','rules','connections','stats','logs','settings']
 for(const p of pages){
  await go(p)
  await check('state.page==="'+p+'"')
  await check('document.querySelector("#content").scrollWidth<=document.querySelector("#content").clientWidth+1')
  await check('[...document.images].every(i=>i.complete&&i.naturalWidth>0)')
  await shot(p)
 }
 await go('home')
 await check('document.querySelector(".traffic-stat").innerText.includes("3.62")')
 await click('#toolbar [aria-label="TUN"]')
 await check('!state.tun&&!state.system&&liveRows().length===0')
 await click('#toolbar [aria-label="TUN"]')
 await check('state.tun&&!state.system&&liveRows().length>0')
 await go('nodes');await click('#search')
 await send('Input.insertText',{text:'大阪'})
 await check('document.querySelectorAll("tbody tr:not([hidden])").length===1')
 await act('select','tr:not([hidden])')
 await check('selected()[0]==="大阪 03"')
 await go('home');await act('fault')
 await check('document.querySelector(".flow").textContent.includes("国外网站")&&document.querySelector(".flow").textContent.includes("走订阅节点")&&document.querySelector(".flow").textContent.includes("大阪 03")&&document.querySelector(".flow:last-child").textContent.includes("VPN 连接异常")')
 await check('document.querySelectorAll("#toolbar [role=switch]").length===2')
 await check('!document.querySelector("#toolbar .segment")&&!document.body.innerText.match(/内网场景|公网模式|本地代理/)')
 await shot('fault')
 await go('rules');await act('match')
 await check('document.querySelector("#result").textContent.includes("普通规则")&&document.querySelector("#result").textContent.includes("大阪 03")')
 await go('home');await act('fault')
 await check('document.querySelector(".flow:last-child").textContent.includes("走企业 VPN")')
 await go('rules');await act('match')
 await check('document.querySelector("#result").textContent.includes("企业 VPN")')
 await go('home');await act('fault')
 await act('closemain');await act('menu')
 await check('document.querySelectorAll("#popover [role=menuitemcheckbox]").length===2&&document.querySelector("#popover").getBoundingClientRect().top>document.querySelector("#menubtn").getBoundingClientRect().bottom')
 await key('ArrowDown')
 await check('document.activeElement.getAttribute("role")==="menuitemcheckbox"')
 await key('Escape')
 await check('!menu&&document.activeElement.id==="menubtn"')
 await act('menu')
 await act('auth','#popover')
 const authRect=()=>js(`(()=>{const b=document.querySelector("#modal").getBoundingClientRect();return [b.x,b.y,b.width,b.height]})()`)
 const login=await authRect()
 await shot('login')
 await act('start','#modal')
 await until('activeModal==="otp"')
 await check('closed && document.activeElement.classList.contains("passcode")')
 assert.deepEqual(await authRect(),login)
 await check(`getComputedStyle(document.querySelector(".passcode")).fontSize==="12px" && getComputedStyle(document.querySelector(".passcode"),"::placeholder").fontSize==="12px"`)
 await act('wrong','#modal')
 assert.deepEqual(await authRect(),login)
 await check('document.querySelector("#hint").textContent.includes("不正确")')
 await act('fill','#modal');await key('Enter')
 await until('state.vpn==="connected"')
 await check('closed');await click('#reopen');await until('document.querySelector("#toast").hidden')
 await act('menu');await shot('menu')
 await act('menu');await act('demo')
 await shot('otp');await key('Escape')
 await until('state.vpn==="off"')
 await act('theme');await act('theme')
 await check('document.documentElement.classList.contains("dark")')
 await shot('dark')
 const states=readFileSync('assets/Menu/states.csv','utf8').trim().split(/\r?\n/).slice(1)
 const keys=await js(`(async()=>{const names=[];for (const vpn of ['off','connected','connecting','otp','error'])for(const [tun,system] of [[false,false],[true,false],[false,true],[true,true]]){Object.assign(state,{vpn,tun,system});menuBar();const img=$('#menubtn img');await img.decode();names.push(img.src.split('/').pop().slice(0,-4))}return names})()`)
 assert.deepEqual(keys,states.map(s=>s.split(',')[2]))
 for(const [w,h] of [[970,680],[390,820]]){
  await resize(w,h)
  for(const p of pages){
   await go(p)
   await check('state.page==="'+p+'"')
   await check('document.body.scrollWidth<=innerWidth+1')
   await check('document.querySelector("#content").scrollWidth<=document.querySelector("#content").clientWidth+1')
   if(p==='home')await shot('width-'+w)
  }
 }
 await resize(1460,860)
 await send('Page.navigate',{url:pathToFileURL(resolve('docs/gallery/index.html')).href+'#otp-input'})
 await until('document.readyState==="complete" && document.querySelectorAll("figure img").length===2')
 await check('document.querySelector("#title").textContent.includes("正在输入")')
 // Native AuthenticationForm.swift sets the manual OTP content size at 100%.
 const otpWidth=392, otpHeight=436
 const checkOTPSize=async level=>{
  const width=Math.ceil(otpWidth*level/100),height=Math.ceil(otpHeight*level/100)
  await check(`(async()=>{const images=[...document.querySelectorAll("figure img")];await Promise.all(images.map(i=>i.decode()));return images.length===2&&images.every(i=>i.naturalWidth===${width}&&i.naturalHeight===${height})})()`)
 }
 await checkOTPSize(100)
 await shot('gallery')
 await click('#dark')
 await check('document.querySelectorAll("figure").length===1 && document.querySelector("figure img").src.endsWith("dark-otp-input.png")')
 await click('#both')
 await checkOTPSize(100)
 await click('#next')
 await check('document.querySelector("#title").textContent.includes("重试")')
 await checkOTPSize(100)
 for(const level of [90,80]){
  await click('#next')
  await check(`document.querySelector("#title").textContent.includes("${level}%")`)
  await checkOTPSize(level)
 }
 await click('#actual')
 await check('document.querySelector("#figures").classList.contains("original")')
 await click('#actual')
 await check(`(async()=>{let seen=0;for(const [i,item] of catalog.items.entries()){
     document.querySelector("#scene").value=i
     document.querySelector("#scene").dispatchEvent(new Event("change"))
     const images=[...document.querySelectorAll("figure img")]
     if(images.length!==item.files.length)return false
     for(const image of images){await image.decode();seen++
       if(image.naturalWidth!==item.size[0]||image.naturalHeight!==item.size[1])return false}
     if(images.length>1&&Math.abs(images[0].width-images[1].width)>1)return false
   } return seen===88})()`)
 await resize(390,820)
 await check('document.body.scrollWidth<=innerWidth+1')
 console.log('Offline gallery passed · 88 native PNGs, equal size theme comparison and mobile fit')
 assert.deepEqual(errors,[])
 console.log('Chrome passed · 9 pages × 3 widths · 20 states · search, selection, rule fallback and VPN overlay, panel, OTP and dark mode · no web requests')
}catch(error){
 console.error(error,errors,debug.slice(0,250))
 if(sessionId)await shot('failed').catch(()=>{})
 process.exitCode=1
}finally{
 if(chrome.exitCode===null&&chrome.signalCode===null)await send('Browser.close',{},null).catch(()=>{})
 const tid=setTimeout(()=>chrome.kill(),2000)
 await exited
 clearTimeout(tid)
 // A helper can finish an outstanding profile write after Chrome closes.
 rmSync(own,{recursive:true,force:true,maxRetries:6,retryDelay:100})
}
