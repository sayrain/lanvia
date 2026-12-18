'use strict'
const $ = s => document.querySelector(s)
const logo = '../assets/App/Lanvia.iconset/icon_128x128@2x.png'
const lines = {
 home:'M3 4h8v8H3z M15 4h6v4h-6z M15 12h6v8h-6z M3 16h8v4H3z',
 nodes:'M4 5a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0 M15 12a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0 M4 19a2.5 2.5 0 1 0 5 0 2.5 2.5 0 1 0-5 0 M9 6l6 4 M9 18l6-4 M6.5 8v8',
 feeds:'M3 6h18v15H3z M7 3h10 M3 14h5l2 3h4l2-3h5 M12 9v4',
 vpn:'M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M9 11a3 3 0 1 1 6 0 M8 11h8v5H8z',
 rules:'M4 5h16M4 12h16M4 19h16 M8 3v4M15 10v4M11 17v4',
 connections:'M3 8h18l-4-4M21 16H3l4 4',
 stats:'M3 19h18M5 16V9M10 16V4M15 16v-5M20 16V7',
 logs:'M4 3h16v18H4z M8 8h8M8 12h8M8 16h5',
 settings:'M12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8 M10 2h4l.6 2.4 2.5 1.2 2.3-.8 2 3.6L19.6 10v4l1.8 1.6-2 3.6-2.3-.8-2.5 1.2L14 22h-4l-.6-2.4-2.5-1.2-2.3.8-2-3.6L4.4 14v-4L2.6 8.4l2-3.6 2.3.8 2.5-1.2z',
 corp:'M4 21V4h10v17M14 10h6v11M2 21h20M8 8h2M8 12h2M8 16h2',
 lan:'M4 3h16v12H4z M12 15v5 M8 20h8 M8 11h1',
 globe:'M2.5 12a9.5 9.5 0 1 0 19 0 9.5 9.5 0 1 0-19 0 M3 12h18M12 2.5q-8 9.5 0 19 8-9.5 0-19',
 pin:'M12 22C8 17 4 14 4 9a8 8 0 1 1 16 0c0 5-4 8-8 13 M9.3 9a2.7 2.7 0 1 0 5.4 0 2.7 2.7 0 1 0-5.4 0',
 arrow:'M8 5l7 7-7 7',
 lock:'M5 10h14v11H5z M8 10V7a4 4 0 1 1 8 0v3 M12 14v3',
 direct:'M4 12h16m-6-6 6 6-6 6',
 drop:'M4 4l16 16M2.5 12a9.5 9.5 0 1 0 19 0 9.5 9.5 0 1 0-19 0',
 down:'M12 3v18M5 14l7 7 7-7',
 up:'M12 21V3M5 10l7-7 7 7',
 plus:'M4 12h16M12 4v16',
 search:'M3 10a7 7 0 1 0 14 0 7 7 0 1 0-14 0 M15 15l6 6',
 check:'M4 12l5 5L20 6',
 star:'M12 2l3 6.5 7 .9-5.1 5 .9 7-5.8-3.3-5.8 3.3.9-7L2 9.4l7-.9z',
 refresh:'M4 11a8 8 0 0 1 14-4l2 2V4 M20 9h-5M20 13a8 8 0 0 1-14 4l-2-2v5M4 15h5',
 clock:'M2.5 12a9.5 9.5 0 1 0 19 0 9.5 9.5 0 1 0-19 0 M12 6v6l4 2',
 eye:'M2 12q10-15 20 0-10 15-20 0 M9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0',
 close:'M5 5l14 14M19 5L5 19',
 power:'M12 2v10M7 5a9 9 0 1 0 10 0',
 key:'M3 9a6 6 0 1 0 12 0A6 6 0 1 0 3 9 M13 13l8 8 M16 16l3-3 M19 19l2-2'
}
const ic=(id,n=17,fill=false)=>`<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="${fill?'currentColor':'none'}" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${lines[id]}"/></svg>`
const esc = v => String(v).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const pages = {home:'总览',nodes:'代理与策略',feeds:'订阅',vpn:'企业 VPN',rules:'分流规则',connections:'网络连接',stats:'流量统计',logs:'日志诊断',settings:'设置'}
const modes=['规则','全局','直连'], phases={off:'未连接',connecting:'连接中',otp:'等待动态口令',connected:'已连接',error:'连接异常'}
const state={page:'home',system:false,tun:true,mode:0,vpn:'connected',node:0,theme:0,scope:0,period:0,sort:0,group:0,filter:0,auto:1,logLevel:0,logPause:false,history:true,dock:false,alerts:false,login:false,hotkey:true,refresh:false}
const nodes=[
 ['东京 01','日本','Trojan',38,'云舟网络',true],['香港 02','中国香港','Shadowsocks',52,'云舟网络',true],
 ['新加坡 01','新加坡','VLESS',63,'云舟网络',false],['大阪 03','日本','VMess',76,'东岸计划',false],
 ['洛杉矶 02','美国','Trojan',143,'云舟网络',false],['法兰克福 01','德国','VLESS',null,'东岸计划',false],
 ['香港 05','中国香港','Trojan',-1,'东岸计划',false],['台北 01','中国台湾','Shadowsocks',51,'云舟网络',false]]
const feeds=[['云舟网络','cloud.example.test',8,6,200,126.4,'2027-01-09',true],['东岸计划','east.example.test',5,4,80,7.2,'2026-12-25',true],['旅行备用','本地文件',2,0,null,null,null,false]]
const rules=[
 [0,'DOMAIN-SUFFIX','corp.example.test','VPN 连接时优先',true],[0,'IP-CIDR','10.23.0.0/16','VPN 连接时优先',true],
 [1,'DOMAIN-SUFFIX','git.example.test','企业 VPN',true],[1,'IP-CIDR','10.25.7.0/24','企业 VPN',true],
 [2,'DOMAIN','media.example.org','东亚优选',true],[2,'PROCESS-NAME','Terminal','直连',false],[2,'DOMAIN-KEYWORD','assets','直连',true],
 [3,'DOMAIN-SUFFIX','example.org','东亚优选',true],[3,'IP-CIDR','203.0.113.0/24','东京 01',true],[3,'MATCH','其余流量','东亚优选',true]]
const connections=[
 ['Safari','media.example.org','203.0.113.8',443,'TLS','DOMAIN','东亚优选','东京 01','04:16','212 MB'],
 ['Terminal','git.corp.example.test','10.23.0.42',22,'SSH','公司后缀','公司范围','企业 VPN','13:08','1.6 MB'],
 ['数据库工具','10.23.0.16','10.23.0.16',5432,'TCP','公司网段','公司范围','企业 VPN','10:51','5.2 MB'],
 ['Finder','nas.local','192.168.1.15',445,'SMB','局域网','本地','直连','27:18','34 MB'],
 ['Safari','news.example.cn','192.0.2.19',443,'TLS','国内站点','本地','直连','00:36','13 MB'],
 ['Music','static.example.org','203.0.113.27',443,'TLS','订阅规则','东亚优选','东京 01','14:06','46 MB']]
const logs=[['11:42:32','VPN','信息','隧道已建立，企业 DNS 已就绪'],['11:42:29','VPN','信息','完成动态口令验证'],['11:42:19','VPN','信息','等待动态口令'],['11:38:02','订阅','警告','已保留上次配置，部分节点不兼容'],['11:36:44','系统','信息','TUN 已开启'],['11:36:28','内核','信息','本地监听已启动']]
const themeNames=['跟随系统','浅色','深色']
let menu=false, closed=false, activeModal='', toastTimer, timer, otpExpiry=0, otpTick, errorText='连接中断'
const button=(label,action,className='btn',value='',attributes='')=>`<button class="${className}" data-act="${action}" data-value="${value}" ${attributes}>${label}</button>`
const iconBtn=(icon,action,label,value='')=>button(ic(icon,16),action,'square',value,`title="${label}" aria-label="${label}"`)
const segment=(key,options)=>`<div class="segment" role="group" aria-label="${({mode:'代理模式',period:'时段',scope:'来源',theme:'外观'})[key]||'筛选'}">${options.map((s,i)=>button(s,'seg',state[key]===i?'selected':'',key+'-'+i,`aria-pressed="${state[key]===i}"`)).join('')}</div>`
const toggle=(key,caption)=>button('','switch','switch',key,`role="switch" aria-label="${caption}" aria-checked="${!!state[key]}"`)
const group=(icon,title,summary,controls='')=>`<div class="group"><div class="sym">${ic(icon,22)}</div><div class="grow"><h3>${title}</h3><p>${summary}</p></div>${controls}</div>`
const subhead=(title,side='')=>`<div class="spread sectionhead wrap"><h2>${title}</h2>${side}</div>`
const search=(name='搜索')=>`<label class="search">${ic('search',15)}<input id="search" type="search" autocomplete="off" aria-label="${name}" placeholder="${name}"></label>`
const kv=entries=>'<dl class="kv">'+entries.map(([k,v])=>`<dt>${k}</dt><dd>${v}</dd>`).join('')+'</dl>'
const table=(head,rows)=>`<div class="scroll"><table><thead><tr>${head.map(h=>'<th>'+h+'</th>').join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div><p class="empty" id="empty" ${rows.length?'hidden':''}>没有匹配项，试试其他筛选条件。</p>`
const row=(cells,attrs='')=>`<tr ${attrs}>${cells.map(cell=>`<td>${cell}</td>`).join('')}</tr>`
const meter=p=>`<div class="meter"><i style="width:${p}%"></i></div>`
const rates=()=>`<div class="row traffic-stat"><div class="stat blue">${ic('down',17)}<strong>${(state.tun||state.system)?'3.62':'0'}</strong><small>MB/s</small></div><div class="stat teal">${ic('up',17)}<strong>${(state.tun||state.system)?'486':'0'}</strong><small>KB/s</small></div></div>`
function chart(large=false){
 const samples=[1.2,1.7,1.4,1.6,1.3,1.1,1.8,2.4,2.1,2.2,2.8,2.4,3.6,3.8,3.2,3.1,3.4,2.7,2.5,2.1,2.3,1.9,2,1.7,1.9,1.6,1.5,1.9,2.3,2.1,2.7,3.5,3.1,3.7,4.1,3.3,3,3.3,2.8,2.9,2.3,2.1,2.5,2.6,2.3,2,1.6,2.3,1.9,2.6,2.5,3.4,3,3.7,3.9,3.6,4.2,4.4,4.1,3.8,3.62]
 const w=large?800:500, h=large?200:128
 const pts=up=>samples.map((v,i)=>[25+(w-29)*i/60,h-(h-6)*((state.tun||state.system)?(up?(i===60?.486:.13+Math.abs(Math.sin(i*.34)*v*.215)) : v):0)/5])
 const line=(up,c)=>{
  const a=pts(up),end=a.at(-1)
  const p='M'+a[0].join(' ')+a.slice(1).map(([x,y],j)=>` C${(x+a[j][0])/2} ${a[j][1]},${(x+a[j][0])/2} ${y},${x} ${y}`).join('')
  return `<path d="${p} V${h} H25 Z" fill="url(#${c})"/><path d="${p}" fill="none" stroke="var(--${c})" stroke-width="2" vector-effect="non-scaling-stroke"/><circle cx="${end[0]}" cy="${end[1]}" r="3.3" fill="var(--${c})"/>`
 }
 return `<div class="chart ${large?'large':''}"><svg role="img" aria-label="最近一分钟下载和上传速率，单位 MB 每秒" viewBox="0 0 ${w} ${h+5}" preserveAspectRatio="none"><defs>${['tint','teal'].map(c=>`<linearGradient id="${c}" x1="0" y1="0" x2="0" y2="1"><stop stop-color="var(--${c})" stop-opacity=".18"/><stop offset="1" stop-color="var(--${c})" stop-opacity=".02"/></linearGradient>`).join('')}</defs>${[5,2.5,0].map(v=>`<line x1="25" x2="${w-3}" y1="${h-(h-6)*v/5}" y2="${h-(h-6)*v/5}" stroke="var(--hair)" stroke-dasharray="${v?'4 4':'0'}"/><text x="0" y="${h-(h-6)*v/5+4}">${v}</text>`).join('')}${line(false,'tint')}${line(true,'teal')}</svg><div class="axis"><span>60 秒前</span><span>45 秒</span><span>30 秒</span><span>15 秒</span><span>现在</span></div></div>`
}
function pageButton(id){
 const label=pages[id]
 return button(ic(id,18)+'<span>'+label+'</span>'+(id==='connections'?'<em>'+liveRows().length+'</em>':''),'go','tab '+(state.page===id?'current':''),id,`title="${label}" aria-label="${label}" ${state.page===id?'aria-current="page"':''}`)
}
function sidebar(){
 return `<div class="lights">${button('','closemain','','','title="关闭窗口" aria-label="关闭窗口"')}${button('','closemain','','','title="最小化" aria-label="最小化"')}${button('','zoom','','','title="缩放" aria-label="缩放"')}</div>
 <div class="brand"><img src="${logo}" alt="Lanvia"><strong>Lanvia</strong></div>
 ${pageButton('home')}<div class="navgroup">配置</div>${['nodes','feeds','vpn','rules'].map(pageButton).join('')}
 <div class="navgroup">观察</div>${['connections','stats','logs'].map(pageButton).join('')}
 <div class="sidefoot">${pageButton('settings')}<div class="status"><i class="dot ${state.tun||state.system?'':'idle'}"></i>${state.tun||state.system?'正在接管流量':'未接管流量'}</div></div>`
}
function route(icon,from,info,via,kind,exitIcon,to,detail,cta){
 const color=kind==='safe'?'teal':kind==='accent'?'blue':''
 return `<div class="flow"><div class="from"><span class="sym">${ic(icon,18)}</span><div class="grow">${from}<small>${info}</small></div></div><div class="to ${color}"><span>${ic(exitIcon,16)}</span><div class="grow"><b>${to}</b><small>${detail}</small></div></div><div class="path truncate">${via}</div>${cta}</div>`
}
const vpnLabel=()=>state.vpn==='connected'?'断开':state.vpn==='connecting'?'取消':state.vpn==='otp'?'输入口令':state.vpn==='error'?'重新认证':'连接'
const selected=()=>nodes[state.node]
const publicName=()=>state.mode===2?'直连':selected()[0]
const latency=n=>n[3]==null?'未测速':n[3]<0?'不可用':n[3]+' ms'
const vpnButton=()=>button(vpnLabel(),'auth',['connected','connecting'].includes(state.vpn)?'btn':'primary')
function overview(){
 const connected=state.vpn==='connected'
 const publicDirect=state.mode===2,global=state.mode===1
 const groupName='策略组 · '+['节点选择','东亚优选','备用线路'][state.auto]
 const business=route('corp','公司内网','git.corp.example.test','VPN '+phases[state.vpn],connected?'safe':publicDirect?'':'accent',connected?'lock':publicDirect?'direct':'nodes',connected?'走企业 VPN':publicDirect?'直连':'走订阅节点',connected?'办公网络':publicDirect?'使用当前网络':publicName(),vpnButton())
 const lan=route('lan','局域网','192.168.1.1','局域网直连','','direct','直连','使用当前网络',button('匹配详情','testRule','link','192.168.1.1'))
 const domestic=route('pin','国内网站','www.baidu.com',global?'全局模式':publicDirect?'直连模式':'国内直连',global?'accent':'',global?'nodes':'direct',global?'走订阅节点':'直连',global?publicName():'使用当前网络',button('匹配详情','testRule','link','www.baidu.com'))
 const other=route('globe','国外网站','www.google.com',publicDirect?'直连模式':groupName,publicDirect?'':'accent',publicDirect?'direct':'nodes',publicDirect?'直连':'走订阅节点',publicDirect?'使用当前网络':publicName(),button(publicDirect?'查看策略':'查看节点','go','link','nodes'))
 return `
 ${subhead('分流预览 <small>'+(state.system||state.tun?'按示例地址预判':'仅为示例，系统代理和 TUN 均已关闭')+'</small>','<div class="row">'+button('查域名或 IP','testRule','link')+button('实际连接'+ic('arrow',13),'go','link','connections')+'</div>')}
 ${state.vpn==='error'?`<div class="banner">企业 VPN ${errorText}。已恢复原有分流规则。</div>`:''}
 <section class="summary">${other+domestic+lan+business}</section>
 <div class="lower"><section><div class="spread"><h2>实时速率</h2>${button('流量统计'+ic('arrow',13),'go','link','stats')}</div>${rates()}${chart()}<div class="spread small" style="margin-top:12px"><span>Lanvia 本机计量</span><span>MB/s</span></div></section>
 <section class="quota"><div class="spread"><h2>当前订阅</h2>${button('管理'+ic('arrow',13),'go','link','feeds')}</div>
 <div class="spread title"><b>${selected()[4]}</b><span class="small">服务商数据</span></div>
 ${selected()[4]==='云舟网络'?'剩余 <b>126.4 GB</b> / 200 GB'+meter(63.2)+'<p>2027 年 1 月 9 日到期</p>':'<span class="warn">剩余 7.2 GB / 80 GB</span>'+meter(9)+'<p>2026 年 12 月 25 日到期</p>'}
 <div class="total"><div><small>今日流量</small><strong>4.86 GB</strong></div>${button('<div><small>活跃连接</small><strong>'+liveRows().length+'</strong></div>'+ic('arrow',14),'go','link','connections')}</div></section></div>`
}
function nodesPage(){
 let list=nodes.map((n,i)=>[i,n]).filter(([,n])=>state.filter===0||state.filter===1&&n[5]||state.filter===2&&n[3]>0)
 if(state.sort)list.sort((a,b)=>(a[1][3]>0?a[1][3]:9999)-(b[1][3]>0?b[1][3]:9999))
 return group('nodes','当前出口 · '+publicName(),state.mode===2?'公网采用直连模式，选定节点保留。':state.auto===2?'按顺序选择第一个可用节点。':state.auto?'东亚优选根据已测延迟选择可用节点。':'手动选择已生效。',segment('auto',['节点选择','东亚优选','备用线路']))+
 subhead('节点',`<div class="tools">${segment('filter',['全部','收藏','可用'])}${search('搜索名称、地区或订阅')}</div>`)+
 table(['收藏','节点名称','协议','地区','所属订阅',button('延迟 ↕','seg','','sort-'+(state.sort?0:1)),'操作'],list.map(([i,n])=>row([
 button(ic('star',15,n[5]),'star','square '+(n[5]?'blue':''),i,'aria-label="收藏 '+n[0]+'"'),'<b>'+n[0]+'</b>',n[2],n[1],n[4],button(latency(n),'probe','link '+(n[3]<0?'warn':''),i),i===state.node?'<span class="blue pair" style="justify-content:end">'+ic('check',15)+'当前</span>':button('选择','select','btn',i,n[3]<0?'disabled':'')],i===state.node?'class="chosen"':'')))+
 '<p class="small" style="margin-top:16px">点击延迟仅测该节点。原型不发起网络请求。</p>'
}
function feedsPage(){
 return feeds.map((f,i)=>group('feeds',esc(f[0])+' '+(selected()[4]===f[0]?'<span class="badge">当前策略</span>':''),f[1]+' · '+f[3]+' / '+f[2]+' 可用<br>'+ (f[6]?f[6]+' 到期':'到期日暂无数据'),
 `<div>${f[4]?`<span class="${f[5]<10?'warn':''}">剩余 ${f[5]} / ${f[4]} GB</span>${meter(f[5]*100/f[4])}`:'套餐暂无数据'}</div>${button('详情','feed','btn',i)}${button('','feedtoggle','switch',i,`role="switch" aria-label="启用${f[0]}" aria-checked="${f[7]}"`)}`)).join('')+
 subhead('最近更新')+table(['时间','订阅','结果','下次更新'],[
 row([state.refresh?'刚刚':'今天 10:00','云舟网络','<span class="good">成功</span>',state.refresh?'6 小时后':'今天 16:00']),
 row(['昨天 20:30','东岸计划','<span class="warn">连接超时，保留上次版本</span>','手动更新'])])+
 '<p style="margin-top:18px">套餐数据来自服务商。详情内可查看已提供的余额、重置和到期信息。</p>'
}
function vpnPage(){
 const on=state.vpn==='connected'
 return group('vpn','办公网络 <span class="'+(on?'good':state.vpn==='error'?'warn':'muted')+'">'+phases[state.vpn]+'</span>','EasyConnect · vpn.example.test:4439<br>账号密码，按网关要求输入动态口令',button('编辑','vpnEdit')+vpnButton())+
 (state.vpn==='error'?'<div class="banner">'+errorText+'，请检查网络后重新认证。现按原有规则分流。</div>':'')+
 subhead('会话状态',button('重新认证','reauth','link'))+
 kv([['连接时长',on?'32 分钟 16 秒':'—'],['虚拟 IP',on?'10.88.0.12':'—'],['企业 DNS',on?'10.23.0.53':'—'],['隧道流量',on?'下载 328 MB　上传 18.6 MB':'—'],['公司网络',on?'企业 VPN':'按规则分流']])+
 subhead(on?'已授权资源':'公司网络范围',button('公司范围','company','link'))+
 table(['目标','来源','端口','当前处理方式'],['corp.example.test','10.23.0.0/16','git.example.test','10.25.7.0/24'].map((v,i)=>row([v,i<2?'本地配置':'网关下发',i===2?'22 / 443':'全部',on?'企业 VPN':'按规则分流'])))
}
function rulePage(){
 const labels=['公司范围','网关下发','本地规则','订阅规则']
 const list=rules.map((r,i)=>({r,i})).filter(({r})=>!state.scope||r[0]===state.scope-1)
 return `<div class="formrow"><input type="text" id="destination" spellcheck="false" placeholder="域名、IP 或应用名" value="git.corp.example.test">${button('匹配测试','match','primary')}</div>
 <div id="result"></div>${subhead('按生效顺序',segment('scope',['全部',...labels]))}
 ${table(['顺序','来源','条件','匹配值','目标','启用'],list.map(({r,i})=>row([i+1,labels[r[0]],r[1],'<code>'+r[2]+'</code>',r[3],r[0]===2?button('','rule','switch',i,`role="switch" aria-label="启用规则 ${i+1}" aria-checked="${r[4]}"`):ic('lock',15)])))}
 <p class="small" style="margin-top:15px">VPN 连接期间，公司范围优先于普通规则。订阅更新只替换对应的订阅规则。</p>`
}
function liveRows(){
 return !state.tun&&!state.system?[]:connections.map((r,i)=>[r,i]).filter(([r])=>r[7]!=='企业 VPN'||state.vpn==='connected')
}
function out(r){
 if(r[7]==='企业 VPN')return '企业 VPN'
 return r[7]==='直连'?(state.mode===1&&r[1]!=='nas.local'?publicName():'直连'):publicName()
}
function connectionsPage(){
 let rows=liveRows().filter(([r])=>!state.group||['直连','公司直连'].includes(out(r))&&state.group===1||out(r)==='企业 VPN'&&state.group===2||state.group===3&&out(r)===publicName()&&state.mode!==2)
 return subhead('活动连接',segment('group',['全部','直连','企业 VPN','代理']))+
 table(['应用','目标','协议','命中规则','出口','时长','收发合计',''],rows.map(([r,i])=>row([r[0],`<b>${r[1]}</b><br><small>${r[2]}:${r[3]}</small>`,r[4],r[5],out(r),r[8],r[9],iconBtn('arrow','detail','查看详情',i)],`data-act="detail" data-value="${i}"`)))+
 '<p class="small" style="margin-top:17px">点选一行查看匹配过程或关闭该连接。</p>'
}
function statsPage(){
 const total=[4.86,3.78,36.12,90.89,384.75][state.period], stats = [0.6,0.24,0.13,0.03]
 return subhead('本机计量 · '+total.toFixed(2)+' GB',segment('period',['今日','昨日','近七天','本月','累计']))+
 '<p class="small">客户端有效载荷，不重复计入隧道外层。不含服务商套餐估算。</p>'+rates()+chart(true)+
 subhead('流量分布',segment('statBy',['按应用','按出口','按节点','按订阅']))+
 table(['名称','占比','下载','上传','合计'],stats.map((f,i)=>row([[
 ['Safari','Music','Finder','其他'],['代理','直连','企业 VPN','其他'],['东京 01','香港 02','台北 01','其他'],['云舟网络','东岸计划','未使用订阅','其他']][state.statBy][i],meter(f*100),(f*total*.86).toFixed(2)+' GB',(f*total*.14).toFixed(2)+' GB',(f*total).toFixed(2)+' GB'])))
}
state.statBy=0
state.appUpdates=true
function logsPage(){
 return group('logs','本机诊断','先检查代理、规则和 DNS 路径，再按需验证连通性。',button('开始诊断','diag'))+
 subhead('运行日志','<div class="tools">'+segment('logLevel',['全部','警告','错误'])+search('筛选日志')+'</div>')+
 table(['时间','来源','级别','事件'],logs.filter(l=>!state.logLevel||l[2]===['','警告','错误'][state.logLevel]).map(l=>row(l)))+
 '<p class="small" style="margin-top:16px">诊断导出移除地址和认证材料。保留周期可在设置中调整。</p>'
}
function settingsPage(){
 return subhead('通用')+
 group('eye','外观','主窗口和快捷面板共用外观。',segment('theme',themeNames))+
 [['appUpdates','启动时自动更新','打开时从 GitHub 检查，验证通过且空闲时安装并重启。'],['login','登录时启动','登录 macOS 后打开 Lanvia，不自动连接 VPN。'],['dock','隐藏 Dock 图标','保留菜单栏入口。'],['alerts','允许提醒','报告 VPN 中断、套餐临期和余量不足。'],['hotkey','全局快捷键','⌃ ⌥ ⌘ L　打开主窗口。'],['history','保存流量统计','保留近 30 天的本地统计。']].map(([key,name,desc])=>group('settings',name,desc,toggle(key,name))).join('')+
 subhead('数据管理')+group('feeds','备份与恢复','默认不导出订阅链接、认证材料或私钥。',button('预览备份','backup'))+
 '<p class="small" style="margin-top:18px">Lanvia（岚渡）· 原型仅演示更新开关，不联网。</p>'
}
const views={home:overview,nodes:nodesPage,feeds:feedsPage,vpn:vpnPage,rules:rulePage,connections:connectionsPage,stats:statsPage,logs:logsPage,settings:settingsPage}
function toolbar(){
 const map={home:['系统代理','TUN'].map((s,i)=>`<div class="pair">${s}${toggle(['system','tun'][i],s)}</div>`).join(''),nodes:segment('mode',modes)+button(ic('refresh',15)+'批量测速','probeAll'),feeds:button('更新订阅','update')+button(ic('plus',15)+'导入','preview','primary'),vpn:button('公司范围','company')+button(ic('plus',15)+'添加配置','vpnEdit','primary'),rules:search('搜索规则')+button('添加规则','addRule','primary'),connections:search('搜索应用、域名或出口'),stats:'<span class="small">速率单位 MB/s</span>',logs:button(state.logPause?'继续':'暂停','pause')+button('导出脱敏日志','export'),settings:button('关于 Lanvia','about')}
 return '<h1>'+pages[state.page]+'</h1><div class="tools">'+map[state.page]+'</div>'
}
function menuBar(){
 const mode=state.tun?(state.system?'tun-system-proxy':'tun'):(state.system?'system-proxy':'no-routing')
 const key='Lanvia-VPN-'+state.vpn+'-'+mode+'-Template'
 const base='../assets/Menu/LanviaMenu.xcassets/'+key+'.imageset/'+key
 $('#menubtn').innerHTML=`<img src="${base}.png" srcset="${base}@2x.png 2x" alt="VPN ${phases[state.vpn]}，TUN ${state.tun?'开':'关'}，系统代理${state.system?'开':'关'}"><span>菜单栏</span>`
 $('#menubtn').setAttribute('aria-expanded',String(menu))
 $('#popover').hidden=!menu
 if(!menu)return
 const item=(title,act,value='')=>button(title,act,'menu-item',value,'role="menuitem"')
 const anchor=$('#menubtn').getBoundingClientRect()
 $('#popover').style.top=Math.ceil(anchor.bottom+5)+'px'
 $('#popover').style.right=Math.max(8,innerWidth-anchor.right)+'px'
 $('#popover').innerHTML=`<section role="menu" aria-label="Lanvia 菜单">
 <div class="readings">${rates()}<div class="spread small"><span>今日 4.86 GB</span><span>剩余 ${selected()[4]==='云舟网络'?'126.4':'7.2'} GB</span></div></div><div class="rule"></div>
 ${[['system','系统代理'],['tun','TUN']].map(([k,t])=>button(t,'switch','menu-item',k,`role="menuitemcheckbox" aria-checked="${!!state[k]}"`)).join('')}
 <label class="shortcut">代理模式<select id="mode-choice">${modes.map((n,i)=>`<option ${i===state.mode?'selected':''} value="${i}">${n}</option>`).join('')}</select></label>
 <label class="shortcut">默认策略<select id="strategy">${['节点选择','东亚优选','备用线路'].map((n,i)=>`<option ${i===state.auto?'selected':''} value="${i}">${n}</option>`).join('')}</select></label>
 <label class="shortcut">节点<select id="node-choice" ${state.mode===2?'disabled':''}>${nodes.map((n,i)=>`<option ${i===state.node?'selected':''} ${n[3]<0?'disabled':''} value="${i}">${state.mode===2?'直连':n[0]+'　'+latency(n)}</option>`).join('')}</select></label>
 <div class="rule"></div>${item('企业 VPN · 办公网络 · '+phases[state.vpn],'go','vpn')}${item(state.vpn==='otp'?'输入动态口令…':vpnLabel()+'企业 VPN','auth')}
 ${state.vpn==='connected'?item('重新认证…','reauth'):''}
 ${state.vpn==='error'?'<p class="warn">'+errorText+'，请检查网络。</p>':''}
 <div class="rule"></div>${item('更新订阅','update')}${item('测试节点延迟','probe',state.node)}${item('网络诊断…','diag')}
 <div class="rule"></div>${item('打开主窗口','show')}${item('设置…','go','settings')}${item('退出 Lanvia','quit')}</section>`
}

function render(){
 const body=$('#content'),offset=body.scrollTop
 document.documentElement.classList.toggle('dark',state.theme===2||state.theme===0&&matchMedia('(prefers-color-scheme:dark)').matches)
 $('.window').hidden=closed
 $('#reopen').hidden=!closed
 $('#theme').textContent=themeNames[state.theme]
 $('#fault').textContent=state.vpn==='error'?'恢复示例':'模拟断线'
 $('#sidebar').innerHTML=sidebar()
 $('#toolbar').innerHTML=toolbar()
 body.innerHTML=views[state.page]()
 body.scrollTop=offset
 menuBar()
}
function toast(msg){
 clearTimeout(toastTimer)
 $('#toast').hidden=false
 $('#toast').textContent=msg
 toastTimer=setTimeout(()=>$('#toast').hidden=true,2300)
}
function dismiss(){
 clearInterval(otpTick)
 if($('#modal').open)$('#modal').close()
 activeModal=''
}
function dialog(title,detail,actions=button('完成','dismiss','primary'),id='other'){
 menu=false;menuBar()
 $('#toast').hidden=true
 dismiss()
 activeModal=id
 const e=$('#modal')
 e.innerHTML=`<div class="spread"><h2>${title}</h2>${iconBtn('close','dismiss','关闭')}</div>${detail}<div class="dialogbuttons row wrap">${actions}</div>`
 e.showModal()
}
function otp(){
 clearTimeout(timer)
 state.vpn='otp'
 render()
 otpExpiry=Date.now()+90000
 dialog('输入动态口令','<section class="authsheet"><p class="meta muted">办公网络 · vpn.example.test:4439 · 仅演示</p><label class="entry">动态口令<input class="passcode" type="text" aria-label="演示口令" placeholder="请使用下方示例值" readonly></label><div class="spread"><small id="time"></small>'+button('填入示例','fill','link')+'</div><p id="hint" role="status"></p></section>',button('模拟错误','wrong','link')+button('取消','dismiss')+button('验证','verify','primary'),'otp')
 $('.passcode').focus()
 const tick=()=>{
  const seconds=Math.ceil((otpExpiry-Date.now())/1000)
  if(seconds<=0){dismiss();state.vpn='error';errorText='口令验证超时';render();return}
  $('#time').textContent='剩余 '+seconds+' 秒'
 }
 tick();otpTick=setInterval(tick,1000)
}
function login(){
 dialog('连接企业 VPN','<section class="authsheet"><p class="meta muted">办公网络 · vpn.example.test:4439 · 仅演示</p><label class="entry">账号<input readonly value="demo"></label><label class="entry">密码<input readonly value="••••••••"></label><p class="muted">此处使用演示账户，请勿输入真实凭据。</p></section>',button('取消','dismiss')+button('连接','start','primary'),'login')
}
function showPage(id){
 if(!views[id])return
 state.page=id
 closed=menu=false
 $('#content').scrollTop=0
 render()
}
function match(){
 const name=$('#destination').value.trim().toLowerCase()
 const isOffice=/^(.*\.)?corp\.example\.test$|^10\.23\.|^10\.25\.7\.|^git\.example\.test$/.test(name)
 const overlay=isOffice&&state.vpn==='connected'
 const target=overlay?'企业 VPN':name.endsWith('.local')||name.startsWith('192.168.')||(name.endsWith('.cn')||name.endsWith('.baidu.com'))&&state.mode!==1?'直连':publicName()
 $('#result').innerHTML=`<div class="banner good">${name?esc(name)+'　→　'+(overlay?'公司范围':'普通规则')+'　→　'+target:'请输入测试目标'}</div>`
}
function handle(action,value=''){
 const i=Number(value)
 switch(action){
 case 'go':showPage(value);return
 case 'closemain':closed=true;break
 case 'zoom':document.body.classList.toggle('zoom');return
 case 'show':closed=menu=false;break
 case 'menu':menu=!menu;menuBar();return
 case 'theme':state.theme=(state.theme+1)%3;break
 case 'switch':
  state[value]=!state[value]
  break
 case 'seg':{
  const [k,n]=value.split('-');state[k]=Number(n)
  if(k==='auto'&&state.auto){state.node=0;toast('已选择东京 01')}
  break
 }
 case 'auth':
  if(state.vpn==='otp'){otp();return}
  if(state.vpn==='connected'||state.vpn==='connecting'){clearTimeout(timer);state.vpn='off';break}
  login();return
 case 'reauth':login();return
 case 'start':
  dismiss();state.vpn='connecting';clearTimeout(timer);timer=setTimeout(otp,550);break
 case 'demo':otp();return
 case 'verify':
  if(!$('.passcode').value){$('#hint').textContent='请先填入示例值。';return}
  dismiss();state.vpn='connecting';timer=setTimeout(()=>{state.vpn='connected';render();toast('示例会话已连接')},450);break
 case 'wrong':$('.passcode').value='';$('#hint').textContent='动态口令不正确，请使用令牌显示的新口令。';$('#hint').className='warn';$('.passcode').focus();return
 case 'fill':$('.passcode').value='••••••';$('#hint').textContent='';$('.passcode').focus();return
 case 'fault':clearTimeout(timer);errorText='连接中断';state.vpn=state.vpn==='error'?'connected':'error';break
 case 'dismiss':if(activeModal==='otp')state.vpn='off';dismiss();break
 case 'probe':nodes[i][3]=nodes[i][3]>0?nodes[i][3]:91;toast(nodes[i][0]+'　'+latency(nodes[i])+'（示例）');break
 case 'probeAll':nodes.forEach(n=>{if(!n[3])n[3]=92});toast('演示测速完成，7 个节点可用');break
 case 'star':nodes[i][5]=!nodes[i][5];break
 case 'select':state.node=i;state.auto=0;toast('已选择 '+selected()[0]);break
 case 'feedtoggle':if(selected()[4]===feeds[i][0]){toast('请先切换到其他订阅的出口');return}feeds[i][7]=!feeds[i][7];break
 case 'feed':{
  const f=feeds[i]
  dialog(f[0],kv([['来源',f[1]],['可用节点',f[3]+' / '+f[2]],['流量余额',f[5]?f[5]+' GB':'暂无数据'],['剩余时间',f[6]?(i===0?'22 天':'7 天'):'暂无数据'],['下次重置','暂无数据'],['账户余额','暂无数据'],['上次更新',i===0?'今天 10:00':'暂无数据']]),button('关闭','dismiss')+button('更新','update','primary'));return
 }
 case 'preview':dialog('导入预览','<p>演示文件 · sample.yaml</p>'+kv([['兼容节点','5 个'],['策略组','2 个'],['本地规则','不变'],['不应用','1 条脚本　1 项监听地址']])+'<p>将新增禁用的订阅，原文件保持不变。</p>',button('取消','dismiss')+button('应用兼容项','apply','primary'));return
 case 'apply':if(feeds.length===3)feeds.push(['演示订阅','本地文件',5,0,null,null,null,false]);dismiss();toast('预览已应用');break
 case 'update':state.refresh=true;dismiss();toast('订阅更新完成（示例）');break
 case 'company':dialog('公司网络范围',kv([['后缀','corp.example.test'],['网段','10.23.0.0/16'],['处理方式','VPN 已连接时优先，其余时间照常按规则分流。']]));return
 case 'vpnEdit':dialog('企业 VPN 配置',kv([['名称','办公网络'],['网关','vpn.example.test:4439'],['验证方式','手动输入动态口令'],['证书','系统信任库'],['企业 DNS','使用网关下发的地址']])+'<p>这里只显示演示配置，不填写或提交真实凭据。</p>');return
 case 'testRule':showPage('rules');$('#destination').value=value;if(value)match();else $('#destination').focus();return
 case 'match':match();return
 case 'rule':rules[i][4]=!rules[i][4];break
 case 'addRule':dialog('添加本地规则',kv([['条件','DOMAIN-SUFFIX'],['匹配值','example.org'],['出口','直连']])+'<p class="warn">与订阅中的同域规则冲突。本地规则优先。</p>',button('取消','dismiss')+button('添加示例规则','append','primary'));return
 case 'append':if(rules.length===10)rules.splice(7,0,[2,'DOMAIN-SUFFIX','example.org','直连',true]);state.scope=0;dismiss();break
 case 'detail':{
  const r=connections[i]
  dialog('连接详情',kv([['应用',r[0]],['目标',r[1]],['地址',r[2]+':'+r[3]],['命中',r[5]],['策略',r[6]],['实际出口',out(r)],['持续时间',r[8]],['收发',r[9]]]),button('关闭这条连接','closeConn','btn warn',i)+button('完成','dismiss','primary'));return
 }
 case 'closeConn':connections.splice(i,1);dismiss();break
 case 'pause':state.logPause=!state.logPause;break
 case 'diag':dialog('本机诊断',kv([['系统代理',state.system?'已启用':'未启用'],['TUN',state.tun?'已启用':'未启用'],['VPN',phases[state.vpn]],['内网 DNS',state.vpn==='connected'?'企业 DNS':'按规则解析']]),button('关闭','dismiss')+button('测试规则','rulesDialog','primary'));return
 case 'rulesDialog':dismiss();showPage('rules');return
 case 'export':dialog('脱敏预览','<p>导出时间、级别、组件和标准事件。地址、凭据和会话标识不会出现在导出内容中。</p><div class="rule"></div><code>11:42:32 VPN info connected</code>');return
 case 'backup':dialog('备份预览','<p>本地规则、内网范围、偏好设置和 VPN 名称。此演示不会写入文件。</p>');return
 case 'about':dialog('Lanvia（岚渡）',`<img src="${logo}" alt="Lanvia" width="84" style="margin:18px auto"><p>macOS 网络客户端 · 交互原型</p><p>当前仅展示示例数据，不会连接任何服务。</p>`);return
 case 'quit':closed=true;menu=false;state.tun=state.system=false;state.vpn='off';clearTimeout(timer);toast('演示已停止，可重新打开主窗口');break
 }
 render()
}
document.addEventListener('click',e=>{
 const item=e.target.closest('[data-act]')
 if(!$('#popover').contains(e.target)&&!e.target.closest('#menubtn')&&menu){menu=false;menuBar()}
 if(item&&$('#popover').contains(item)){menu=false;menuBar()}
 if(item&&!item.disabled)handle(item.dataset.act,item.dataset.value)
})
document.addEventListener('input',e=>{
 if(e.target.id!=='search')return
 const val=e.target.value.trim().toLowerCase()
 let count=0
 document.querySelectorAll('tbody tr').forEach(r=>{r.hidden=!r.textContent.toLowerCase().includes(val);if(!r.hidden)count++})
 if($('#empty'))$('#empty').hidden=count>0
})
document.addEventListener('change',e=>{
 if($('#popover').contains(e.target))menu=false
 if(e.target.id==='mode-choice')handle('seg','mode-'+e.target.value)
 if(e.target.id==='node-choice')handle('select',e.target.value)
 if(e.target.id==='strategy')handle('seg','auto-'+e.target.value)
})
$('#modal').addEventListener('cancel',e=>{e.preventDefault();handle('dismiss')})
document.addEventListener('keydown',e=>{
 if($('#modal').open){
  if(e.key==='Enter'&&!e.target.closest('button')&&activeModal==='otp')handle('verify')
  return
 }
 if(menu&&['ArrowDown','ArrowUp'].includes(e.key)){
  e.preventDefault()
  const items=[...document.querySelectorAll('#popover button,#popover select:not(:disabled)')]
  const current=items.indexOf(document.activeElement)
  items[(current<0?(e.key==='ArrowDown'?0:items.length-1):(current+items.length+(e.key==='ArrowDown'?1:-1))%items.length)].focus()
  return
 }
 if(e.key==='Escape'&&menu){menu=false;menuBar();$('#menubtn').focus()}
 if(e.key==='Enter'&&e.target.id==='destination')match()
 if((e.metaKey||e.ctrlKey)&&e.key==='f'&&$('#search')){e.preventDefault();$('#search').focus()}
})
matchMedia('(prefers-color-scheme:dark)').addEventListener('change',render)
render()
