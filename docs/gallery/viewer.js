'use strict'
const byID=id=>document.getElementById(id)
const {items,version}=catalog
const choices=byID('scene')
let mode='both'
let selected=Math.max(0,items.findIndex(x=>x.files.includes(location.hash.slice(1))))
const sections=new Map()
for(const [index,{section,title}] of items.entries()){
  if(!sections.has(section)){
    const group=document.createElement('optgroup')
    group.label=section
    choices.append(group)
    sections.set(section,group)
  }
  sections.get(section).append(new Option(title,index))
}
byID('version').textContent=version
function show(){
  const current=items[selected]
  choices.value=String(selected)
  const pair=current.files.length===2
  const display=pair?mode:'light'
  for(const key of ['light','dark','both']){
    byID(key).disabled=!pair&&key!=='light'
    byID(key).setAttribute('aria-pressed',String(key===display))
  }
  const figures=byID('figures')
  figures.replaceChildren()
  for(const [i,stem] of current.files.entries()){
    if(display!=='both'&&display!==['light','dark'][i])continue
    const figure=document.createElement('figure')
    const caption=document.createElement('figcaption')
    caption.textContent=pair?['浅色','深色'][i]:'本机测试'
    const link=document.createElement('a')
    link.href='frames/'+stem+'.png'
    link.target='_blank'
    link.rel='noopener'
    const image=new Image()
    image.alt=current.title+' · '+caption.textContent
    image.src=link.href
    link.append(image)
    figure.append(link,caption)
    figures.append(figure)
  }
  byID('title').textContent=current.section+' / '+current.title
  byID('metadata').textContent=current.size.join(' × ')+' px　·　'+(selected+1)+' / '+items.length
  figures.scrollTo(0,0)
}
function move(n){
  selected=(selected+n+items.length)%items.length
  show()
}
choices.addEventListener('change',()=>{selected=Number(choices.value);show()})
byID('back').onclick=()=>move(-1)
byID('next').onclick=()=>move(1)
for(const choice of ['light','dark','both']){
  byID(choice).onclick=()=>{mode=choice;show()}
}
byID('actual').onclick=()=>{
  const actual=byID('figures').classList.toggle('original')
  byID('actual').setAttribute('aria-pressed',String(actual))
  byID('actual').textContent=actual?'适应页面':'原图大小'
}
document.addEventListener('keydown',e=>{
  if(e.target===choices||e.ctrlKey||e.altKey||e.metaKey||e.shiftKey)return
  if(e.key==='ArrowLeft'||e.key==='ArrowRight'){
    e.preventDefault()
    move(e.key==='ArrowLeft'?-1:1)
  }
})
show()
