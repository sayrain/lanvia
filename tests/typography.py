"""Check native text tokens and optional paired captures from the QA target."""
from pathlib import Path
import re
import struct
import sys

root=Path(__file__).resolve().parents[1]
theme=(root/'mac/Theme.swift').read_text()
pairs=re.findall(r'static let (\w+)=pair\(0x([0-9a-f]{6}),0x([0-9a-f]{6})\)',theme)

def rgb(code):
    return [int(code[i:i+2],16)/255 for i in (0,2,4)]

def luminance(color):
    return sum(q*(v/12.92 if v<=0.04045 else ((v+0.055)/1.055)**2.4)
               for v,q in zip(color,[0.2126,0.7152,0.0722]))

def contrast(a,b):
    low,high=sorted([luminance(a),luminance(b)])
    return (high+0.05)/(low+0.05)

# Decorative separators, placeholder text and OS-drawn controls are separate
# from these explicit foreground/background pairs.
sample=[]
for i in (1,2):
    colors={row[0]:rgb(row[i]) for row in pairs}
    for fg in ('primary','soft','blue','teal','amber','bad'):
        for bg in ('side','page','subtle','active'):
            for tint in (0,0.10):
                text=colors[fg]
                surface=[a*tint+b*(1-tint) for a,b in zip(text,colors[bg])]
                ratio=contrast(text,surface)
                assert ratio>=4.5,(fg,bg,ratio)
                sample.append(ratio)
print(f'{len(sample)} 组浅深色前景与背景组合，最低对比度 {min(sample):.2f}∶1')

if '--captures' in sys.argv:
    folder=root/'.build/qa'
    def size(path):
        data=path.read_bytes()
        assert data.startswith(b'\x89PNG\r\n\x1a\n')
        return struct.unpack('>II',data[16:24])
    count=0
    def pair(light,dark):
        global count
        a=folder/(light+'.png')
        b=folder/(dark+'.png')
        assert size(a)==size(b) and a.read_bytes()!=b.read_bytes(),(light,dark,size(a),size(b))
        count+=1
    for name in ('overview','proxy','subscriptions','vpn','rules','connections','stats','logs','settings'):
        pair('full-'+name,'dark-'+name)
        pair('small-'+name,'compact-'+name)
    for name in ('profile','company','lan','feed','subscription','certificates','conflicts','rule','routing',
                 'match','diagnostics','backup','restore','subscriptionExport','shortcuts','help','tunSetup'):
        pair('form-'+name,'form-dark-'+name)
    pair('popover-light','popover-dark')
    for name in ('panel','login','otp','otp-input','otp-retry','zoom90-otp','zoom80-otp'):
        pair(name,'dark-'+name)
    print(f'原生界面浅深色同尺寸对照 {count} 组，均由临时 QA 包渲染')
