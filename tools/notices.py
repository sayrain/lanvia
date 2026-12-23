"""Collect third-party notices for packages actually compiled for Darwin."""
from brand import BRAND, ROOT
import hashlib
import json
from pathlib import Path
import subprocess

SPDX = {
    'github.com/andybalholm/brotli':'MIT',
    'github.com/boombuler/barcode':'MIT',
    'github.com/gofrs/uuid/v5':'MIT',
    'github.com/klauspost/compress':'BSD-3-Clause',
    'github.com/metacubex/mipstack':'MPL-2.0',
    'github.com/pquerna/otp':'Apache-2.0',
    'github.com/refraction-networking/utls':'BSD-3-Clause',
    'github.com/sagernet/sing':'GPL-3.0-or-later',
    'github.com/sagernet/sing-shadowsocks':'GPL-3.0-or-later',
    'github.com/sagernet/sing-vmess':'GPL-3.0-or-later',
    'go.yaml.in/yaml/v3':'Apache-2.0 AND MIT',
    'golang.org/x/crypto':'BSD-3-Clause',
    'golang.org/x/net':'BSD-3-Clause',
    'golang.org/x/sys':'BSD-3-Clause',
    'golang.org/x/text':'BSD-3-Clause',
    'golang.zx2c4.com/wireguard':'MIT',
    'golang.zx2c4.com/wintun':'MIT',
}
def get(*args):
    return subprocess.check_output(args,cwd=ROOT,text=True).strip()

def compiled():
    fmt = '{{if and .Module (not .Module.Main)}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}|{{.Dir}}{{end}}'
    info={}
    for line in get('go','list','-deps','-mod=readonly','-f',fmt,'./cmd/...').splitlines():
        if not line: continue
        mod,version,base,folder = line.split('|')
        folders = info.setdefault((mod,version,base),set())
        here = Path(folder)
        while True:
            folders.add(here)
            if here == Path(base): break
            assert Path(base) in here.parents
            here = here.parent
    return info

def generate(out):
    out.mkdir(exist_ok=True,parents=True)
    goroot=Path(get('go','env','GOROOT'))
    modcache=Path(get('go','env','GOMODCACHE'))
    sums={tuple(line.split()[:2]):line.split()[2] for line in (ROOT/'go.sum').read_text().splitlines()}
    root={'type':'application','name':BRAND['product'],'version':BRAND['version'],'bom-ref':'lanvia','licenses':[{'license':{'id':'GPL-3.0-only'}}]}
    go=get('go','env','GOVERSION')
    comps=[{'type':'library','name':'Go runtime and standard library','version':go,'bom-ref':'golang','licenses':[{'license':{'id':'BSD-3-Clause'}}]}]
    notice=['Lanvia（岚渡） · '+BRAND['version']+' · 第三方声明','以下组件以各自许可提供。2026-12-18 以未修改源码链接，原始版权与条款如下。完整依赖源码与所用版本的构建材料随本地交付。','Go runtime & standard library '+go+' · https://go.dev/','\n'+(goroot/'LICENSE').read_text()]
    modules = compiled()
    for (mod,ver,base),folders in sorted(modules.items()):
        kind=SPDX[mod]
        url='https://proxy.golang.org/'+mod+'/@v/'+ver+'.zip'
        zipfile=modcache/'cache/download'/mod/'@v'/(ver+'.zip')
        ref='pkg:golang/'+mod+'@'+ver
        rec={'type':'library','name':mod,'version':ver,'purl':ref,'bom-ref':ref,
             'hashes':[{'alg':'SHA-256','content':hashlib.sha256(zipfile.read_bytes()).hexdigest()}],
             'properties':[{'name':'go:sum','value':sums[(mod,ver)]}],
             'licenses':[{'expression':kind}],
             'externalReferences':[{'type':'distribution','url':url}]}
        comps.append(rec)
        notice.append('\n'+mod+' '+ver+' · '+kind+'\n'+url+'\n'+sums[mod,ver])
        files = [f for folder in sorted(folders) for f in sorted(folder.iterdir())
                 if f.is_file() and f.name.lower().startswith(('copyright','license','licence','notice','copying','patents')) and f.suffix not in ('.go','.c','.s')]
        if not files: raise RuntimeError('缺少许可 '+mod)
        for f in files:
            notice += [str(f.relative_to(base)), f.read_text()]
    fonts=ROOT/'assets/Fonts'
    font=json.loads((fonts/'source.json').read_text())
    comps.append({'type':'file','name':font['name'],'version':font['version'],'bom-ref':'google-sans',
        'licenses':[{'license':{'id':font['license']}}],
        'hashes':[{'alg':'SHA-256','content':font['sha256']['GoogleSans.ttf']}],
        'externalReferences':[{'type':'distribution','url':font['distribution']}]})
    notice.extend([font['name']+' '+font['version']+' · '+font['license'],font['origin'],font['change'],(fonts/'OFL.txt').read_text()])
    region=ROOT/'internal/policy/region'
    for rules,tag in zip(json.loads((region/'sources.json').read_text()),['domains','prefixes'],strict=True):
        content=(region/rules['output']).read_bytes()
        assert hashlib.sha256(content).hexdigest()==rules['outputSha256']
        comps.append({'type':'data','name':rules['name'],'version':rules['version'],'bom-ref':'cn-'+tag,
            'licenses':[{'license':{'id':rules['license']}}],'hashes':[{'alg':'SHA-256','content':rules['outputSha256']}],
            'externalReferences':[{'type':'distribution','url':rules['source']}]})
        notice.extend([rules['name']+' '+rules['version']+' · '+rules['processed'],rules['source'],rules['transformation'],(region/('LICENSE-'+tag)).read_text()])
    country=ROOT/'internal/engine/country'
    db=json.loads((country/'source.json').read_text())
    assert hashlib.sha256((country/'ranges.bin').read_bytes()).hexdigest()==db['outputSha256']
    comps.append({'type':'data','name':db['name'],'version':db['version'],'bom-ref':'diagnostic-countries',
        'licenses':[{'license':{'id':db['license']}}],'hashes':[{'alg':'SHA-256','content':db['outputSha256']}],
        'externalReferences':[{'type':'distribution','url':db['source']}]})
    notice.extend([db['name']+' '+db['version'],db['attribution'],db['source'],
                   db['license']+' · '+db['licenseUrl'],db['transformation']])
    meta={'component':root,'properties':[{'name':'build:swift','value':get('xcrun','swiftc','--version').splitlines()[0]},
                                        {'name':'build:macos_sdk','value':get('xcrun','--sdk','macosx','--show-sdk-version')}]}
    bom={'bomFormat':'CycloneDX','specVersion':'1.6','version':1,'metadata':meta,'components':comps}
    (out/'SBOM.cdx.json').write_text(json.dumps(bom,ensure_ascii=False,indent=2)+'\n')
    (out/'ThirdPartyNotices.txt').write_text('\n'.join(notice)+'\n')
    print('依赖声明 · '+str(len(modules))+' 个运行时 Go 模块、标准库、Google Sans 及三份离线数据')
if __name__=='__main__': generate(ROOT/'docs')
