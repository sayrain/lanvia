"""Manual, offline regeneration of the two bundled CN matching sets.
Arguments: a pinned data-only archive, the pinned IPv4/IPv6 list and its license.
No downloading, scripts, or code from the source projects are executed.
"""
from pathlib import Path
import hashlib
import ipaddress
import json
import re
import sys
import tarfile

dest=Path(__file__).resolve().parents[1]/'internal/policy/region'
dest.mkdir(exist_ok=True)
domainRev='a66d7331c93a0268eb9517b57ca288d1e05f9722'
prefixRev='7d63891590b4c2547c00cdaacc9870c8f2f42599'
licenseRev='74030c39ae554571790a62302d8e706cb2843d55'
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
archive,prefixes,licenseFile=map(Path,sys.argv[1:])
if sha(archive)!='40ecbabf903b271a9c79eacdcd7573c4cee30c2804beb93268c16430ee549a51' or sha(prefixes)!='820822c56e273e27c5814f4e309aaa84ed6dc4a60e94831612ba536ec8d1b42d' or sha(licenseFile)!='8f4d03a581484143945a9fac471c3b669d5aada68361fd1f25886c3ddbdd786a':
    raise ValueError('输入文件与手工审查版本不符')
files={}
with tarfile.open(archive) as t:
    for item in t:
        if not item.isfile() or item.size>10*1024*1024:continue
        name=item.name.split('/',1)[1]
        if name=='LICENSE' or name.startswith('data/'):
            files[name]=t.extractfile(item).read().decode()
def expand(filename,chain=()):
    assert filename not in chain and len(chain)<32
    for line in files['data/'+filename].splitlines():
        words=line.partition('#')[0].lower().split()
        if not words: continue
        item,*parts=words
        attrs={a[1:] for a in parts if a.startswith('@')}
        if item.startswith('include:'):
            for sub,tags in expand(item[8:],chain+(filename,)):
                if all(a[1:] not in tags if a.startswith('-') else a in tags for a in attrs):
                    yield sub,tags
        else: yield item,attrs
domains=set()
discarded=0
for entry,attrs in expand('cn'):
    if '!cn' in attrs or entry.startswith(('keyword:','regexp:')):
        discarded+=1
        continue
    exact=entry.startswith('full:')
    value=entry.removeprefix('domain:').removeprefix('full:')
    if not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)*',value) or not any(c.isalpha() for c in value):
        discarded+=1
        continue
    domains.add(('=' if exact else '')+value)
cidrs=set()
for line in prefixes.read_text().splitlines():
    net=ipaddress.ip_network(line)
    if not net.is_global or net.prefixlen<(8 if net.version==4 else 16): raise ValueError(line)
    cidrs.add(str(net))
def save(filename,rows):
    dest.joinpath(filename).write_text('\n'.join(sorted(rows))+'\n')
save('cn-domains.txt',domains)
save('cn-prefixes.txt',cidrs)
dest.joinpath('LICENSE-domains').write_text(files['LICENSE'])
dest.joinpath('LICENSE-prefixes').write_bytes(licenseFile.read_bytes())
records=[
    {'name':'v2fly/domain-list-community','version':domainRev,'license':'MIT','date':'2026-12-17','processed':'2026-12-18','source':'https://codeload.github.com/v2fly/domain-list-community/tar.gz/'+domainRev,'sha256':sha(archive),'output':'cn-domains.txt','entries':len(domains),'skipped':discarded,'transformation':'Flatten cn. Evaluate include attributes. Keep ASCII suffixes and exact names. Exclude !cn, regex, keywords, and duplicates.'},
    {'name':'gaoyifan/china-operator-ip','version':prefixRev,'license':'MIT','licenseUrl':'https://raw.githubusercontent.com/gaoyifan/china-operator-ip/'+licenseRev+'/LICENSE','date':'2026-12-17','processed':'2026-12-18','source':'https://raw.githubusercontent.com/gaoyifan/china-operator-ip/'+prefixRev+'/china46.txt','sha256':sha(prefixes),'output':'cn-prefixes.txt','entries':len(cidrs),'transformation':'Validate IPv4 and IPv6, remove duplicates and sort.'}]
for r in records: r['outputSha256']=sha(dest/r['output'])
dest.joinpath('sources.json').write_text(json.dumps(records,indent=2)+'\n')
print('CN',len(domains),'domains,',len(cidrs),'prefixes,',discarded,'entries excluded')
