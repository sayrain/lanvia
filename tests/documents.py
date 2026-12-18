"""Offline document links, project version and screenshot integrity."""
from pathlib import Path
import json
import re
from urllib.parse import unquote

root=Path(__file__).resolve().parents[1]
version=json.loads((root/'brand.json').read_text())['version']
assert version in (root/'README.md').read_text()
assert version in (root/'CHANGELOG.md').read_text()
gallery=root/'docs/gallery'
index=json.loads((gallery/'catalog.js').read_text().removeprefix('const catalog = '))
assert version==index['version']
expected={name+'.png' for item in index['items'] for name in item['files']}
assert expected=={p.name for p in (gallery/'frames').iterdir() if p.name!='.DS_Store'}
links=0
for page in [*root.glob('*.md'),*(root/'docs').rglob('*.md'),root/'design/README.md']:
    for name in re.findall(r'\]\(([^)\s]+)\)',page.read_text()):
        if name.startswith(('https://','#')): continue
        f=(page.parent/unquote(name.split('#')[0])).resolve()
        assert root in f.parents and f.exists(),(page.name,name)
        links+=1
print(f'离线文档路径 {links} 条，原生界面图 {len(expected)} 张，版本 {version}')
