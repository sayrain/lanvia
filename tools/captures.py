"""Copy only the named, synthetic native QA captures into the offline guide."""
from brand import ROOT, BRAND
import json
from pathlib import Path
import shutil
import struct
import subprocess

gallery=ROOT/'docs/gallery'
frames=gallery/'frames'
qa=ROOT/'.build/qa'
subprocess.run(['python3','tests/typography.py','--captures'],check=True,cwd=ROOT)
frames.mkdir(exist_ok=True,parents=True)
pages={'overview':'总览','proxy':'代理与策略','subscriptions':'订阅','vpn':'企业 VPN',
       'rules':'分流规则','connections':'网络连接','stats':'流量统计','logs':'日志诊断','settings':'设置'}
forms={'profile':'企业 VPN 配置','company':'公司网络范围','feed':'添加订阅','subscription':'管理订阅',
       'rule':'本地规则','routing':'导入规则','match':'匹配测试','diagnostics':'网络诊断',
       'backup':'备份设置','restore':'恢复配置','subscriptionExport':'导出订阅','shortcuts':'键盘快捷键','help':'使用帮助与反馈'}
auth={'login':'登录','otp':'输入动态口令','otp-input':'正在输入','otp-retry':'口令重试','zoom90-otp':'输入中 · 90%','zoom80-otp':'输入中 · 80%','panel':'菜单栏下拉菜单'}
extra={'connected':'隧道已连接','vpn-connected':'授权范围','traffic':'实时速率','active-flow':'活动连接',
       'active-stats':'流量统计','zoom80':'缩放至 80%','zoom90':'缩放至 90%','zoom110':'放大至 110%',
       'zoom125':'放大至 125%','zoom150':'放大至 150%','zoom90-sheet':'配置窗口 · 90%','zoom125-login':'登录窗口 · 125%'}
entries=[]
names=set()
def add(section, labels, light='', dark=None):
    for key,title in labels.items():
        stems=[light+key]
        if dark is not None: stems.append(dark+key)
        dims=set()
        for stem in stems:
            name=stem+'.png'
            assert name not in names
            names.add(name)
            file=qa/name
            if file.is_symlink() or not file.is_file():
                raise ValueError('缺少本机测试截图 '+name)
            with file.open('rb') as f: head=f.read(24)
            assert head.startswith(b'\x89PNG\r\n\x1a\n')
            dims.add(struct.unpack('>II',head[16:24]))
            shutil.copyfile(file,frames/name)
        assert len(dims)==1
        entries.append(dict(section=section,title=title,files=stems,size=list(dims.pop())))
add('认证与快捷操作',auth,'','dark-')
add('主窗口',pages,'full-','dark-')
add('紧凑窗口',pages,'small-','compact-')
add('表单',forms,'form-','form-dark-')
add('连接与缩放',extra)
assert names=={p.name for p in frames.glob('*.png')}
(gallery/'catalog.js').write_text('const catalog = '+json.dumps(dict(version=BRAND['version'],items=entries),ensure_ascii=False,indent=2)+'\n')
print('已收录本机原生测试截图',len(names))
