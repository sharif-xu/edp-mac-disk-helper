"""Build an offline macOS installer using the tested application and helper."""
from pathlib import Path
import hashlib, html, json, os, plistlib, shutil, subprocess, zipfile

BASE=Path(__file__).resolve().parents[2]
OUT=BASE/'outputs'
BUILD=BASE/'work/installer-speed'
STAGE=BUILD/'payload'
SCRIPTS=BUILD/'scripts'
RES=BUILD/'resources'
DISK=BUILD/'disk'
APP='EDP 多格式读写助手.app'
VERSION='1.3.0'
IDENTIFIER='local.edp.ntfs.reader.complete'
HELPER='local.edp.ntfs.helper'
PKG=f'EDP-多格式读写助手-{VERSION}-完整安装包.pkg'
DMG=f'EDP-多格式读写助手-{VERSION}-完整安装包.dmg'
ZIP=f'EDP-多格式读写助手-{VERSION}-完整安装包.zip'
ARCHIVE=BASE/'work/releases-archive'

def run(*args):
    subprocess.run([str(a) for a in args],check=True)
def write(path,text,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(text,encoding='utf-8');path.chmod(mode)
def sha(path):return hashlib.file_digest(path.open('rb'),'sha256').hexdigest()

GUIDE=(BUILD/'guide.txt').read_text(encoding='utf-8')


def page(text,title='安装与使用说明'):
    paragraphs=[]
    for section in text.strip().split('\n\n'):
        rows=section.splitlines()
        if rows[0].startswith(tuple('一二三四五六七八九')):
            paragraphs.append('<h2>'+html.escape(rows[0])+'</h2>')
            rows=rows[1:]
        if rows:paragraphs.append('<p>'+'<br>'.join(html.escape(row) for row in rows)+'</p>')
    body='\n'.join(paragraphs).replace('https://support.apple.com/zh-cn/102445','<a href="https://support.apple.com/zh-cn/102445">Apple 官方操作说明</a>')
    return '''<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>EDP 多格式 '''+title+'''</title><style>
body{font:15px/1.75 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;color:#253047;background:#f3f5f8;margin:0}main{max-width:840px;margin:32px auto;background:white;padding:32px 40px;border-radius:16px;box-shadow:0 8px 40px #20334a0b}h1{font-size:28px;line-height:1.3;color:#152743}h2{font-size:19px;color:#185a9d;margin-top:24px;padding-top:14px;border-top:1px solid #e5eaf1}p{overflow-wrap:anywhere}a{color:#185a9d}.badge{font-size:12px;color:#496987}@media(max-width:600px){main{margin:0;padding:24px;border-radius:0}}@media print{body{background:white;font-size:10pt}main{box-shadow:none;margin:0;padding:0}h2{break-after:avoid}p{orphans:3;widows:3}}</style></head><body><main><div class="badge">国网江西电科院开发 · v'''+VERSION+''' · Apple 芯片 Mac</div><h1>'''+title+'''</h1>'''+body+'''</main></body></html>'''

ARCHIVE.mkdir(parents=True,exist_ok=True)
for legacy_pkg in sorted(OUT.glob('EDP-多格式读写助手-1.*-完整安装包.*')):
    if legacy_pkg.name != PKG and legacy_pkg.name != DMG and legacy_pkg.name != ZIP and legacy_pkg.suffix in ('.dmg','.pkg','.zip') and legacy_pkg.is_file():
        archive_target=ARCHIVE/legacy_pkg.name
        idx=2
        while archive_target.exists():
            archive_target=ARCHIVE/f'{legacy_pkg.stem}-{idx}{legacy_pkg.suffix}'
            idx+=1
        shutil.move(str(legacy_pkg),str(archive_target))

for directory in (STAGE,SCRIPTS,RES,DISK):
    if directory.exists():shutil.rmtree(directory)
    directory.mkdir(parents=True)

app=OUT/APP;r=app/'Contents/Resources';project=BASE/'work/ntfs-adapter'
if not app.exists():
    template=BASE/'work/installer-multifs/expanded/EDPNTFSComponent.pkg/Payload/Applications'/APP
    shutil.copytree(template,app,symlinks=True)
shutil.copy2(project/'EDPNTFSReader',app/'Contents/MacOS/EDPNTFSReader')
for name in ('edp-engine-server','adapter.py','backend.py','service.py','writer.py','transactions.py','import_zip.py','fat.py','libedp_fat.dylib','libedp_ntfs_writer.dylib','edp-device-watcher'):
    shutil.copy2(project/name,r/name)
for name in ('EngineServer.swift','BrowserApp.swift','AutoOpen.swift','DeviceWatcher.swift','PasswordStore.swift','edp_disk_helper.c','fat_bridge.c','build_fat.sh','ntfs_writer.c','build_ntfs.sh','edp_ntfs.h','edp_recover.c','fat.py','adapter.py','backend.py','service.py','writer.py','transactions.py','import_zip.py','pyproject.toml','uv.lock'):
    shutil.copy2(project/name,r/'Source'/name)
site=project/'.venv/lib/python3.12/site-packages'
for name in ('cheroot','wsgidav','defusedxml','jinja2','markupsafe','more_itertools','jaraco','json5','yaml','_yaml'):
    src=site/name
    if not src.is_dir(): raise RuntimeError(f'缺少运行依赖: {src}')
    shutil.copytree(src,r/'vendor'/name,dirs_exist_ok=True,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
for src in site.glob('*.dist-info'):
    shutil.copytree(src,r/'vendor'/src.name,dirs_exist_ok=True)
info_path=app/'Contents/Info.plist';info=plistlib.loads(info_path.read_bytes())
info.update(CFBundleShortVersionString=VERSION,CFBundleVersion='12',LSMinimumSystemVersion='26.6.2')
info['CFBundleURLTypes']=[{'CFBundleURLName':'EDP encrypted device insertion','CFBundleURLSchemes':['edp-storage'],'CFBundleTypeRole':'Viewer'}]
info_path.write_bytes(plistlib.dumps(info))
write(OUT/'安装与使用说明.txt',GUIDE)
write(OUT/'安装与使用说明.html',page(GUIDE))
write(r/'使用说明.txt',GUIDE)
run('codesign','--force','--deep','--sign','-',app)
run('codesign','--verify','--deep','--strict',app)
shutil.copytree(app,STAGE/'Applications'/APP,symlinks=True)
helper=STAGE/'Library/PrivilegedHelperTools'/HELPER;helper.parent.mkdir(parents=True)
helper.parent.chmod(0o1755)
shutil.copy2(project/'edp-disk-helper',helper);helper.chmod(0o750)
helper_hash=sha(helper)
core_source=Path('/usr/local/libexec/edpedisk-helper-v4-core')
if not core_source.is_file(): raise RuntimeError(f'缺少底层核心组件: {core_source}')
core=STAGE/'usr/local/libexec/edpedisk-helper-v4-core';core.parent.mkdir(parents=True,exist_ok=True)
shutil.copy2(core_source,core);core.chmod(0o755)
core_hash=sha(core)
expected_core_hash='d0ff29c56c1948a684658fb661a2e7264c1a4be867ff9a42cc7edc8a72f12e72'
if core_hash != expected_core_hash: raise RuntimeError('底层核心组件哈希与特权助手不匹配，停止打包。')
doc=STAGE/'Library/Application Support/EDPNTFSReader'
write(doc/'安装与使用说明.txt',GUIDE);write(doc/'安装与使用说明.html',page(GUIDE))
preinstall='''#!/bin/sh
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
edp_target=${3:-/}
if [ "$edp_target" != / ]; then
    echo '请安装到当前启动磁盘。' >&2; exit 1
fi
if /usr/bin/pgrep -x EDPNTFSReader >/dev/null 2>&1; then
    echo '请等待操作完成，退出 EDP 多格式读写助手（Command+Q）后重新安装。' >&2; exit 1
fi
for edp_path in /Library /Library/PrivilegedHelperTools '/Library/Application Support' '/Library/Application Support/EDPNTFSReader' /Applications '/Applications/EDP 多格式读写助手.app' '/Library/PrivilegedHelperTools/local.edp.ntfs.helper'; do
    if [ -L "$edp_path" ]; then
        echo "安装目标不能是替身或符号链接：$edp_path" >&2; exit 1
    fi
done
if [ -d /Library/PrivilegedHelperTools ]; then
    edp_owner=$(/usr/bin/stat -f %u /Library/PrivilegedHelperTools)
    edp_mode=$(/usr/bin/stat -f %Lp /Library/PrivilegedHelperTools)
    if [ "$edp_owner" != 0 ] || [ "$((0$edp_mode & 022))" != 0 ]; then
        echo '专用组件目录权限不符合系统要求，安装已停止。' >&2; exit 1
    fi
fi
exit 0
'''
postinstall='''#!/bin/sh
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
edp_helper=/Library/PrivilegedHelperTools/local.edp.ntfs.helper
edp_core=/usr/local/libexec/edpedisk-helper-v4-core
if [ -L "$edp_helper" ] || [ ! -f "$edp_helper" ]; then
    echo 'U 盘访问组件安装不完整。' >&2; exit 1
fi
if [ -L "$edp_core" ] || [ ! -f "$edp_core" ]; then
    echo '底层磁盘核心组件安装不完整。' >&2; exit 1
fi
edp_digest=$(/usr/bin/shasum -a 256 "$edp_helper" | /usr/bin/awk '{print $1}')
if [ "$edp_digest" != '@HELPER_HASH@' ]; then
    echo 'U 盘访问组件校验失败。' >&2; exit 1
fi
edp_core_digest=$(/usr/bin/shasum -a 256 "$edp_core" | /usr/bin/awk '{print $1}')
if [ "$edp_core_digest" != '@CORE_HASH@' ]; then
    echo '底层磁盘核心组件校验失败。' >&2; exit 1
fi
/usr/bin/codesign --verify --deep --strict '/Applications/EDP 多格式读写助手.app'
/usr/sbin/chown root:admin "$edp_helper"
/bin/chmod 4750 "$edp_helper"
/usr/sbin/chown root:wheel "$edp_core"
/bin/chmod 755 "$edp_core"
exit 0
'''.replace('@HELPER_HASH@',helper_hash).replace('@CORE_HASH@',core_hash)
write(SCRIPTS/'preinstall',preinstall,0o755)
write(SCRIPTS/'postinstall',postinstall,0o755)
for script in ('preinstall','postinstall'):run('/bin/sh','-n',SCRIPTS/script)
component=BUILD/'EDPNTFSComponent.pkg'
components=BUILD/'components.plist'
run('pkgbuild','--analyze','--root',STAGE,components)
component_info=plistlib.loads(components.read_bytes())
for entry in component_info:
    entry['BundleIsRelocatable']=False
    entry['BundleHasStrictIdentifier']=True
    entry['BundleOverwriteAction']='upgrade'
components.write_bytes(plistlib.dumps(component_info))
run('pkgbuild','--root',STAGE,'--component-plist',components,'--scripts',SCRIPTS,
    '--identifier',IDENTIFIER,'--version',VERSION,'--install-location','/',
    '--ownership','recommended',component)
write(RES/'welcome.html',page('''完整安装 EDP 多格式读写助手、专用 U 盘访问组件及内置运行环境。支持 NTFS、FAT12/16/32、exFAT；支持钥匙串记住密码、默认密码及插入加密 U 盘自动打开开关。
无需另行安装 Python、NTFS 驱动、原 EdpEDisk 应用或 Windows。

请在安装前完全退出正在运行的助手。安装和使用需要 Mac 管理员账户。
适用于 Apple 芯片 Mac，macOS 26.6.2 或更高版本；其他配置尚未验证。

本地构建版本，尚未进行 Apple Developer ID 签名和 Apple 公证。
安装后从“应用程序”打开“EDP 多格式读写助手”。''','欢迎安装'))
write(RES/'readme.html',page(GUIDE))
write(RES/'conclusion.html',page('''安装完成后，在“应用程序”中打开“EDP 多格式读写助手”。
插入 U 盘，选择分区，输入该分区密码，点击“连接 U 盘”。
出现“读写已就绪”后，点击“导入到 U 盘…”即可写入文件。

完整说明同时保存在：
/Library/Application Support/EDPNTFSReader/安装与使用说明.html''','安装完成'))
distribution=f'''<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>EDP 多格式读写助手 {VERSION}</title>
  <welcome file="welcome.html" mime-type="text/html"/>
  <readme file="readme.html" mime-type="text/html"/>
  <conclusion file="conclusion.html" mime-type="text/html"/>
  <options customize="never" require-scripts="true" hostArchitectures="arm64"/>
  <domains enable_localSystem="true" enable_currentUserHome="false" enable_anywhere="false"/>
  <volume-check><allowed-os-versions><os-version min="26.6.2"/></allowed-os-versions></volume-check>
  <choices-outline><line choice="complete"/></choices-outline>
  <choice id="complete" visible="false" title="EDP 多格式读写助手和访问组件"><pkg-ref id="{IDENTIFIER}"/></choice>
  <pkg-ref id="{IDENTIFIER}" version="{VERSION}" auth="Root" onConclusion="none">EDPNTFSComponent.pkg</pkg-ref>
</installer-gui-script>'''
write(BUILD/'Distribution.xml',distribution)
run('productbuild','--distribution',BUILD/'Distribution.xml','--package-path',BUILD,'--resources',RES,OUT/PKG)
shutil.copy2(OUT/PKG,DISK/PKG)
for name in ('安装与使用说明.html','安装与使用说明.txt'):shutil.copy2(OUT/name,DISK/name)
os.symlink('/Applications',DISK/'打开应用程序')
write(DISK/'SHA256校验.txt',sha(OUT/PKG)+'  '+PKG+'\n')
run('hdiutil','create','-ov','-format','UDZO','-volname',f'EDP 多格式读写助手 {VERSION}','-srcfolder',DISK,OUT/DMG)
zip_files=(PKG,'安装与使用说明.html','安装与使用说明.txt')
checksums=''.join(sha(OUT/n)+'  '+n+'\n' for n in zip_files)
with zipfile.ZipFile(OUT/ZIP,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
    prefix=f'EDP 多格式读写助手 {VERSION}/'
    for name in zip_files:archive.write(OUT/name,prefix+name)
    archive.writestr(prefix+'SHA256校验.txt',checksums)
write(OUT/'多格式完整安装包-SHA256.txt',''.join(sha(OUT/n)+'  '+n+'\n' for n in (ZIP,PKG,DMG,'安装与使用说明.html','安装与使用说明.txt')))
write(BUILD/'build-manifest.json',json.dumps({'version':VERSION,'helper_sha256':helper_hash,'core_sha256':core_hash,
      'package':PKG,'disk_image':DMG,'zip':ZIP,'application_signed_adhoc':True,'apple_notarized':False},indent=2))
for tmp_dir in (STAGE,SCRIPTS,RES,DISK):
    if tmp_dir.exists():shutil.rmtree(tmp_dir,ignore_errors=True)
for tmp_file in (BUILD/'EDPNTFSComponent.pkg',BUILD/'Distribution.xml',BUILD/'build-manifest.json',BUILD/'components.plist'):
    tmp_file.unlink(missing_ok=True)
print('Complete installer created:',OUT/ZIP,flush=True)
