"""Notify IndexNow only for changed public portfolio pages after Pages deploys."""
import json, os, pathlib, re, subprocess, time, urllib.request, urllib.error
import xml.etree.ElementTree as ET
BASE='https://xjitroy.github.io/'
KEY='b3d7c94a96e3419a85f2e7d0c6128fa4'
ROOT=pathlib.Path(__file__).resolve().parent.parent
def public_page(path):
    return path=='index.html' or path in {'about/index.html','bn/about/index.html','hi/about/index.html'} or bool(re.fullmatch(r'projects/[a-z0-9-]+/index\.html',path))
def url_for(path):
    return BASE+path[:-len('index.html')]
def request(url):
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'XJITROY-IndexNow/1.0'}),timeout=20) as r:
        return r.read()
def live(path):
    local=ROOT/path
    try:
        data=request(url_for(path))
        return local.is_file() and data==local.read_bytes()
    except urllib.error.HTTPError as e:
        return e.code in (404,410) and not local.exists()
    except (OSError,TimeoutError):return False
def main():
    if os.environ.get('GITHUB_REPOSITORY')!='xjitroy/xjitroy.github.io':raise SystemExit('Wrong repository')
    before=os.environ.get('BEFORE','')
    if os.environ.get('GITHUB_EVENT_NAME')=='workflow_dispatch' or not re.fullmatch(r'[0-9a-f]{40}',before) or before=='0'*40:
        paths=['index.html','about/index.html','bn/about/index.html','hi/about/index.html']+[str(p.relative_to(ROOT)) for p in (ROOT/'projects').glob('*/index.html')]
    else:
        result=subprocess.run(['git','diff','--name-only',before,'HEAD'],cwd=ROOT,capture_output=True,text=True,check=True)
        paths=result.stdout.splitlines()
        if '.github/workflows/indexnow.yml' in paths or 'scripts/indexnow.py' in paths:
            paths=['index.html','about/index.html','bn/about/index.html','hi/about/index.html']+[str(p.relative_to(ROOT)) for p in (ROOT/'projects').glob('*/index.html')]
    paths=sorted({p for p in paths if public_page(p)})
    if not paths:print('No public HTML changes');return
    # Only URLs present in the public sitemap or removed previously published pages.
    sitemap=ET.parse(ROOT/'sitemap.xml')
    allowed={e.text for e in sitemap.iter('{http://www.sitemaps.org/schemas/sitemap/0.9}loc')}
    paths=[p for p in paths if url_for(p) in allowed or not (ROOT/p).exists()]
    if not paths:return
    for i in range(16):
        try:
            if request(BASE+KEY+'.txt').decode().strip()==KEY and all(live(p) for p in paths):break
        except (OSError,TimeoutError):pass
        if i==15:raise SystemExit('Public deployment not verified; use manual dispatch after deployment')
        time.sleep(20)
    payload={'host':'xjitroy.github.io','key':KEY,'keyLocation':BASE+KEY+'.txt','urlList':[url_for(p) for p in paths]}
    req=urllib.request.Request('https://api.indexnow.org/indexnow',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json; charset=utf-8'},method='POST')
    with urllib.request.urlopen(req,timeout=30) as r:
        if r.status not in (200,202):raise SystemExit('Unexpected status '+str(r.status))
        print('IndexNow accepted '+str(len(paths))+' URLs; HTTP '+str(r.status)+'. Indexing is not guaranteed.')
if __name__=='__main__':main()
