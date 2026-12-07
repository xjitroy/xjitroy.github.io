"""Read-only public portfolio guard; never prints matched credential values."""
import pathlib,re,subprocess,sys,hashlib,base64
from html.parser import HTMLParser
ROOT=pathlib.Path(__file__).resolve().parent.parent
PATTERN=re.compile(rb'github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|sk-(?:proj-)?[A-Za-z0-9_-]{24,}|AIza[A-Za-z0-9_-]{35}')
class Guard(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.csp='';self.scripts=[];self.in_script=False;self.token_inputs=0
    def handle_starttag(self,tag,attrs):
        d=dict(attrs)
        if tag in {'form','iframe','object','embed','base'} or any(k.startswith('on') for k in d):raise ValueError('Unsafe admin markup')
        if tag=='meta' and d.get('http-equiv','').lower()=='content-security-policy':
            self.csp=d.get('content','')
        if tag=='script':
            if d or self.in_script:raise ValueError('Only the reviewed inline script is allowed')
            self.scripts.append('');self.in_script=True
        if tag=='input' and d.get('id')=='token':
            if d.get('type')!='password' or d.get('autocomplete')!='off' or d.get('value'):raise ValueError('Unsafe credential field')
            self.token_inputs+=1
        if tag=='a':
            from urllib.parse import urlsplit
            url=urlsplit(d.get('href',''))
            if url.scheme!='https' or url.hostname not in {'github.com','xjitroy.github.io','search.google.com','www.bing.com','www.instagram.com'} or url.username or url.password:raise ValueError('Unexpected admin link')
    def handle_data(self,data):
        if self.in_script:self.scripts[-1]+=data
    def handle_endtag(self,tag):
        if tag=='script':self.in_script=False
    def verify(self):
        if len(self.scripts)!=1 or self.token_inputs!=1:raise ValueError('Unexpected admin script or token field count')
        js=self.scripts[0]
        digest=base64.b64encode(hashlib.sha256(js.encode('utf-8')).digest()).decode()
        directives={v.strip().split()[0]:v.strip().split()[1:] for v in self.csp.split(';') if v.strip()}
        expected={'default-src':["'none'"],'script-src':["'sha256-"+digest+"'"],'script-src-attr':["'none'"],'connect-src':['https://api.github.com'],'form-action':["'none'"],'object-src':["'none'"],'base-uri':["'none'"],'worker-src':["'none'"],'frame-src':["'none'"]}
        if any(directives.get(k)!=v for k,v in expected.items()):raise ValueError('Unsafe or mismatched admin CSP')
        if re.search(r'\b(?:localStorage|sessionStorage|indexedDB)\b',js):raise ValueError('Persistent admin storage prohibited')
        for required in ('ROOT="/repos/xjitroy/portfolio-control"','Write blocked by repository policy','Read blocked by repository policy','sessionEpoch','600000','redirect:"error"','credentials:"omit"','visibilitychange'):
            if required not in js:raise ValueError('Required admin security control missing')
def run(*args):return subprocess.check_output(['git','-C',str(ROOT),*args])
def main():
    h=Guard();h.feed((ROOT/'admin/index.html').read_text())
    h.verify()
    # Scan distinct reachable Git blobs, never output matched content.
    seen=set();scanned=0;hits=0
    for line in run('rev-list','--objects','--all').splitlines():
        sha=line.split(b' ',1)[0].decode()
        if sha in seen:continue
        seen.add(sha)
        if run('cat-file','-t',sha).strip()!=b'blob':continue
        if int(run('cat-file','-s',sha))>8*1024*1024:continue
        data=run('cat-file','blob',sha)
        scanned+=1
        if PATTERN.search(data):hits+=1
    print(f'Reviewed token dashboard CSP and markup verified; {scanned} reachable Git blobs scanned (up to 8 MiB each); {hits} possible credential matches.')
    if hits:raise SystemExit('Review possible credential patterns privately; revoke any actual exposed token.')
if __name__=='__main__':main()
