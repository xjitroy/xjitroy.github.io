"""Read-only public portfolio guard; never prints matched credential values."""
import pathlib,re,subprocess,sys
from html.parser import HTMLParser
ROOT=pathlib.Path(__file__).resolve().parent.parent
PATTERN=re.compile(rb'github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|sk-(?:proj-)?[A-Za-z0-9_-]{24,}|AIza[A-Za-z0-9_-]{35}')
class Guard(HTMLParser):
    def __init__(self):super().__init__();self.csp=''
    def handle_starttag(self,tag,attrs):
        d=dict(attrs)
        if tag in {'script','form','input','textarea','iframe','object','embed'} or any(k.startswith('on') for k in d):raise ValueError('Active admin content prohibited')
        if tag=='meta' and d.get('http-equiv','').lower()=='content-security-policy':self.csp=d.get('content','')
        if tag=='a' and not d.get('href','').startswith(('https://github.com/','https://xjitroy.github.io/')):raise ValueError('Unexpected admin link')
def run(*args):return subprocess.check_output(['git','-C',str(ROOT),*args])
def main():
    h=Guard();h.feed((ROOT/'admin/index.html').read_text())
    for directive in ("script-src 'none'","connect-src 'none'","form-action 'none'"):
        if directive not in h.csp:raise ValueError('Missing restricted CSP')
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
    print(f'Credential-free admin portal verified; {scanned} reachable Git blobs scanned (up to 8 MiB each); {hits} possible credential matches.')
    if hits:raise SystemExit('Review possible credential patterns privately; revoke any actual exposed token.')
if __name__=='__main__':main()
