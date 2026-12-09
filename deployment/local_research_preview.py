"""Local-only, single-owned-target research preview. Run with --self-test first."""
import sys
from datetime import datetime, timezone
from typing import Literal

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

TARGET = 'https://vulnhunter-ai.onrender.com/'
BACKEND = 'http://127.0.0.1:8001'
HEADERS = ('content-security-policy', 'strict-transport-security', 'x-content-type-options')
app = FastAPI(title='VulnHunter local research preview', docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1', 'localhost'])

class Login(BaseModel):
    model_config = ConfigDict(extra='forbid')
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)

class Target(BaseModel):
    model_config = ConfigDict(extra='forbid')
    url: Literal['https://vulnhunter-ai.onrender.com/', 'https://vulnhunter-ai.onrender.com']


def collect_evidence(client):
    # Never use user-controlled URLs, redirects, cookies, or credentials.
    with client.stream('GET', TARGET, headers={'User-Agent': 'VulnHunter-Local-Research-Preview/1.0'}) as response:
        if response.status_code != 200:
            raise HTTPException(502, f'Owned target returned HTTP {response.status_code}; evidence not analyzed.')
        values = {}
        for name in HEADERS:
            items = response.headers.get_list(name)
            if len(items) > 1:
                raise HTTPException(422, f'Multiple {name} headers; manual evidence review required.')
            if items:
                value = items[0]
                if len(value) > 4096 or '\r' in value or '\n' in value:
                    raise HTTPException(422, 'Header evidence exceeds supported input limits.')
                values[name] = value
        return {'url': TARGET, 'method': 'GET', 'http_status': response.status_code,
                'collected_at_utc': datetime.now(timezone.utc).isoformat(),
                'scope': 'Single owned HTTPS response; three selected headers only',
                'scheme': 'https', 'headers': values, 'complete': True}


def local_client():
    return httpx.Client(base_url=BACKEND, trust_env=False, follow_redirects=False, timeout=120)


def target_client():
    return httpx.Client(trust_env=False, follow_redirects=False, verify=True,
                        timeout=httpx.Timeout(75.0, connect=10.0))


def check_origin(origin):
    if origin is not None and origin not in ('http://127.0.0.1:8002', 'http://localhost:8002'):
        raise HTTPException(403, 'Cross-origin request rejected.')


@app.post('/preview/login')
def login(data: Login, origin: str | None = Header(None)):
    check_origin(origin)
    try:
        with local_client() as client:
            response = client.post('/api/auth/login', json=data.model_dump())
            if response.status_code != 200:
                raise HTTPException(401, 'Local VulnHunter login failed.')
            token = response.json().get('access_token')
            if not isinstance(token, str) or not token:
                raise HTTPException(502, 'Local backend did not return an access token.')
            return {'access_token': token}
    except (httpx.HTTPError, ValueError):
        raise HTTPException(502, 'Local backend unavailable or invalid response.') from None


@app.post('/preview/analyze')
def analyze(data: Target, authorization: str | None = Header(None), origin: str | None = Header(None)):
    check_origin(origin)
    if not authorization or not authorization.startswith('Bearer ') or len(authorization) > 8192:
        raise HTTPException(401, 'Local login required.')
    auth = {'Authorization': authorization}
    try:
        with local_client() as client:
            if client.get('/api/auth/me', headers=auth).status_code != 200:
                raise HTTPException(401, 'Local session invalid.')
            with target_client() as collector:
                evidence = collect_evidence(collector)
            payload = {key: evidence[key] for key in ('scheme', 'headers', 'complete')}
            result = client.post('/api/agent/analyze', headers=auth, json=payload)
            if result.status_code == 429:
                raise HTTPException(429, 'Existing agent rate limit reached.', headers={'Retry-After': result.headers.get('Retry-After', '60')})
            if result.status_code != 200:
                raise HTTPException(502, f'Local agent returned HTTP {result.status_code}.')
            return {'evidence': evidence, 'analysis': result.json(), 'report_status': 'DRAFT_NOT_SUBMITTED',
                    'exploitability': 'NOT_ESTABLISHED'}
    except (httpx.HTTPError, ValueError):
        raise HTTPException(502, 'Evidence collection or local analysis failed; no result fabricated.') from None


PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>VulnHunter AI | Local Research Preview</title><style>
*{box-sizing:border-box}body{margin:0;background:#f5f7ff;color:#172554;font:16px system-ui,sans-serif}main{max-width:900px;margin:36px auto;padding:16px}section{background:white;border:1px solid #dbe0ee;border-radius:16px;padding:22px;margin:16px 0}h1{font-size:32px}h2{font-size:20px}label{display:block;margin:12px 0 5px}input,textarea,select{width:100%;padding:12px;border:1px solid #b6c1d8;border-radius:8px;font:inherit}button{background:#4338ca;color:white;border:0;border-radius:8px;padding:12px 18px;margin-top:14px;font:inherit;cursor:pointer}button:disabled{opacity:.45;cursor:default}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#edf1fb;padding:14px;border-radius:8px}small{color:#475569}#status{font-weight:600}a{color:#4338ca}</style></head><body><main><h1>VulnHunter AI — Local Research Preview</h1><p>Collect three HTTP security headers from your own deployed website and analyze them using your existing local AI agent. No active exploitation, arbitrary targets, or automatic submission.</p>
<section><h2>1. Local account</h2><form id="login"><label for="email">Local VulnHunter email</label><input id="email" type="email" required autocomplete="username"><label for="password">Local VulnHunter password</label><input id="password" type="password" required autocomplete="current-password"><button>Sign in locally</button></form></section>
<section><h2>2. Owned target</h2><form id="research"><label for="url">Approved HTTPS URL</label><input id="url" type="url" value="https://vulnhunter-ai.onrender.com/" readonly><button id="run" disabled>Collect evidence &amp; analyze</button></form><p id="status" role="status" aria-live="polite">Sign in to begin.</p><pre id="result" hidden></pre></section>
<section><h2>3. Manual review &amp; draft report</h2><label for="decision">Researcher decision</label><select id="decision"><option value="NEEDS_FURTHER_REVIEW">Needs further review</option><option value="OBSERVATIONS_REVIEWED">Header observations reviewed</option><option value="REJECTED">Reject observations</option></select><label for="notes">Manual review notes (no credentials)</label><textarea id="notes" rows="4" maxlength="4000"></textarea><button id="export" disabled>Export JSON research draft</button><p><small>Review is local and temporary. A missing or empty header is not proof of an exploitable vulnerability. The draft is not submitted anywhere.</small></p></section></main><script>
let token=null, latest=null;const $=id=>document.getElementById(id);async function call(path,data,auth){const headers={'Content-Type':'application/json'};if(auth)headers.Authorization='Bearer '+token;const r=await fetch(path,{method:'POST',headers,body:JSON.stringify(data)});let j;try{j=await r.json()}catch{throw new Error('Invalid local response')}if(!r.ok)throw new Error(typeof j.detail==='string'?j.detail:'Request failed: '+r.status);return j;}
$('login').addEventListener('submit',async e=>{e.preventDefault();token=null;latest=null;$('result').hidden=true;$('run').disabled=true;$('export').disabled=true;try{const j=await call('/preview/login',{email:$('email').value,password:$('password').value},false);token=j.access_token;$('run').disabled=false;$('status').textContent='Local login successful.'}catch(err){$('status').textContent=err.message}finally{$('password').value=''}});
$('research').addEventListener('submit',async e=>{e.preventDefault();if(!token)return;$('run').disabled=true;$('export').disabled=true;latest=null;$('result').hidden=true;$('status').textContent='Collecting owned-target evidence and invoking the local agent…';try{latest=await call('/preview/analyze',{url:$('url').value},true);$('result').textContent=JSON.stringify(latest,null,2);$('result').hidden=false;$('status').textContent='Result received. LLM status: '+latest.analysis.llm_status+'; review required.';$('decision').value='NEEDS_FURTHER_REVIEW';$('notes').value='';$('export').disabled=false}catch(err){$('status').textContent=err.message}finally{$('run').disabled=false}});
$('export').addEventListener('click',()=>{if(!latest)return;const report={title:'HTTP security header observations — research draft',...latest,review:{decision:$('decision').value,notes:$('notes').value,reviewed_at:new Date().toISOString()},impact:'Not established; manual verification required.',reproduction:'Inspect the selected response headers for the recorded authorized HTTPS URL.',submission_status:'NOT_SUBMITTED'};const u=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=u;a.download='VulnHunter-Research-Draft.json';a.click();URL.revokeObjectURL(u)});
</script></body></html>'''

@app.get('/', response_class=HTMLResponse)
def home():
    return HTMLResponse(PAGE, headers={'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'no-referrer', 'X-Frame-Options':'DENY'})


def self_test():
    import unittest
    from unittest.mock import patch
    from fastapi.testclient import TestClient
    class Tests(unittest.TestCase):
        def setUp(self): self.browser = TestClient(app, base_url='http://127.0.0.1:8002')
        def test_home(self): self.assertEqual(self.browser.get('/').status_code, 200)
        def test_no_auth(self): self.assertEqual(self.browser.post('/preview/analyze', json={'url':TARGET}).status_code, 401)
        def test_reject_target(self): self.assertEqual(self.browser.post('/preview/analyze', json={'url':'https://example.com/'}).status_code, 422)
        def test_cross_origin(self): self.assertEqual(self.browser.post('/preview/login', json={'email':'a@b.c','password':'test'},headers={'Origin':'https://example.com'}).status_code,403)
        def test_collector(self):
            def handler(req):
                self.assertEqual(str(req.url), TARGET)
                self.assertNotIn('authorization',req.headers)
                return httpx.Response(200, headers={'strict-transport-security':'max-age=31536000','set-cookie':'secret=ignored','x-content-type-options':'nosniff'})
            with httpx.Client(transport=httpx.MockTransport(handler)) as client:
                r=collect_evidence(client)
            self.assertEqual(set(r['headers']), {'strict-transport-security','x-content-type-options'})
            self.assertTrue(r['complete'])
        def test_redirect_rejected(self):
            with httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(302,headers={'location':'https://example.com/'}))) as client:
                with self.assertRaises(HTTPException): collect_evidence(client)
        def test_duplicate_rejected(self):
            with httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,headers=[('content-security-policy','a'),('content-security-policy','b')]))) as client:
                with self.assertRaises(HTTPException): collect_evidence(client)
        def test_bridge(self):
            def backend(req):
                self.assertEqual(req.headers['authorization'],'Bearer fake-test-token')
                if req.url.path=='/api/auth/me': return httpx.Response(200,json={'id':1})
                self.assertEqual(req.url.path,'/api/agent/analyze')
                import json
                self.assertEqual(json.loads(req.content),{'scheme':'https','headers':{'x-content-type-options':'nosniff'},'complete':True})
                return httpx.Response(200,json={'llm_status':'SUCCESS'})
            def target(req): return httpx.Response(200,headers={'x-content-type-options':'nosniff'})
            with patch.object(sys.modules[__name__],'local_client',lambda:httpx.Client(base_url=BACKEND,transport=httpx.MockTransport(backend))), patch.object(sys.modules[__name__],'target_client',lambda:httpx.Client(transport=httpx.MockTransport(target))):
                r=self.browser.post('/preview/analyze',json={'url':TARGET},headers={'Authorization':'Bearer fake-test-token'})
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json()['report_status'],'DRAFT_NOT_SUBMITTED')
            self.assertEqual(r.json()['exploitability'],'NOT_ESTABLISHED')
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    return 0 if result.wasSuccessful() else 1

if __name__=='__main__':
    if '--self-test' in sys.argv: sys.exit(self_test())
    import uvicorn
    uvicorn.run(app,host='127.0.0.1',port=8002)
