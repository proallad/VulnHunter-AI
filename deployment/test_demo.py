import json
import os
import time
import urllib.request
import urllib.error

BASE = 'http://127.0.0.1:10000'
def req(path, payload=None, token=None):
    headers = {'Content-Type':'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    request = urllib.request.Request(BASE + path, data=None if payload is None else json.dumps(payload).encode(), headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

for _ in range(60):
    try:
        if req('/health')[0] == 200:
            break
    except (OSError, urllib.error.URLError):
        pass
    time.sleep(2)
else:
    raise RuntimeError('Demo health check failed')
assert req('/')[0] == 200
assert req('/ai-agent.html')[0] == 200
assert 'window.location.origin' in req('/assets/api.js')[1]
for path in ['/api/auth/register','/api/scans','/api/recon','/api/admin/users','/api/unknown']:
    assert req(path, {})[0] == 403, path
assert req('/api/admin/users')[0] == 403
payload = {'scheme':'https','headers':{'content-security-policy':"default-src 'self'",'strict-transport-security':'max-age=31536000','x-content-type-options':'nosniff'},'complete':True}
assert req('/api/agent/analyze',payload)[0] in (401,403)
status, body = req('/api/auth/login', {'email':'reviewer@example.com','password':os.environ['DEMO_PASSWORD']})
assert status == 200, 'Reviewer login failed'
token = json.loads(body)['access_token']
assert req('/api/auth/me', token=token)[0] == 200
assert req('/api/scans',{},token)[0] == 403
status, body = req('/api/agent/analyze',payload,token)
assert status == 200
assert json.loads(body)['llm_status'] == 'SKIPPED'
print('PASS: restricted routes, reviewer login, frontend API origin, synthetic skip flow')
