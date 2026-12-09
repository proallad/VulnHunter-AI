from pathlib import Path
import re

ROOT = Path('/app/site')
BANNER = '''<div role="note" style="padding:12px 18px;background:#eef2ff;color:#312e81;text-align:center;font:600 14px system-ui;position:relative;z-index:10000">Restricted academic demo: use reviewer login to analyze synthetic HTTP header evidence. Active scanning, admin and public registration are disabled. <a href="/login.html" style="color:#4338ca;text-decoration:underline">Reviewer login</a> · <a href="/ai-agent.html" style="color:#4338ca;text-decoration:underline">AI analyzer</a></div>'''
for path in ROOT.rglob('*'):
    if path.suffix.lower() not in {'.html', '.js'} or not path.is_file():
        continue
    text = path.read_text(encoding='utf-8-sig')
    text = re.sub(r'''((?:const|let|var)\s+[\w$]+\s*=\s*)["']http://(?:localhost|127\.0\.0\.1):800[01]["']''', r'\1window.location.origin', text)
    text = re.sub(r'http://(?:localhost|127\.0\.0\.1):800[01]/', '/', text)
    if path.suffix.lower() == '.html':
        text = re.sub(r'</body\s*>', lambda m: BANNER + m.group(), text, count=1, flags=re.I)
    path.write_text(text, encoding='utf-8')
