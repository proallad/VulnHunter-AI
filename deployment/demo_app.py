"""Restricted academic deployment; existing local application remains unchanged."""
import os
from pathlib import Path
from starlette.applications import Starlette
from starlette.routing import Mount
from starlette.responses import JSONResponse
from starlette.staticfiles import StaticFiles

# Fail closed before importing the existing application.
email = os.environ.get('DEMO_EMAIL', '').strip().lower()
password = os.environ.get('DEMO_PASSWORD', '')
secret = os.environ.get('JWT_SECRET', '')
if not email or not 20 <= len(password.encode()) <= 72 or len(secret) < 32:
    raise RuntimeError('Configure DEMO_EMAIL, DEMO_PASSWORD (20-72 bytes), JWT_SECRET (32+ characters)')
if os.environ.get('DATABASE_URL') != 'sqlite:////app/data/vulnhunter.db':
    raise RuntimeError('Restricted demo requires its own SQLite database')

from app.main import app as backend
from app.database import SessionLocal
from app.models.user import User
from app.core.security import hash_password

with SessionLocal() as db:
    user = db.query(User).filter(User.email == email).first()
    if user is None:
        user = User(name='Academic Reviewer', email=email, password_hash=hash_password(password), role='USER', plan='FREE', is_active=True)
        db.add(user)
    else:
        user.password_hash = hash_password(password)
        user.role = 'USER'
        user.plan = 'FREE'
        user.is_active = True
    db.commit()

static = Starlette(routes=[Mount('/', app=StaticFiles(directory=Path('/app/site'), html=True))])
ALLOWED = {('GET','/health'), ('GET','/api/health'), ('POST','/api/auth/login'), ('GET','/api/auth/me'), ('POST','/api/agent/analyze'), ('GET','/api/dashboard/summary'), ('GET','/api/dashboard/recent')}

async def application(scope, receive, send):
    if scope['type'] == 'lifespan':
        await backend(scope, receive, send)
        return
    if scope['type'] != 'http':
        if scope['type'] == 'websocket':
            await send({'type':'websocket.close', 'code':1008})
        return
    method, path = scope['method'], scope['path']
    if (method, path) in ALLOWED:
        await backend(scope, receive, send)
    elif path == '/api' or path.startswith('/api/') or method not in {'GET','HEAD'}:
        await JSONResponse({'detail':'Endpoint disabled in restricted academic demo'}, status_code=403)(scope, receive, send)
    else:
        await static(scope, receive, send)
