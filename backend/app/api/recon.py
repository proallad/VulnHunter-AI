from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
import socket
import httpx
import asyncio
from app.core.deps import get_current_user
from app.models.user import User

router = APIRouter(prefix="/api/recon", tags=["recon"])

class ReconRequest(BaseModel):
    url: str
    type: str

# === রিয়েল পোর্ট স্ক্যানিং লজিক ===
async def scan_port(ip, port, timeout=1.0):
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return port, True
    except:
        return port, False

@router.post("/scan")
async def run_recon(payload: ReconRequest, user: User = Depends(get_current_user)):
    target = payload.url.replace("https://", "").replace("http://", "").split("/")[0]
    
    try:
        if payload.type == "host":
            ip = socket.gethostbyname(target)
            return {
                "status": "success",
                "data": [
                    {"label": "Live Status", "value": "Online", "severity": "info"},
                    {"label": "Server IP", "value": ip, "severity": "info"},
                    {"label": "Reverse DNS", "value": target, "severity": "info"},
                ]
            }

        elif payload.type == "arch":
            async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
                res = await client.get(f"https://{target}")
                server = res.headers.get("server", "Unknown")
                powered = res.headers.get("x-powered-by", "Unknown")
                cdn = "Cloudflare" if "cloudflare" in server.lower() else "Unknown"
                
                # সার্ভার ভার্সন ডিসক্লোজার চেক
                sev_server = "medium" if any(char.isdigit() for char in server) else "low"
                
                return {
                    "status": "success",
                    "data": [
                        {"label": "Server Tech", "value": server, "severity": sev_server},
                        {"label": "Backend Framework", "value": powered, "severity": "low"},
                        {"label": "CDN", "value": cdn, "severity": "info"},
                    ]
                }

        elif payload.type == "port":
            ip = socket.gethostbyname(target)
            # পোর্ট এবং সিভিয়ারিটি ম্যাপিং (High = Risky port, Low = Normal port)
            ports_to_scan = {
                80: "low", 443: "low", 22: "high", 21: "high", 
                3306: "high", 8080: "medium", 8443: "medium"
            }
            
            tasks = [scan_port(ip, port) for port in ports_to_scan.keys()]
            results = await asyncio.gather(*tasks)
            
            data = []
            for port, is_open in results:
                severity = ports_to_scan[port]
                if is_open:
                    data.append({
                        "label": f"Port {port}", 
                        "value": "Open", 
                        "severity": severity # ওপেন থাকলে তার রিস্ক লেভেল দেখাবে
                    })
                else:
                    data.append({
                        "label": f"Port {port}", 
                        "value": "Closed", 
                        "severity": "info" # ক্লোজড হলে ইনফো
                    })
            
            return {"status": "success", "data": data}

        elif payload.type == "subdomain":
            subs = ["www", "api", "dev", "admin", "mail", "blog", "test", "portal"]
            data = []
            for sub in subs:
                subdomain = f"{sub}.{target}"
                try:
                    ip = socket.gethostbyname(subdomain)
                    # অ্যাডমিন এবং ডেভ সাবডোমেইন ওপেন থাকলে হাই রিস্ক
                    sev = "high" if sub in ["admin", "dev", "test"] else "info"
                    data.append({"label": subdomain, "value": f"Live ({ip})", "severity": sev})
                except:
                    data.append({"label": subdomain, "value": "Not found", "severity": "info"})
            return {"status": "success", "data": data}
            
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))