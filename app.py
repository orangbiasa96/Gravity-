import os
import sys
import uvicorn
from typing import Optional
from pydantic import BaseModel
from fastapi import FastAPI, Request, Response, Depends, HTTPException, Form, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

import database as db
from dns_sinkhole import DNSSinkholeManager
 
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(SCRIPT_DIR, "templates")

app = FastAPI(title="DNS Sinkhole & Multi-Upstream Proxy")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

# Global DNS Service Manager instance (automatically initializes SQLite)
dns_manager = DNSSinkholeManager()
 

def get_current_user_optional(request: Request) -> Optional[str]:
    """Retrieves username from session cookie if valid."""
    token = request.cookies.get("session_token")
    if not token:
        return None
    return db.validate_session(token)


def require_auth(request: Request) -> str:
    """Dependency for protected API endpoints; returns username or raises 401."""
    user = get_current_user_optional(request)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in."
        )
    return user

 

class CustomDomainRequest(BaseModel):
    domain: str
    notes: Optional[str] = ""

class AddSourceRequest(BaseModel):
    name: str
    url: str

class ToggleSourceRequest(BaseModel):
    enabled: bool
 

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Renders login page. Redirects to dashboard if already authenticated."""
    user = get_current_user_optional(request)
    if user:
        return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": None, "username": ""}
    )


@app.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):
    """Processes login form, creates session token, sets HTTP-only cookie."""
    if db.verify_user(username, password):
        token = db.create_session(username)
        response = RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        response.set_cookie(
            key="session_token",
            value=token,
            httponly=True,
            max_age=86400 * 7,
            samesite="lax"
        )
        return response
    else:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": "Invalid username or password.", "username": username},
            status_code=400
        )


@app.get("/logout")
async def logout(request: Request):
    """Revokes session and clears cookie."""
    token = request.cookies.get("session_token")
    if token:
        db.delete_session(token)
    response = RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    response.delete_cookie("session_token")
    return response


@app.get("/", response_class=HTMLResponse)
async def get_dashboard(request: Request):
    """Renders Jinja2 dashboard for authenticated users. Redirects to /login if unauthenticated."""
    user = get_current_user_optional(request)
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    status_data = dns_manager.get_status()
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"user": user, "status": status_data}
    )

 

@app.get("/api/status")
async def get_status(user: str = Depends(require_auth)):
    """Returns live server status, stats, and query logs."""
    return JSONResponse(content=dns_manager.get_status())


@app.post("/api/start")
async def start_dns(user: str = Depends(require_auth)):
    """Starts the DNS Sinkhole server on port 53."""
    success, msg = dns_manager.start()
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg},
        status_code=200 if success else 400
    )


@app.post("/api/stop")
async def stop_dns(user: str = Depends(require_auth)):
    """Stops the DNS Sinkhole server."""
    success, msg = dns_manager.stop()
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg},
        status_code=200 if success else 400
    )


@app.post("/api/reload")
async def reload_blocklist(user: str = Depends(require_auth)):
    """Reloads active blocklist from SQLite into memory without restarting."""
    success, msg = dns_manager.reload_blocklist()
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg}
    )


@app.post("/api/clear-logs")
async def clear_logs(user: str = Depends(require_auth)):
    """Clears live query log buffer."""
    success, msg = dns_manager.clear_logs()
    return JSONResponse(content={"success": success, "message": msg})


# ==========================================
# CUSTOM BLOCKLIST APIS (PROTECTED)
# ==========================================

@app.get("/api/custom-blocklist")
async def list_custom_blocklist(search: str = "", user: str = Depends(require_auth)):
    """Returns saved custom blocked domains from SQLite."""
    domains = db.get_custom_domains(search)
    return JSONResponse(content=domains)


@app.post("/api/custom-blocklist")
async def add_custom_blocklist(req: CustomDomainRequest, user: str = Depends(require_auth)):
    """Adds a domain to the SQLite custom blocklist and live DNS resolver."""
    success, msg = dns_manager.add_custom_domain(req.domain, req.notes or "")
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg},
        status_code=200 if success else 400
    )


@app.delete("/api/custom-blocklist/{domain}")
async def remove_custom_blocklist(domain: str, user: str = Depends(require_auth)):
    """Deletes a custom blocked domain from SQLite and refreshes resolver."""
    success, msg = dns_manager.remove_custom_domain(domain)
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg},
        status_code=200 if success else 404
    )


@app.post("/api/custom-blocklist/clear")
async def clear_all_custom_blocklist(user: str = Depends(require_auth)):
    """Removes all custom blocked domains."""
    success, msg = db.clear_custom_domains()
    dns_manager.reload_blocklist()
    return JSONResponse(content={"success": success, "message": msg})


# ==========================================
# REMOTE SOURCES & DOWNLOAD APIS (PROTECTED)
# ==========================================

@app.get("/api/sources")
async def list_sources(user: str = Depends(require_auth)):
    """Returns all configured blocklist source URLs and their domain counts."""
    sources = db.get_sources()
    return JSONResponse(content=sources)


@app.post("/api/sources")
async def add_source(req: AddSourceRequest, user: str = Depends(require_auth)):
    """Adds a new remote blocklist URL to the database."""
    success, msg = db.add_source(req.name, req.url)
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg},
        status_code=200 if success else 400
    )


@app.delete("/api/sources/{source_id}")
async def delete_source(source_id: int, user: str = Depends(require_auth)):
    """Deletes a source and its downloaded domains from SQLite."""
    success, msg = db.delete_source(source_id)
    if success:
        dns_manager.reload_blocklist()
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg},
        status_code=200 if success else 404
    )


@app.post("/api/sources/{source_id}/toggle")
async def toggle_source(source_id: int, req: ToggleSourceRequest, user: str = Depends(require_auth)):
    """Enables or disables a blocklist source."""
    success, msg = db.toggle_source(source_id, req.enabled)
    if success:
        dns_manager.reload_blocklist()
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg},
        status_code=200 if success else 400
    )


@app.post("/api/sources/{source_id}/sync")
async def sync_single_source(source_id: int, user: str = Depends(require_auth)):
    """Downloads blocklist from the internet and updates SQLite for this source."""
    success, msg, count = db.sync_source(source_id)
    if success:
        dns_manager.reload_blocklist()
    return JSONResponse(
        content={"success": success, "message" if success else "error": msg, "count": count},
        status_code=200 if success else 400
    )


@app.post("/api/sources/sync-all")
async def sync_all_sources(user: str = Depends(require_auth)):
    """Downloads all enabled blocklists from the internet and saves to SQLite."""
    result = db.sync_all_enabled_sources()
    dns_manager.reload_blocklist()
    return JSONResponse(content=result)


# ==========================================
# MAIN ENTRY POINT
# ==========================================

if __name__ == "__main__":
    WEB_PORT = 8000
    print(" DNS Sinkhole Web ")
    uvicorn.run("app:app", host="0.0.0.0", port=WEB_PORT, reload=False,
        access_log=False,
        log_level="warning")

