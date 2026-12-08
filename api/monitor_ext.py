# Shared monitoring extension (client errors, server errors, health). install(app, db, need, ipof)
import time, json, traceback, sqlite3
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse
def install(app, db, need, ipof):
    c=db(); c.executescript("""
    create table if not exists mon_errors(id integer primary key, created integer, source text, kind text, url text, message text, stack text, page text, ua text, ip text);
    create table if not exists mon_events(id integer primary key, created integer, kind text, detail text, ip text);
    create table if not exists mon_checks(id integer primary key, created integer, name text, ok integer, code integer, ms integer, detail text);
    create index if not exists mon_checks_ix on mon_checks(name, created);"""); c.commit()
    HITS={}
    def cap(v,n): return str(v or "")[:n]
    def add_err(source,kind,url="",message="",stack="",page="",ua="",ip=""):
        try:
            c=db(); c.execute("insert into mon_errors(created,source,kind,url,message,stack,page,ua,ip) values(?,?,?,?,?,?,?,?,?)",
              (int(time.time()),source,cap(kind,40),cap(url,500),cap(message,1000),cap(stack,4000),cap(page,500),cap(ua,300),cap(ip,60)))
            c.execute("delete from mon_errors where id not in (select id from mon_errors order by id desc limit 2000)"); c.commit()
        except Exception as e: print("mon add_err fail",e,flush=True)
    def add_event(kind,detail,ip):
        try:
            c=db(); c.execute("insert into mon_events(created,kind,detail,ip) values(?,?,?,?)",(int(time.time()),kind,cap(detail,500),cap(ip,60)))
            c.execute("delete from mon_events where id not in (select id from mon_events order by id desc limit 2000)"); c.commit()
        except Exception as e: print("mon add_event fail",e,flush=True)
    @app.middleware("http")
    async def mon_mw(req:Request, call_next):
        p=req.scope["path"]; ip=""
        try: ip=ipof(req)
        except Exception: pass
        try: resp=await call_next(req)
        except Exception as e:
            add_err("server","exception",p,repr(e),traceback.format_exc(),"",req.headers.get("user-agent",""),ip)
            return JSONResponse({"detail":"Server error"},status_code=500)
        st=resp.status_code
        if st>=500: add_err("server",f"http {st}",f"{req.method} {p}","5xx response","","",req.headers.get("user-agent",""),ip)
        if req.method=="POST" and p.endswith("/api/login") and st in (401,429): add_event("login_fail","wrong password" if st==401 else "locked out (too many attempts)",ip)
        if req.method=="POST" and p.endswith("/api/orders") and st>=400: add_event("order_fail",f"HTTP {st}",ip)
        return resp
    @app.post("/api/client-errors")
    async def client_errors(req:Request):
        ip=ipof(req); now=time.time(); h=[t for t in HITS.get(ip,[]) if now-t<600]; HITS[ip]=h
        if len(h)>=30: return {"ok":False}
        body=await req.body()
        if len(body)>16000: raise HTTPException(413,"too large")
        try: d=json.loads(body)
        except Exception: raise HTTPException(400,"bad json")
        items=d if isinstance(d,list) else [d]
        for x in items[:5]:
            if not isinstance(x,dict): continue
            h.append(now); add_err("client",x.get("kind","error"),x.get("url",""),x.get("message",""),x.get("stack",""),x.get("page",""),req.headers.get("user-agent",""),ip)
        return {"ok":True}
    @app.get("/api/orders-health")
    def orders_health():
        db().execute("select count(*) from orders").fetchone(); return {"ok":True}
    @app.get("/api/admin/health")
    def health(req:Request):
        need(req); c=db(); now=int(time.time()); out={"now":now,"checks":[]}
        for (name,) in c.execute("select distinct name from mon_checks").fetchall():
            last=c.execute("select * from mon_checks where name=? order by id desc limit 1",(name,)).fetchone()
            tot,up=c.execute("select count(*),sum(ok) from mon_checks where name=? and created>?",(name,now-86400)).fetchone()
            out["checks"].append({**dict(last),"uptime":(round(100*(up or 0)/tot,2) if tot else None),"n":tot})
        out["errors"]=[dict(r) for r in c.execute("select * from mon_errors order by id desc limit 100")]
        out["events"]=[dict(r) for r in c.execute("select * from mon_events order by id desc limit 100")]
        return out
    @app.delete("/api/admin/health/errors")
    def clear_errors(req:Request):
        need(req); c=db(); c.execute("delete from mon_errors"); c.commit(); return {"ok":True}
    @app.delete("/api/admin/health/events")
    def clear_events(req:Request):
        need(req); c=db(); c.execute("delete from mon_events"); c.commit(); return {"ok":True}
