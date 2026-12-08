import asyncio, os, json, time, hmac, hashlib, secrets, sqlite3, re, threading, urllib.request, urllib.parse, io
from fastapi import FastAPI, Request, Response, HTTPException, UploadFile, File, Form
from fastapi.responses import FileResponse, RedirectResponse
BASE=os.environ.get("OYIN_BASE", os.path.dirname(os.path.abspath(__file__)))   # data folder: database, uploads, secret.key
DB=f"{BASE}/oyin.db"; UP=f"{BASE}/uploads"
os.makedirs(UP,exist_ok=True)
SECRET=open(f"{BASE}/secret.key").read().strip()
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
SECTIONS={"perfume","spray","rollon","skin"}
STATUSES=["new","confirmed","paid","on_the_way","delivered","cancelled"]
# base-path agnostic: accept /perfume/api/... and /api/...
@app.middleware("http")
async def strip_prefix(req:Request, call_next):
    p=req.scope["path"]
    if p=="/perfume" or p.startswith("/perfume/"):
        req.scope["path"]=p[len("/perfume"):] or "/"
    return await call_next(req)
def db():
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; return c
def addcol(c,t,col,decl):
    try: c.execute(f"alter table {t} add column {col} {decl}")
    except sqlite3.OperationalError: pass
def init():
    c=db(); c.executescript("""
    create table if not exists products(id integer primary key, slug text unique, name text, category text, section text default 'perfume', image text, available integer default 1, description text default '', sort integer default 0);
    create table if not exists orders(id integer primary key, created integer, name text, phone text, address text, items text, status text default 'new', notes text default '');
    create table if not exists settings(k text primary key, v text);
    create table if not exists reviews(id integer primary key, created integer, name text default '', text text default '', image text default '', sort integer default 0);""")
    for col,d in (("variants","text default '[]'"),("sizes","text default '[]'"),("prices","text default '{}'"),("gender","text default ''"),("brand","text default ''"),("best","integer default 0"),("newin","integer default 0")): addcol(c,"products",col,d)
    for col,d in (("order_no","text"),("email","text default ''"),("area","text default ''"),("cnotes","text default ''"),("subtotal","real"),("fee","real"),("total","real"),("payment","text default ''"),("paid","integer default 0"),("paid_claim","integer default 0"),("pay_ref","text default ''"),("history","text default '[]'")): addcol(c,"orders",col,d)
    c.commit()
init()
# ---- settings
DEFAULTS={"bank_name":"","bank_number":"","bank_bank":"","areas":[{"name":"Lagos Mainland","fee":""},{"name":"Lagos Island","fee":""},{"name":"Ogun State","fee":""},{"name":"Other states (nationwide)","fee":""}],
 "pod":False,"paystack_pk":"","paystack_sk":"","instagram":"","delivery_text":"Lagos: same-day or next-day delivery by dispatch rider.\nOutside Lagos: nationwide waybill, usually 1–4 working days.\nDelivery fee depends on your area and is confirmed before dispatch.",
 "returns_text":"All our perfumes are 100% original. If an item arrives damaged or wrong, message us on WhatsApp within 24 hours of delivery with a photo and we'll replace it. Opened or used items can't be returned.",
 "tg_token":"","tg_chat":""}
PRIVATE={"paystack_sk","tg_token","tg_chat"}
def S():
    r=db().execute("select v from settings where k='cfg'").fetchone()
    d=dict(DEFAULTS)
    if r:
        try: d.update(json.loads(r[0]))
        except Exception: pass
    return d
def save_S(d): c=db(); c.execute("insert or replace into settings values('cfg',?)",(json.dumps(d),)); c.commit()
def num(v):
    try:
        s=str(v).replace(",","").replace("₦","").strip()
        if s=="": return None
        f=float(s); return f if f>=0 else None
    except Exception: return None
def public_S():
    s=S(); out={k:v for k,v in s.items() if k not in PRIVATE and k!="paystack_pk"}
    out["paystack"]=bool(s["paystack_pk"] and s["paystack_sk"]); out["paystack_pk"]=s["paystack_pk"] if out["paystack"] else ""
    return out
@app.get("/api/settings")
def get_settings(): return public_S()
# ---- auth
def pw_hash():
    r=db().execute("select v from settings where k='pw'").fetchone(); return r and r[0]
def check_pw(pw):
    h=pw_hash()
    if not h: return False
    salt,dig=h.split("$")
    return hmac.compare_digest(hashlib.scrypt(pw.encode(),salt=bytes.fromhex(salt),n=2**14,r=8,p=1).hex(),dig)
def set_pw(pw):
    salt=os.urandom(16); h=salt.hex()+"$"+hashlib.scrypt(pw.encode(),salt=salt,n=2**14,r=8,p=1).hex()
    c=db(); c.execute("insert or replace into settings values('pw',?)",(h,)); c.commit()
def sign(exp): m=f"{exp}"; return m+"."+hmac.new(SECRET.encode(),m.encode(),hashlib.sha256).hexdigest()
def authed(req):
    t=req.cookies.get("oyin_admin","")
    try:
        exp,s=t.split("."); return hmac.compare_digest(sign(int(exp)),t) and int(exp)>time.time()
    except Exception: return False
def need(req):
    if not authed(req): raise HTTPException(401,"login required")
FAILS={}
def ipof(req): return req.headers.get("x-forwarded-for",req.client.host).split(",")[0].strip()
def ratelimit(key,limit,window):
    now=time.time(); f=[t for t in FAILS.get(key,[]) if now-t<window]; FAILS[key]=f
    return len(f)>=limit
@app.post("/api/login")
async def login(req:Request, resp:Response):
    ip=ipof(req); now=time.time()
    if ratelimit(ip,5,900) or ratelimit("*",20,900): raise HTTPException(429,"Too many attempts. Try again in 15 minutes.")
    d=await req.json()
    if not check_pw(str(d.get("password",""))):
        FAILS[ip].append(now); FAILS["*"].append(now); await asyncio.sleep(1); raise HTTPException(401,"Wrong password")
    FAILS.pop(ip,None)
    resp.set_cookie("oyin_admin",sign(int(now)+7*86400),max_age=7*86400,httponly=True,secure=True,samesite="strict",path="/")
    return {"ok":True}
@app.post("/api/logout")
def logout(resp:Response):
    resp.delete_cookie("oyin_admin",path="/"); resp.delete_cookie("oyin_admin",path="/perfume"); return {"ok":True}
@app.get("/api/me")
def me(req:Request): return {"authed":authed(req)}
@app.post("/api/admin/password")
async def change_pw(req:Request):
    need(req); d=await req.json()
    if not check_pw(str(d.get("current",""))): await asyncio.sleep(1); raise HTTPException(400,"Current password is wrong")
    new=str(d.get("new",""))
    if len(new)<8: raise HTTPException(400,"New password must be at least 8 characters")
    set_pw(new); return {"ok":True}
@app.get("/api/admin/settings")
def admin_settings(req:Request):
    need(req); s=S(); s["paystack_sk"]=("•••• set" if s["paystack_sk"] else ""); s["tg_token"]=("•••• set" if s["tg_token"] else ""); return s
@app.put("/api/admin/settings")
async def put_settings(req:Request):
    need(req); d=await req.json(); s=S()
    for k in ("bank_name","bank_number","bank_bank","paystack_pk","instagram","delivery_text","returns_text","tg_chat"):
        if k in d: s[k]=str(d[k] or "").strip()[:3000]
    for k in ("paystack_sk","tg_token"):
        if k in d and not str(d[k]).startswith("••••"): s[k]=str(d[k] or "").strip()[:300]
    if "pod" in d: s["pod"]=bool(d["pod"])
    if "areas" in d:
        s["areas"]=[{"name":str(a.get("name","")).strip()[:80],"fee":("" if num(a.get("fee")) is None else num(a.get("fee")))} for a in (d["areas"] or [])[:30] if str(a.get("name","")).strip()]
    if s["paystack_pk"] and not s["paystack_pk"].startswith("pk_"): raise HTTPException(400,"Paystack public key should start with pk_")
    if s["paystack_sk"] and not s["paystack_sk"].startswith("sk_"): raise HTTPException(400,"Paystack secret key should start with sk_")
    save_S(s); return admin_settings(req)
@app.post("/api/admin/test-telegram")
def test_tg(req:Request):
    need(req); ok=tg_send("✅ Oyin Luxe test alert — new orders will appear here.",sync=True)
    if not ok: raise HTTPException(400,"Could not send. Check the bot token and chat id.")
    return {"ok":True}
def tg_send(text,sync=False):
    s=S()
    if not (s["tg_token"] and s["tg_chat"]): return False
    def go():
        try:
            data=urllib.parse.urlencode({"chat_id":s["tg_chat"],"text":text}).encode()
            urllib.request.urlopen(f"https://api.telegram.org/bot{s['tg_token']}/sendMessage",data=data,timeout=10).read(); return True
        except Exception as e: print("tg fail",e,flush=True); return False
    if sync: return go()
    threading.Thread(target=go,daemon=True).start(); return True
# ---- images
try:
    from PIL import Image, ImageOps
except Exception: Image=None
def save_image(data,stem):
    """Resize to max 600px, save jpg + webp. Returns jpg filename."""
    ext={b"\xff\xd8":"jpg",b"\x89P":"png",b"RI":"webp",b"GI":"gif"}.get(data[:2])
    if not ext: raise HTTPException(400,"jpg/png/webp/gif only")
    if Image is None:
        fn=f"{stem}.{ext}"; open(f"{UP}/{fn}","wb").write(data); return fn
    try:
        im=ImageOps.exif_transpose(Image.open(io.BytesIO(data)))
        if im.mode in ("RGBA","LA","P"):
            im=im.convert("RGBA"); bg=Image.new("RGB",im.size,(255,255,255)); bg.paste(im,mask=im.split()[-1]); im=bg
        else: im=im.convert("RGB")
        im.thumbnail((600,600),Image.LANCZOS)
        im.save(f"{UP}/{stem}.jpg","JPEG",quality=82,optimize=True,progressive=True)
        im.save(f"{UP}/{stem}.webp","WEBP",quality=78,method=6)
        return f"{stem}.jpg"
    except Exception: raise HTTPException(400,"Could not read that image")
# ---- products
def jl(v,d):
    try: return json.loads(v) if v else d
    except Exception: return d
def prow(r):
    d=dict(r); d["available"]=bool(d["available"]); d["best"]=bool(d.get("best")); d["newin"]=bool(d.get("newin"))
    d["variants"]=jl(d.get("variants"),[]); d["sizes"]=jl(d.get("sizes"),[]); d["prices"]=jl(d.get("prices"),{})
    return d
def clean_prices(p):
    out={}
    if isinstance(p,dict):
        for k,v in list(p.items())[:20]:
            n=num(v)
            if n is not None: out[str(k)[:30]]=n
    return out
def clean_variants(v):
    out=[]
    for x in (v or [])[:30]:
        if not isinstance(x,dict) or not str(x.get("name","")).strip(): continue
        out.append({"name":str(x["name"]).strip()[:120],"image":str(x.get("image",""))[:300],"description":str(x.get("description",""))[:600],"available":bool(x.get("available",True)),"prices":clean_prices(x.get("prices"))})
    return json.dumps(out)
def clean_sizes(v): return json.dumps([str(x).strip()[:30] for x in (v or [])[:10] if str(x).strip()])
@app.get("/api/products")
def products(): return [prow(r) for r in db().execute("select * from products order by sort,id")]
def slugify(s): return re.sub(r"[^a-z0-9]+","-",s.lower()).strip("-") or "item"
@app.post("/api/products")
async def add_product(req:Request):
    need(req); d=await req.json(); c=db()
    name=(d.get("name") or "").strip()
    if not name: raise HTTPException(400,"name required")
    slug=slugify(name); base=slug; i=2
    while c.execute("select 1 from products where slug=?",(slug,)).fetchone(): slug=f"{base}-{i}"; i+=1
    srt=(c.execute("select max(sort) from products").fetchone()[0] or 0)+1
    sec=d.get("section","perfume") or "perfume"
    if sec not in SECTIONS: raise HTTPException(400,"bad section")
    cur=c.execute("insert into products(slug,name,category,section,description,available,image,sort) values(?,?,?,?,?,?,?,?)",(slug,name,d.get("category",""),sec,d.get("description",""),1 if d.get("available",True) else 0,"",srt))
    c.execute("update products set variants=?,sizes=? where id=?",(clean_variants(d.get("variants")),clean_sizes(d.get("sizes")),cur.lastrowid))
    c.commit(); return prow(c.execute("select * from products where id=?",(cur.lastrowid,)).fetchone())
@app.patch("/api/products/{pid}")
async def edit_product(pid:int, req:Request):
    need(req); d=await req.json(); c=db()
    if "section" in d and d["section"] not in SECTIONS: raise HTTPException(400,"bad section")
    if "gender" in d and d["gender"] not in ("","men","women","unisex"): raise HTTPException(400,"bad gender")
    for k in ("name","category","description","section","available","sort","gender","brand","best","newin"):
        if k in d: c.execute(f"update products set {k}=? where id=?",(int(bool(d[k])) if k in("available","best","newin") else (str(d[k])[:2000] if k!="sort" else int(d[k])),pid))
    if "variants" in d:
        cv=clean_variants(d["variants"]); c.execute("update products set variants=? where id=?",(cv,pid))
        jv=json.loads(cv)
        if jv and jv[0]["image"]: c.execute("update products set image=? where id=?",(jv[0]["image"],pid))
    if "sizes" in d: c.execute("update products set sizes=? where id=?",(clean_sizes(d["sizes"]),pid))
    if "prices" in d: c.execute("update products set prices=? where id=?",(json.dumps(clean_prices(d["prices"])),pid))
    c.commit(); r=c.execute("select * from products where id=?",(pid,)).fetchone()
    if not r: raise HTTPException(404)
    return prow(r)
@app.delete("/api/products/{pid}")
def del_product(pid:int, req:Request):
    need(req); c=db(); c.execute("delete from products where id=?",(pid,)); c.commit(); return {"ok":True}
@app.post("/api/products/{pid}/image")
async def up_image(pid:int, req:Request, file:UploadFile=File(...)):
    need(req); data=await file.read()
    if len(data)>12_000_000: raise HTTPException(413,"max 12MB")
    fn=save_image(data,f"{pid}-{secrets.token_hex(4)}")
    c=db(); c.execute("update products set image=? where id=?",(f"api/img/{fn}",pid)); c.commit()
    return prow(c.execute("select * from products where id=?",(pid,)).fetchone())
@app.post("/api/products/{pid}/variants/{vi}/image")
async def up_vimage(pid:int, vi:int, req:Request, file:UploadFile=File(...), name:str=Form("")):
    need(req); data=await file.read()
    if len(data)>12_000_000: raise HTTPException(413,"max 12MB")
    c=db(); r=c.execute("select * from products where id=?",(pid,)).fetchone()
    if not r: raise HTTPException(404)
    v=prow(r)["variants"]
    if vi==len(v) or vi<0:
        vi=len(v); v.append({"name":(name.strip() or f"Slide {vi+1}")[:120],"image":"","description":"","available":True})
    if not 0<=vi<len(v): raise HTTPException(404,"no such variant")
    fn=save_image(data,f"{pid}-v{vi}-{secrets.token_hex(4)}")
    v[vi]["image"]=f"api/img/{fn}"; c.execute("update products set variants=? where id=?",(clean_variants(v),pid))
    if vi==0: c.execute("update products set image=? where id=?",(v[0]["image"],pid))
    c.commit(); return prow(c.execute("select * from products where id=?",(pid,)).fetchone())
@app.get("/api/img/{fn}")
def img(fn:str):
    if not re.fullmatch(r"[\w.-]+",fn) or not os.path.exists(f"{UP}/{fn}"): raise HTTPException(404)
    return FileResponse(f"{UP}/{fn}",headers={"Cache-Control":"public, max-age=31536000"})
# ---- reviews
@app.get("/api/reviews")
def reviews(): return [dict(r) for r in db().execute("select * from reviews order by sort,id desc")]
@app.post("/api/reviews")
async def add_review(req:Request, name:str=Form(""), text:str=Form(""), file:UploadFile|None=File(None)):
    need(req); image=""
    if file is not None and file.filename:
        data=await file.read()
        if len(data)>12_000_000: raise HTTPException(413,"max 12MB")
        image="api/img/"+save_image(data,f"rev-{secrets.token_hex(5)}")
    if not text.strip() and not image: raise HTTPException(400,"Add review text or a screenshot")
    c=db(); cur=c.execute("insert into reviews(created,name,text,image) values(?,?,?,?)",(int(time.time()),name.strip()[:80],text.strip()[:1000],image)); c.commit()
    return dict(c.execute("select * from reviews where id=?",(cur.lastrowid,)).fetchone())
@app.delete("/api/reviews/{rid}")
def del_review(rid:int, req:Request):
    need(req); c=db(); c.execute("delete from reviews where id=?",(rid,)); c.commit(); return {"ok":True}
# ---- pricing
def unit_price(p,vi,size):
    if vi is not None and 0<=vi<len(p["variants"]):
        vp=p["variants"][vi].get("prices") or {}
        if (size or "") in vp: return vp[size or ""]
    return p["prices"].get(size or "")
def digits(s): return re.sub(r"\D","",str(s or ""))
def phone_match(a,b):
    a,b=digits(a),digits(b); return len(a)>=7 and len(b)>=7 and a[-10:]==b[-10:]
# ---- orders
def orow(r):
    d=dict(r); d["items"]=jl(d["items"],[]); d["history"]=jl(d.get("history"),[]); d["paid"]=bool(d.get("paid")); d["paid_claim"]=bool(d.get("paid_claim"))
    if not d.get("order_no"): d["order_no"]=f"#{d['id']}"
    return d
def public_order(o):
    keep=("order_no","created","name","items","status","subtotal","fee","total","payment","paid","paid_claim","area","history")
    return {k:o.get(k) for k in keep}
def fmt(n): return "to be confirmed" if n is None else f"₦{n:,.0f}"
@app.post("/api/orders")
async def new_order(req:Request):
    ip=ipof(req)
    if ratelimit("o"+ip,15,3600): raise HTTPException(429,"Too many orders from this device. Please message us on WhatsApp.")
    d=await req.json(); items=d.get("items") or []
    name=str(d.get("name","")).strip()[:200]; phone=str(d.get("phone","")).strip()[:50]
    if len(digits(phone))<7: raise HTTPException(400,"Please enter a valid phone number")
    s=S(); P={r["slug"]:prow(r) for r in db().execute("select * from products")}
    clean=[]; sub=0.0; unknown=False
    for i in items[:100]:
        p=P.get(str(i.get("slug","")))
        if not p: continue
        try: qty=max(1,min(999,int(i.get("qty",1))))
        except Exception: qty=1
        vi=i.get("vi"); vi=int(vi) if str(vi).strip().lstrip("-").isdigit() else None
        size=str(i.get("size","") or "")[:30]
        if size and size not in p["sizes"]: size=""
        if vi is not None and not (0<=vi<len(p["variants"])): vi=None
        if not p["available"] or (vi is not None and not p["variants"][vi]["available"]): continue
        vname=p["variants"][vi]["name"] if vi is not None else ""
        up=unit_price(p,vi,size)
        if up is None: unknown=True
        else: sub+=up*qty
        clean.append({"slug":p["slug"],"name":(vname or p["name"])+(" "+size if size else ""),"variant":vname,"size":size,"qty":qty,"price":up})
    if not clean: raise HTTPException(400,"Your cart is empty or items are sold out")
    area=str(d.get("area","")).strip()[:80]; fee=None
    for a in s["areas"]:
        if a["name"]==area: fee=num(a["fee"])
    payment=str(d.get("payment","bank"))
    allowed=["bank"]+(["pod"] if s["pod"] else [])+(["paystack"] if s["paystack_pk"] and s["paystack_sk"] else [])
    if payment not in allowed: payment="bank"
    subtotal=None if unknown else sub
    total=None if (subtotal is None or fee is None) else subtotal+fee
    if payment=="paystack" and total is None: payment="bank"
    now=int(time.time()); c=db()
    cur=c.execute("insert into orders(created,name,phone,address,items,status,email,area,cnotes,subtotal,fee,total,payment,history) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (now,name,phone,str(d.get("address",""))[:500],json.dumps(clean),"new",str(d.get("email",""))[:120],area,str(d.get("notes",""))[:1000],subtotal,fee,total,payment,json.dumps([{"s":"new","t":now}])))
    oid=cur.lastrowid
    rs=c.execute("select v from settings where k='seq'").fetchone()
    seq=max(int(rs[0]) if rs else 0, 1000+oid-1)+1
    c.execute("insert or replace into settings values('seq',?)",(str(seq),)); no=f"OL{seq}"
    c.execute("update orders set order_no=? where id=?",(no,oid)); c.commit()
    o=orow(c.execute("select * from orders where id=?",(oid,)).fetchone())
    tg_send(f"🛍 New order {no}\n{name} · {phone}\n{area}\n"+"\n".join(f"• {x['name']} × {x['qty']}" for x in clean)+f"\nTotal: {fmt(total)} · {payment}")
    return public_order(o)
def find_order(no,phone):
    no=str(no or "").strip().upper().replace(" ","").lstrip("#")
    if no.isdigit(): no="OL"+no
    r=db().execute("select * from orders where upper(order_no)=?",(no,)).fetchone()
    if not r or not phone_match(r["phone"],phone): return None
    return orow(r)
@app.post("/api/track")
async def track(req:Request):
    ip=ipof(req)
    if ratelimit("t"+ip,30,600): raise HTTPException(429,"Too many tries. Please wait a few minutes.")
    d=await req.json(); o=find_order(d.get("order_no"),d.get("phone"))
    if not o: FAILS["t"+ip].append(time.time()); raise HTTPException(404,"We couldn't find that order. Check the order number and phone number.")
    return public_order(o)
@app.post("/api/orders/claim-paid")
async def claim_paid(req:Request):
    d=await req.json(); o=find_order(d.get("order_no"),d.get("phone"))
    if not o: raise HTTPException(404,"Order not found")
    c=db(); c.execute("update orders set paid_claim=1 where id=?",(o["id"],)); c.commit()
    if not o["paid_claim"]: tg_send(f"💸 Customer says they've paid for {o['order_no']} ({fmt(o['total'])}). Please check your bank.")
    return public_order(orow(c.execute("select * from orders where id=?",(o["id"],)).fetchone()))
def mark_status(c,o,status,ref=None):
    h=o["history"]
    if not h or h[-1]["s"]!=status: h.append({"s":status,"t":int(time.time())})
    c.execute("update orders set status=?,history=? where id=?",(status,json.dumps(h),o["id"]))
    if status=="paid": c.execute("update orders set paid=1 where id=?",(o["id"],))
    if ref: c.execute("update orders set pay_ref=? where id=?",(ref,o["id"]))
@app.post("/api/paystack/init")
async def ps_init(req:Request):
    s=S()
    if not (s["paystack_pk"] and s["paystack_sk"]): raise HTTPException(400,"Online payment is not available")
    d=await req.json(); o=find_order(d.get("order_no"),d.get("phone"))
    if not o: raise HTTPException(404,"Order not found")
    if o["total"] is None: raise HTTPException(400,"Total not confirmed yet — please pay by transfer after we confirm.")
    if o["paid"]: raise HTTPException(400,"Already paid")
    ref=f"{o['order_no']}-{secrets.token_hex(4)}"
    email=o.get("email") or f"{digits(o['phone'])}@customer.oyinluxe.ng"
    return {"key":s["paystack_pk"],"email":email,"amount":int(round(o["total"]*100)),"ref":ref,"currency":"NGN"}
@app.post("/api/paystack/verify")
async def ps_verify(req:Request):
    s=S(); d=await req.json(); ref=str(d.get("ref",""))
    if not re.fullmatch(r"OL\d+-[0-9a-f]{8}",ref) or not s["paystack_sk"]: raise HTTPException(400,"bad reference")
    def call():
        rq=urllib.request.Request("https://api.paystack.co/transaction/verify/"+urllib.parse.quote(ref),headers={"Authorization":"Bearer "+s["paystack_sk"]})
        return json.loads(urllib.request.urlopen(rq,timeout=20).read())
    try: res=await asyncio.to_thread(call)
    except Exception: raise HTTPException(502,"Could not reach Paystack. If you were charged, message us on WhatsApp.")
    data=res.get("data") or {}
    no=ref.split("-")[0]; c=db(); r=c.execute("select * from orders where order_no=?",(no,)).fetchone()
    if not r: raise HTTPException(404)
    o=orow(r)
    if data.get("status")=="success" and data.get("currency","NGN")=="NGN" and o["total"] is not None and int(data.get("amount",0))>=int(round(o["total"]*100)):
        if not o["paid"]:
            mark_status(c,o,"paid",ref); c.commit(); tg_send(f"✅ {no} paid online via Paystack ({fmt(o['total'])}).")
        return {"ok":True,"order":public_order(orow(c.execute("select * from orders where id=?",(o["id"],)).fetchone()))}
    raise HTTPException(400,"Payment not confirmed")
@app.get("/api/orders")
def orders(req:Request):
    need(req); return [orow(r) for r in db().execute("select * from orders order by id desc")]
@app.patch("/api/orders/{oid}")
async def edit_order(oid:int, req:Request):
    need(req); d=await req.json(); c=db()
    r=c.execute("select * from orders where id=?",(oid,)).fetchone()
    if not r: raise HTTPException(404)
    if "status" in d:
        if d["status"] not in STATUSES: raise HTTPException(400,"bad status")
        mark_status(c,orow(r),d["status"])
    if "paid" in d: c.execute("update orders set paid=? where id=?",(int(bool(d["paid"])),oid))
    for k in ("notes","name","phone","address","area"):
        if k in d: c.execute(f"update orders set {k}=? where id=?",(str(d[k])[:1000],oid))
    for k in ("subtotal","fee","total"):
        if k in d: c.execute(f"update orders set {k}=? where id=?",(num(d[k]),oid))
    if "items" in d:
        it=[{"name":str(i["name"])[:200],"qty":max(1,int(i.get("qty",1))),"slug":str(i.get("slug","")),"price":num(i.get("price"))} for i in d["items"] if i.get("name") and int(i.get("qty",1))>0]
        c.execute("update orders set items=? where id=?",(json.dumps(it),oid))
    c.commit(); return orow(c.execute("select * from orders where id=?",(oid,)).fetchone())
@app.delete("/api/orders/{oid}")
def del_order(oid:int, req:Request):
    need(req); c=db(); c.execute("delete from orders where id=?",(oid,)); c.commit(); return {"ok":True}
@app.get("/admin")
def admin_page(): return FileResponse(os.path.join(os.path.dirname(os.path.abspath(__file__)),"admin.html"),headers={"Cache-Control":"no-store"})
@app.get("/admin/")
def admin_slash(): return RedirectResponse("../admin")

import monitor_ext; monitor_ext.install(app, db, need, ipof)

# Optional: serve the static storefront (frontend/) from this app for local runs,
# so the shop and the API share one origin (the storefront calls "api/..." relatively).
_FRONTEND = os.environ.get("OYIN_FRONTEND", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend"))
if os.path.isdir(_FRONTEND):
    from fastapi.staticfiles import StaticFiles
    app.mount("/", StaticFiles(directory=_FRONTEND, html=True), name="frontend")
