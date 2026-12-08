import sys,sqlite3,hashlib,os
pw=sys.argv[1]; salt=os.urandom(16)
h=salt.hex()+"$"+hashlib.scrypt(pw.encode(),salt=salt,n=2**14,r=8,p=1).hex()
BASE=os.environ.get("OYIN_BASE", os.path.dirname(os.path.abspath(__file__)))
c=sqlite3.connect(os.path.join(BASE,"oyin.db")); c.execute("create table if not exists settings(k text primary key, v text)")
c.execute("insert or replace into settings values('pw',?)",(h,)); c.commit(); print("password updated")
