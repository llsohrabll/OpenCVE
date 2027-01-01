#!/usr/bin/env python3
"""Linux host backup agent. The web service never receives Docker access or the vault key."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parent
VAULT = Path("/var/lib/opencve-recovery")
KEY = Path("/etc/opencve-recovery/vault.key")
COMPOSE = ["docker","compose"]
EXEC = COMPOSE+["exec","-T"]
WEB = EXEC+["webserver","python"]
CONTROL = WEB+["manage.py","recovery_control"]
STAGE = "preflight"
GIB = 1024**3
FEEDS = ("opencve-kb","cvelistV5","opencve-nvd","opencve-redhat","vulnrichment")
HEADS = """
import json,subprocess,sys,os
print(json.dumps({s:subprocess.check_output(["git","-c","safe.directory=*","-C",sys.argv[1]+"/"+s,
    "rev-parse","--verify","HEAD"],env={"PATH":os.defpath,"GIT_NO_LAZY_FETCH":"1"},timeout=10).decode().strip()
    for s in sys.argv[2:]}))
"""
SNAPSHOT = """
import sqlite3,sys
source=sqlite3.connect("file:/app/health/health.sqlite3?mode=ro",uri=True)
db=sqlite3.connect(":memory:")
source.backup(db)
sys.stdout.buffer.write(db.serialize())
"""
RESTORED_KEYS = """
import json,ssl,sys
from cryptography.fernet import Fernet
keys,trust,records = json.load(sys.stdin)
ciphers = {name:Fernet(value.encode("ascii")) for name,value in keys.items()}
if trust:
    ssl.create_default_context(cadata=trust)
for name, ciphertext in records:
    ciphers[name].decrypt(ciphertext.encode("ascii"))
"""
HEALTH_CHECK = """
import sqlite3,sys
db=sqlite3.connect(":memory:")
db.deserialize(sys.stdin.buffer.read())
assert db.execute("PRAGMA quick_check").fetchone()[0]=="ok"
assert db.execute("SELECT COUNT(*) FROM state").fetchone()[0]==1
"""
EXTRACT = """
import os,tarfile,sys
os.mkdir("/tmp/feeds")
with tarfile.open(fileobj=sys.stdin.buffer,mode="r|*") as archive:
    archive.extractall("/tmp/feeds",filter="data")
""" + HEADS


def ensure(ok):
    if not ok:
        raise ValueError("Check failed")


def local(cmd, *, content=None, timeout=120):
    return sp.run(cmd,input=content,check=True,stdout=sp.PIPE,stderr=sp.DEVNULL,
                  timeout=timeout,cwd=ROOT).stdout


def secure_directory(path):
    ensure(path.is_absolute() and path.resolve()==path and not path.is_relative_to(ROOT))
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=path.stat()
    ensure(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode & 0o077)


def initialize():
    secure_directory(VAULT)
    secure_directory(KEY.parent)
    if not KEY.exists():
        ensure(not any(VAULT.iterdir()))
        with KEY.open("xb") as f:
            f.write(secrets.token_hex(48).encode()+b"\n")
        print("Created the host recovery key. Escrow a protected copy separately before relying on backups.")
    check_key()


def check_key():
    ensure(KEY.resolve()==KEY and not KEY.is_relative_to(VAULT))
    s=KEY.stat()
    ensure(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode & 0o077 and 48<=s.st_size<=256)


def crypto():
    return ["gpg","--batch","--quiet","--no-symkey-cache","--pinentry-mode","loopback",
            "--passphrase-file",str(KEY)]


def encrypt(path, value):
    """Use a private stream, without intermediate cleartext archives."""
    args=crypto()+["--cipher-algo","AES256","--compress-algo","none","--output",str(path),"--symmetric"]
    if isinstance(value,bytes):
        local(args,content=value)
    else:
        with sp.Popen(value,stdout=sp.PIPE,stderr=sp.DEVNULL,cwd=ROOT) as source:
            try:
                sp.run(args,stdin=source.stdout,check=True,stderr=sp.DEVNULL,timeout=21600)
            finally:
                source.stdout.close()
            ensure(source.wait()==0)
    ensure(path.stat().st_size>0)


def decrypt(path, consumer=None):
    ensure(path.is_file() and not path.is_symlink())
    cmd=crypto()+["--decrypt",str(path)]
    if not consumer:
        ensure(path.stat().st_size<8*1024*1024)
        return local(cmd)
    with sp.Popen(cmd,stdout=sp.PIPE,stderr=sp.DEVNULL,cwd=ROOT) as source:
        try:
            result=sp.run(consumer,stdin=source.stdout,stdout=sp.PIPE,stderr=sp.DEVNULL,
                          cwd=ROOT,timeout=21600,check=True)
        finally:
            source.stdout.close()
        ensure(source.wait()==0)
        return result.stdout


def digest(path):
    result=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            result.update(chunk)
    return result.hexdigest()


def config():
    output=io.BytesIO()
    with tarfile.open(fileobj=output,mode="w") as archive:
        for rel in (".env","compose.yaml","VERSION","docker/ai-trust/ca.crt","docker/matrix-trust/ca.crt"):
            path=ROOT/rel
            if rel.endswith(".crt") and not path.exists():
                continue
            ensure(path.resolve()==path and path.is_file() and path.stat().st_size<=2**20)
            archive.add(path,arcname=rel,recursive=False)
    return output.getvalue()


def validate_config(blob):
    with tarfile.open(fileobj=io.BytesIO(blob),mode="r:") as archive:
        required={".env","compose.yaml","VERSION"}
        trust={"docker/ai-trust/ca.crt","docker/matrix-trust/ca.crt"}
        names=archive.getnames()
        ensure(required<=set(names)<=required|trust and len(names)==len(set(names)))
        ensure(all(x.isfile() and x.size<=2**20 for x in archive))
        entries = archive.extractfile(".env").read().splitlines()
        keys={}
        required_keys = ["DJANGO_SECRET_KEY", "POSTGRES_PASSWORD", "AI_SECRET_KEY", "NOTIFY_SECRET_KEY",
                         "FERNET_KEY", "AIRFLOW_SECRET_KEY", "PUBLIC_URL"]
        # Retain compatibility with older Airflow 2 archives. The Airflow 3
        # session signing key belongs to the archive, never the restore test.
        compose = archive.extractfile("compose.yaml").read()
        if b"AIRFLOW_JWT_SECRET" in compose or any(row.startswith(b"AIRFLOW_JWT_SECRET=") for row in entries):
            required_keys.append("AIRFLOW_JWT_SECRET")
        for key in required_keys:
            values=[row.partition(b"=")[2].strip() for row in entries if row.startswith(key.encode()+b"=")]
            ensure(len(values)==1 and values[0])
            if key in ("AI_SECRET_KEY","NOTIFY_SECRET_KEY","FERNET_KEY"):
                keys[key]=values[0].decode("ascii").strip("\"'")
        # Installations without the optional Matrix sender have no such key.
        values=[row.partition(b"=")[2].strip() for row in entries if row.startswith(b"MATRIX_SECRET_KEY=")]
        ensure(len(values)<=1)
        if values and values[0]:
            keys["MATRIX_SECRET_KEY"]=values[0].decode("ascii").strip("\"'")
        ca="\n".join(archive.extractfile(name).read().decode("ascii") for name in sorted(trust&set(names)))
        return keys,ca


def feeds():
    data=json.loads(local(WEB+["-c",HEADS,"/app/repositories",*FEEDS]))
    ensure(set(data)==set(FEEDS) and all(re.fullmatch("[0-9a-f]{40,64}",v) for v in data.values()))
    return data


def available(size, path=VAULT):
    ensure(shutil.disk_usage(path).free > size+GIB)


def backup(folder, mode):
    global STAGE
    STAGE="space"
    dbsize=int(local(EXEC+["postgres","psql","-X","-U","opencve","-d","opencve",
                                    "-Atc","select pg_database_size(current_database())"]))
    feedsize=0
    if mode=="full":
        feedsize=int(local(EXEC+["webserver","du","-sk","/app/repositories"],timeout=1200).split()[0])*1024
    available(2*dbsize+2*feedsize)
    STAGE="configuration"
    local(COMPOSE+["config","--quiet"])
    settings=config()
    validate_config(settings)
    revisions=feeds()
    with tempfile.TemporaryDirectory(dir=VAULT,prefix=".work-") as tmp:
        temp=Path(tmp)
        encrypt(temp/"config.gpg",settings)
        encrypt(temp/"health.gpg",WEB+["-c",SNAPSHOT])
        STAGE="database"
        encrypt(temp/"database.gpg",EXEC+["postgres","pg_dump","-U","opencve","-d","opencve",
                                         "-Fc","--no-owner","--no-acl","--lock-wait-timeout=30s"])
        STAGE="feeds"
        if mode=="full":
            encrypt(temp/"feeds.gpg",EXEC+["webserver","tar","-C","/app/repositories","-cf","-",*FEEDS])
        ensure(feeds()==revisions)
        STAGE="integrity"
        ensure(config()==settings)
        manifest=dict(backup=folder.name,mode=mode,heads=revisions,dbsize=dbsize,feedsize=feedsize,
                      files={p.name:digest(p) for p in temp.iterdir()})
        encrypt(temp/"manifest.gpg",json.dumps(manifest,sort_keys=True).encode())
        ensure(json.loads(decrypt(temp/"manifest.gpg"))==manifest)
        ensure(not folder.exists())
        temp.rename(folder)
    return sum(f.stat().st_size for f in folder.iterdir())


def image(name):
    container=local(COMPOSE+["ps","-q",name]).decode().strip()
    ensure(re.fullmatch("[a-f0-9]{12,64}",container))
    result=local(["docker","inspect","--format","{{.Image}}",container]).decode().strip()
    ensure(re.fullmatch("sha256:[a-f0-9]{64}",result))
    return result


def isolated(image_id):
    return ["docker","run","--rm","--network","none","--pull","never","-i",
            "--cap-drop","ALL","--security-opt","no-new-privileges",image_id,"python","-c"]


def verify(folder):
    global STAGE
    STAGE="integrity"
    ensure(folder.resolve()==folder and folder.is_dir())
    m=json.loads(decrypt(folder/"manifest.gpg"))
    names={"config.gpg","database.gpg","health.gpg"}
    ensure(m["backup"]==folder.name and m["mode"] in ("core","full"))
    if m["mode"]=="full":
        names.add("feeds.gpg")
    ensure(set(m["files"])==names and set(m["heads"])==set(FEEDS))
    for name in names:
        path=folder/name
        ensure(path.is_file() and not path.is_symlink() and digest(path)==m["files"][name])
    STAGE="space"
    available(3*m["dbsize"]+m["feedsize"],Path("/var/lib/docker") if Path("/var/lib/docker").exists() else VAULT)
    STAGE="configuration"
    keys,ca=validate_config(decrypt(folder/"config.gpg"))
    app=image("webserver")
    decrypt(folder/"health.gpg",isolated(app)+[HEALTH_CHECK])
    STAGE="feeds"
    if m["mode"]=="full":
        restored=json.loads(decrypt(folder/"feeds.gpg",isolated(app)+[EXTRACT,"/tmp/feeds",*FEEDS]))
        ensure(restored==m["heads"])
    else:
        for name,commit in m["heads"].items():
            ensure(re.fullmatch("[0-9a-f]{40,64}",commit))
            local(EXEC+["-e","GIT_NO_LAZY_FETCH=1","webserver","git","-c","safe.directory=*",
                        "-C","/app/repositories/"+name,"cat-file","-e",commit+"^{commit}"])
    STAGE="restore"
    instance="opencve-drill-"+uuid4().hex
    db=image("postgres")
    cid=local(["docker","run","--rm","--detach","--network","none","--pull","never","--name",instance,
               "-e","POSTGRES_HOST_AUTH_METHOD=trust","-e","POSTGRES_USER=opencve",
               "-e","POSTGRES_DB=opencve",db]).decode().strip()
    ensure(re.fullmatch("[a-f0-9]{64}",cid))
    try:
        # Only this newly created isolated container ID is ever used for a restore.
        for _ in range(90):
            try:
                local(["docker","exec",cid,"pg_isready","-U","opencve","-h","127.0.0.1","-d","opencve"])
                break
            except sp.CalledProcessError:
                time.sleep(1)
        else:
            raise TimeoutError
        decrypt(folder/"database.gpg",["docker","exec","-i",cid,"pg_restore","-U","opencve","-d","opencve",
                                       "--exit-on-error","--no-owner","--no-acl"])
        STAGE="validation"
        sql="""SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tablename IN
        ('opencve_organizations','opencve_projects','opencve_cves','auditlog_logentry',
         'dashboards_airun','dashboards_channel','dashboards_dispatch','django_migrations');
        SELECT count(*) FROM django_migrations WHERE app='dashboards' AND name='0010_analytics_reporting';
        SELECT count(*) FROM opencve_organizations;"""
        result=local(["docker","exec",cid,"psql","-X","-U","opencve","-d","opencve",
                      "-v","ON_ERROR_STOP=1","-Atc",sql]).splitlines()
        ensure(result[:2]==[b"8",b"1"] and int(result[2])>0)
        # Only the disposable database supplies ciphertext. Never pass keys as arguments or log them.
        sql="""SELECT json_build_array('AI_SECRET_KEY', credential) FROM dashboards_aiendpoint WHERE credential<>''
        UNION ALL SELECT json_build_array('AI_SECRET_KEY', pending) FROM dashboards_aiendpoint WHERE pending<>''
        UNION ALL SELECT json_build_array(CASE provider WHEN 'element' THEN 'MATRIX_SECRET_KEY' ELSE 'NOTIFY_SECRET_KEY' END,
            credential) FROM dashboards_channel WHERE credential<>'';"""
        rows=local(["docker","exec",cid,"psql","-X","-U","opencve","-d","opencve",
                    "-v","ON_ERROR_STOP=1","-Atc",sql]).splitlines()
        local(isolated(app)+[RESTORED_KEYS],content=json.dumps([keys,ca,[json.loads(row) for row in rows]]).encode())
    finally:
        local(["docker","rm","-f",cid])
    return sum((folder/n).stat().st_size for n in names|{"manifest.gpg"})


def run(opt):
    global STAGE
    import fcntl
    secure_directory(VAULT)
    check_key()
    ensure(shutil.which("gpg") and shutil.which("docker"))
    with (VAULT/".lock").open("a") as lock, tempfile.TemporaryDirectory(prefix="opencve-gpg-") as gpghome:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        os.environ["GNUPGHOME"]=gpghome
        cmd=CONTROL+["claim"]
        if opt.full:
            cmd+=["--full"]
        if opt.action!="poll":
            ensure(opt.org and (opt.action!="full" or opt.full))
            cmd+=["--org",opt.org,"--manual",opt.action]
        row=json.loads(local(cmd))
        if not row:
            return
        job=str(UUID(row["job"]))
        mode=row["mode"]
        ensure(mode in ("core","verify","full") and (mode!="full" or opt.full))
        start=time.monotonic()
        size=0
        try:
            if mode=="verify":
                size=verify(VAULT/str(UUID(row["source"])))
            else:
                size=backup(VAULT/job,mode)
            STAGE="complete"
        finally:
            args=CONTROL+["finish","--job",job,"--stage",STAGE,"--seconds",str(round(time.monotonic()-start)),
                          "--size",str(size)]
            local(args+(["--ok"] if STAGE=="complete" else []))
            print(mode,job,STAGE,size,"bytes")


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=("init","poll","core","full","verify"))
    parser.add_argument("--full",action="store_true",help="Allow full repository archives on this host")
    parser.add_argument("--org",help="Organization for an operator-initiated test")
    opt=parser.parse_args()
    os.umask(0o077)
    try:
        if opt.action=="init":
            initialize()
        else:
            run(opt)
    except Exception as exc:
        # Do not log environment values, process input or database errors to the journal.
        sys.exit(f"Recovery agent failed during {STAGE} ({type(exc).__name__}). Check the host and vault.")


if __name__=="__main__":
    main()
