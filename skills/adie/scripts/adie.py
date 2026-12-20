#!/usr/bin/env python3
"""ADIE local preview: explicit, bounded operations; no arbitrary shell executor."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import datetime as dt
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

VERSION = "1.0.0-preview"
ASSETS = Path(__file__).resolve().parents[1] / "assets"
SKIP = {".git", ".adie", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build", "vendor", ".terraform"}
REGION = re.compile(r"^[a-z]{2}(?:-[a-z0-9]+)+-\d+$")
SLUG = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ACCOUNT = re.compile(r"^\d{12}$")
PROFILE = re.compile(r"^[A-Za-z0-9_.@+=-]{1,128}$")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
PROTECTED = re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk_live_[A-Za-z0-9]+")
TYPES = {"aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_bucket_ownership_controls", "aws_s3_bucket_versioning", "aws_s3_bucket_server_side_encryption_configuration", "aws_cloudfront_origin_access_control", "aws_cloudfront_distribution", "aws_s3_bucket_policy"}
class Refusal(Exception): pass

def require(ok, msg):
    if not ok: raise Refusal(msg)

def now(): return dt.datetime.now(dt.timezone.utc)
def digest(data): return hashlib.sha256(data).hexdigest()
def canonical(obj): return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
def fingerprint(obj): return digest(canonical(obj))
def filehash(p):
    require(p.is_file() and not p.is_symlink(), f"Unsafe/missing file: {p.name}")
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1024*1024), b""): h.update(block)
    return h.hexdigest()

def read_json(p):
    require(p.is_file() and not p.is_symlink(), f"Missing or unsafe file: {p.name}")
    return json.loads(p.read_text(encoding="utf-8"))

def write_json(p, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    require(not p.is_symlink(), f"Unsafe symlink: {p.name}")
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".adie-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f: json.dump(obj, f, indent=2, sort_keys=True); f.write("\n")
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def output(obj): print(json.dumps(obj, indent=2, ensure_ascii=True, sort_keys=True))

def clean_env(config=None):
    # Explicit named profile, no ambient static keys, role, region or endpoint overrides.
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith(("AWS_", "TF_", "BOTO_", "GIT_CONFIG_"))}
    if config:
        env.update(AWS_PROFILE=config["profile"], AWS_REGION=config["region"], AWS_DEFAULT_REGION=config["region"],
                   AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
                   TF_IN_AUTOMATION="1", TF_INPUT="0")
    return env

def run(args, cwd=None, config=None, timeout=90):
    tool = shutil.which(args[0])
    require(tool, f"Missing tool: {args[0]}. Run doctor.")
    try:
        proc = subprocess.run([tool, *args[1:]], cwd=cwd, env=clean_env(config), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Refusal(f"{args[0]} timed out; reconcile before retrying.")
    # Do not print raw stderr: it may contain credentials, tokens or customer data.
    require(proc.returncode == 0, f"{args[0]} command failed (code {proc.returncode}). Review sanitized local diagnostics; do not retry blindly.")
    return proc.stdout

def aws(cfg, *args, timeout=90, json_result=True):
    raw = run(["aws", "--profile", cfg["profile"], "--region", cfg["region"], "--no-cli-pager", "--output", "json", *args], config=cfg, timeout=timeout)
    return json.loads(raw) if json_result and raw.strip() else ({} if json_result else raw)

def identity(cfg):
    response = aws(cfg, "sts", "get-caller-identity")
    require(response.get("Account") == cfg["account_id"], "AWS ACCOUNT MISMATCH: stop; confirm authorized profile.")
    arn = response.get("Arn", "")
    require(arn.startswith(("arn:aws:iam::", "arn:aws:sts::")) and not arn.endswith(":root"), "Only commercial AWS non-root identities supported.")
    require(f":{cfg['account_id']}:" in arn, "Caller ARN/account mismatch.")
    return {"account_id":response["Account"], "arn":arn, "region":cfg["region"], "profile":cfg["profile"]}

def validate_config(c):
    require(isinstance(c, dict), "Invalid config.")
    for key, regex in [("name", SLUG), ("account_id", ACCOUNT), ("region", REGION), ("profile", PROFILE), ("repository", REPO)]:
        require(isinstance(c.get(key), str) and regex.fullmatch(c[key]), f"Invalid config: {key}.")
    require(c.get("environment") in ("development","staging","production"), "Invalid environment.")
    require(c.get("mode") in ("new","existing"), "Invalid deployment mode.")
    require(c.get("currency") == "USD", "V1 estimates/limits use USD only.")
    require(type(c.get("monthly_limit")) in (int,float) and 0 < c["monthly_limit"] < 1e7, "Enter a positive approved monthly planning limit (USD).")
    if c.get("state_bucket"):
        require(BUCKET.fullmatch(c["state_bucket"]), "Invalid remote state bucket.")
    return c

class Project:
    def __init__(self, root):
        self.root = Path(root).expanduser().resolve()
        require(self.root.is_dir(), "Project directory does not exist.")
        self.dir = self.root / ".adie"
        require(not self.dir.is_symlink(), "Unsafe .adie symlink.")
        self.tf = self.dir / "terraform-static"
        require(not self.tf.is_symlink(), "Unsafe Terraform directory symlink.")
    @contextmanager
    def lock(self):
        self.dir.mkdir(mode=0o700,exist_ok=True)
        path=self.dir/"operation.lock"
        try: path.mkdir(mode=0o700)
        except FileExistsError: raise Refusal("Another operation or stale operation lock exists. Reconcile with administrator; never remove it blindly.")
        try: yield
        finally: path.rmdir()
    def p(self,n): return self.dir/n
    def config(self): return validate_config(read_json(self.p("project.json")))
    def save(self,n,obj): write_json(self.p(n),obj)
    def get(self,n): return read_json(self.p(n))
    def log(self, event, **kw):
        # No arbitrary command output, credentials or secret values.
        path=self.p("audit.jsonl")
        require(not path.is_symlink(), "Unsafe audit symlink.")
        with path.open("a",encoding="utf-8") as f: f.write(json.dumps({"at":now().isoformat(),"event":event,**kw})+"\n")
    def stage(self,n, **kw):
        self.save("state.json",{"stage":n,"at":now().isoformat(),**kw}); self.log(n,**kw)

def inspect(root):
    found=[]; frameworks=set(); databases=set(); env_names=set(); count=0; truncated=False
    for d, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in SKIP and not x.startswith(".") and not (Path(d)/x).is_symlink())
        for name in sorted(files):
            count+=1
            if count>6000: truncated=True; break
            p=Path(d)/name
            if p.is_symlink(): continue
            rel=p.relative_to(root).as_posix()
            if name in ("package.json","requirements.txt","pyproject.toml","Dockerfile","compose.yml","docker-compose.yml","docker-compose.yaml","serverless.yml","template.yaml","pom.xml","go.mod","Cargo.toml","index.html","Gemfile","composer.json","manage.py","schema.prisma","main.tf","cdk.json","Chart.yaml") or name.startswith(("next.config.","vite.config.")):
                found.append(rel)
                if name=="Dockerfile": frameworks.add("Docker")
                if name=="index.html": frameworks.add("HTML")
                if name.startswith("next.config."): frameworks.add("Next.js")
                if name.startswith("vite.config."): frameworks.add("Vite")
                if name in ("serverless.yml","template.yaml"): frameworks.add("Serverless")
                if name=="manage.py": frameworks.add("Django")
                if name=="pom.xml": frameworks.add("Java")
                if name=="go.mod": frameworks.add("Go")
                if name=="Cargo.toml": frameworks.add("Rust")
                if name=="Gemfile": frameworks.add("Ruby")
                if name=="composer.json": frameworks.add("PHP")
                if name in ("package.json","requirements.txt","pyproject.toml","schema.prisma") and p.stat().st_size<300000:
                    if name=="package.json":
                        try:
                            obj=json.loads(p.read_text(encoding="utf-8"))
                            deps=set(obj.get("dependencies",{}))|set(obj.get("devDependencies",{}))
                            for dep,label in {"next":"Next.js","react":"React","vite":"Vite","express":"Express","@nestjs/core":"NestJS","vue":"Vue","@angular/core":"Angular","mongoose":"MongoDB","mongodb":"MongoDB","pg":"PostgreSQL","mysql2":"MySQL","redis":"Redis"}.items():
                                if dep in deps: (databases if label in {"MongoDB","PostgreSQL","MySQL","Redis"} else frameworks).add(label)
                            frameworks.add("Node.js")
                        except (ValueError,TypeError,AttributeError): pass
                    else:
                        s=p.read_text(encoding="utf-8",errors="replace").lower()
                        for needle,label in {"fastapi":"FastAPI","django":"Django","flask":"Flask","torch":"PyTorch","tensorflow":"TensorFlow","psycopg":"PostgreSQL","postgresql":"PostgreSQL","pymongo":"MongoDB","mysql":"MySQL","redis":"Redis","sqlite":"SQLite","openai":"LLM integration","boto3":"AWS SDK"}.items():
                            if re.search(r"\b"+needle+r"\b",s): (databases if label in {"MongoDB","PostgreSQL","MySQL","Redis","SQLite"} else frameworks).add(label)
            # Only example-variable NAMES; do not read real .env.
            if name in (".env.example",".env.sample","env.example") and p.stat().st_size<100000:
                for line in p.read_text(encoding="utf-8",errors="replace").splitlines():
                    match=re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=",line)
                    if match: env_names.add(match.group(1))
        if truncated: break
    return {"frameworks":sorted(frameworks),"database_hints":sorted(databases),"manifest_paths":sorted(found),
            "example_env_names":sorted(env_names),"scan_truncated":truncated,"note":"Heuristic only; verify runtime, ports, workers, storage, build/output, migrations and traffic."}

def recommendation(info):
    f=set(info["frameworks"]); d=set(info["database_hints"])
    if f & {"PyTorch","TensorFlow"}: return ["SageMaker or EC2 GPU for model workloads; benchmark compute", "CPU ECS for lightweight inference if appropriate"]
    if f & {"Serverless"}: return ["Lambda + API Gateway; verify timeout, package size, state and workloads", "ECS if long-running"]
    if f & {"Next.js","FastAPI","Django","Flask","Express","NestJS","Java","Go","Rust","PHP","Ruby","Docker"} or d:
        return ["Containerized ECS Fargate + ALB; managed database where appropriate", "Lightsail/EC2 for small budgets with explicit ops ownership", "Amplify for supported Next.js frontend only"]
    if f & {"HTML","React","Vue","Angular","Vite"}: return ["S3 + CloudFront for verified static output only", "Amplify managed hosting"]
    return ["Unknown runtime: confirm application architecture before recommending services"]

def plan_object(cfg, info, args):
    require(args.estimate >= 0 and args.estimate <= cfg["monthly_limit"], "Estimate exceeds approved planning limit or is invalid.")
    try: date=dt.date.fromisoformat(args.priced_on)
    except ValueError: raise Refusal("Use ISO price evidence date YYYY-MM-DD.")
    require(0 <= (now().date()-date).days <= 30, "Price evidence must be no older than 30 days.")
    require(args.source.startswith(("https://calculator.aws/","https://aws.amazon.com/","https://docs.aws.amazon.com/")),"Use official AWS cost evidence URL.")
    require(len(args.assumptions.strip())>=20,"Record workload assumptions and recurring charges.")
    if args.pattern=="static":
        require(cfg["mode"]=="new", "Existing infrastructure: guided only, no automatic adoption.")
        require(not info["scan_truncated"], "Discovery incomplete; inspect manually.")
        require(not(set(info["frameworks"]) & {"Next.js","FastAPI","Django","Flask","Express","NestJS","Java","Go","PHP","Ruby","Rust","Serverless","Docker","TensorFlow","PyTorch"}) and not info["database_hints"], "Static automatic pattern refused: detected runtime/database. Use guided planning or independently isolate static frontend.")
        require(set(info["frameworks"]) & {"HTML","React","Vite","Vue","Angular"}, "Static output not detected.")
    return {"config_fingerprint":fingerprint(cfg),"pattern":args.pattern,"recommendations":recommendation(info),
            "inspection":info,"cost":{"estimate_usd":args.estimate,"limit_usd":cfg["monthly_limit"],"priced_on":args.priced_on,"source":args.source,"assumptions":args.assumptions,"warning":"Planning estimate, not a cap or verified bill."},"created":now().isoformat()}

def assert_plan(proj,cfg):
    plan=proj.get("plan.json")
    require(plan["config_fingerprint"]==fingerprint(cfg),"Project configuration changed: replan.")
    try: age=(now().date()-dt.date.fromisoformat(plan["cost"]["priced_on"])).days
    except ValueError: raise Refusal("Invalid pricing date.")
    require(0<=age<=30 and 0<=plan["cost"]["estimate_usd"]<=cfg["monthly_limit"],"Cost evidence expired or above limit.")
    require(plan["pattern"]=="static" and cfg["mode"]=="new","No executable path for this plan.")
    return plan

def template_files(tf):
    require(tf.is_dir() and not tf.is_symlink(), "Prepare Terraform first.")
    # Include .terraform.lock.hcl and every root config/variable file; disallow unexpected config from agents.
    files={}
    for p in sorted(tf.iterdir()):
        if p.name.endswith((".tf",".tf.json",".tfvars",".tfvars.json",".hcl")):
            require(p.is_file() and not p.is_symlink(),"Unsafe Terraform file.")
            require(p.name in {"main.tf","backend.tf","values.auto.tfvars.json",".terraform.lock.hcl"},"Unexpected Terraform configuration file.")
            files[p.name]=filehash(p)
    require(files.get("main.tf")==filehash(ASSETS/"terraform/static/main.tf"),"Template modified; require administrator review outside V1.")
    return files

def tf_run(proj,cfg,*args,timeout=600):
    return run(["terraform","-chdir="+str(proj.tf),*args],config=cfg,timeout=timeout)

def check_changes(doc):
    allowed=[]
    for entry in doc.get("resource_changes",[]):
        actions=entry.get("change",{}).get("actions",[])
        if entry.get("mode")=="data":
            require(actions in (["read"],["no-op"]),"Unexpected data action.")
            continue
        require(entry.get("mode")=="managed" and entry.get("type") in TYPES and actions in (["create"],["no-op"]),"Plan contains unsupported change; no deletion, replacement or update allowed.")
        if actions==["create"]: allowed.append(entry["address"])
    require(bool(allowed),"No new resource creation; existing or already applied. Reconcile first.")
    return sorted(allowed)

def backend_text(cfg):
    return ('terraform {\n  backend "s3" {\n'
            +f'    bucket = "{cfg["state_bucket"]}"\n'
            +f'    key = "adie/{cfg["name"]}/{cfg["environment"]}/terraform.tfstate"\n'
            +f'    region = "{cfg["region"]}"\n'
            +'    encrypt = true\n    use_lockfile = true\n'
            +f'    allowed_account_ids = ["{cfg["account_id"]}"]\n'
            +'  }\n}\n')

def verify_state_bucket(cfg):
    if not cfg.get("state_bucket"): return
    b=cfg["state_bucket"]
    args=("--bucket",b,"--expected-bucket-owner",cfg["account_id"])
    block=aws(cfg,"s3api","get-public-access-block",*args).get("PublicAccessBlockConfiguration",{})
    require(all(block.get(k) is True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")),"State bucket is missing public access controls.")
    require(aws(cfg,"s3api","get-bucket-versioning",*args).get("Status")=="Enabled","State bucket versioning required.")
    encryption=aws(cfg,"s3api","get-bucket-encryption",*args)
    require(bool(encryption.get("ServerSideEncryptionConfiguration",{}).get("Rules")),"State bucket encryption required.")
    loc=aws(cfg,"s3api","get-bucket-location",*args).get("LocationConstraint") or "us-east-1"
    require(loc==cfg["region"],"State bucket must be in configured region.")
    # Admin must independently audit key access and bucket policy.

def prepare_static(p,cfg,spa):
    assert_plan(p,cfg); require(not p.tf.exists(),"Terraform directory already exists; inspect/reconcile, do not overwrite.")
    require(cfg["environment"]=="development" or cfg.get("state_bucket"),"Staging/production require administrator-provisioned encrypted remote state bucket.")
    bucket=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(BUCKET.fullmatch(bucket),"Generated bucket name invalid; use shorter project name.")
    p.tf.mkdir(parents=True)
    shutil.copyfile(ASSETS/"terraform/static/main.tf",p.tf/"main.tf")
    write_json(p.tf/"values.auto.tfvars.json",{"account_id":cfg["account_id"],"region":cfg["region"],"project":cfg["name"],"environment":cfg["environment"],"bucket_name":bucket,"spa":spa})
    if cfg.get("state_bucket"):
        # State bucket must already exist, restricted, encrypted and versioned, in target region/account.
        (p.tf/"backend.tf").write_text(backend_text(cfg),encoding="utf-8")
    p.stage("STATIC_PREPARED",bucket=bucket)
    return {"terraform_directory":str(p.tf),"bucket":bucket,"state":"remote" if cfg.get("state_bucket") else "local sandbox only"}

def verify_tf_inputs(p,cfg):
    files=template_files(p.tf)
    v=read_json(p.tf/"values.auto.tfvars.json")
    expected={"account_id":cfg["account_id"],"region":cfg["region"],"project":cfg["name"],"environment":cfg["environment"],"bucket_name":f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"}
    require(all(v.get(k)==val for k,val in expected.items()) and set(v)==set(expected)|{"spa"} and type(v["spa"]) is bool,"Terraform variables do not match project.")
    backend=p.tf/"backend.tf"
    require(backend.exists()==bool(cfg.get("state_bucket")),"Backend configuration mismatch.")
    if backend.exists():
        require(backend.read_text(encoding="utf-8")==backend_text(cfg),"Unexpected backend configuration.")
    return files

def prepare_tf_plan(p,cfg):
    plan=assert_plan(p,cfg); ident=identity(cfg); verify_tf_inputs(p,cfg)
    verify_state_bucket(cfg)
    tf_run(p,cfg,"init","-input=false","-no-color")
    tf_run(p,cfg,"validate","-no-color")
    tf_run(p,cfg,"plan","-input=false","-no-color","-out=approved.tfplan")
    filehash(p.tf/"approved.tfplan")
    doc=json.loads(tf_run(p,cfg,"show","-json","approved.tfplan"))
    changes=check_changes(doc)
    record={"kind":"infra","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"files":verify_tf_inputs(p,cfg),"plan_file_sha256":filehash(p.tf/"approved.tfplan"),"changes":changes,"cost":plan["cost"],"created":now().isoformat()}
    p.save("infra-review.json",record); p.stage("INFRA_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Inspect full plan in trusted terminal; local record is not authorization."}

def safe_relative(p,root):
    rel=p.relative_to(root).as_posix()
    require(not any(part.startswith(".") for part in Path(rel).parts) and not any(ord(c)<32 for c in rel),"Hidden/control-character artifact path rejected.")
    require(not re.search(r"(?i)(?:^|/)(?:credentials|secrets?)(?:[./]|$)|\.(?:pem|key|p12|tfstate|tfplan|sqlite|db|map)$",rel),"Potential sensitive artifact rejected.")
    return rel

def manifest(root):
    require(root.is_dir() and not root.is_symlink(),"Invalid artifact root.")
    entries={}; total=0
    for d,dirs,files in os.walk(root,followlinks=False):
        for n in dirs:
            path=Path(d)/n; require(not path.is_symlink(),"Artifact symlink rejected."); safe_relative(path,root)
        for n in files:
            path=Path(d)/n; require(path.is_file() and not path.is_symlink(),"Nonregular or symlink artifact rejected.")
            rel=safe_relative(path,root); size=path.stat().st_size; total+=size
            require(size<=25*1024*1024 and total<=250*1024*1024 and len(entries)<5000,"Artifact exceeds V1 size limits.")
            data=path.read_bytes(); require(not PROTECTED.search(data),"Possible credential/private key in artifact; review and rebuild.")
            entries[rel]={"sha256":digest(data),"size":size}
    require("index.html" in entries and entries["index.html"]["size"]>0,"Artifact must contain nonempty index.html.")
    return dict(sorted(entries.items()))

def artifact_path(p,value):
    raw=Path(value)
    target=(p.root/raw) if not raw.is_absolute() else raw
    require(not target.is_symlink(),"Artifact symlink rejected.")
    for parent in target.parents:
        if parent == p.root: break
        require(not parent.is_symlink(),"Artifact ancestor symlink rejected.")
    target=target.resolve()
    require(target.is_relative_to(p.root) and target!=p.root and not target.is_relative_to(p.dir),"Use a dedicated build-output directory inside project, not its root or .adie.")
    return target

def verify_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    b=inv["bucket"]; d=inv["distribution_id"]
    require(b==f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}" and re.fullmatch(r"[A-Z0-9]{5,25}",d),"Unexpected resource identifiers.")
    tags=aws(cfg,"s3api","get-bucket-tagging","--bucket",b,"--expected-bucket-owner",cfg["account_id"])
    tag={t["Key"]:t["Value"] for t in tags.get("TagSet",[])}
    require(tag.get("ADIEProject")==cfg["name"] and tag.get("Environment")==cfg["environment"],"Bucket tags mismatch.")
    block=aws(cfg,"s3api","get-public-access-block","--bucket",b,"--expected-bucket-owner",cfg["account_id"]).get("PublicAccessBlockConfiguration",{})
    require(all(block.get(k) is True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")),"Public access protection incomplete.")
    version=aws(cfg,"s3api","get-bucket-versioning","--bucket",b,"--expected-bucket-owner",cfg["account_id"])
    require(version.get("Status")=="Enabled","Bucket versioning required.")
    dist=aws(cfg,"cloudfront","get-distribution","--id",d).get("Distribution",{})
    require(dist.get("ARN")==f"arn:aws:cloudfront::{cfg['account_id']}:distribution/{d}","Distribution account mismatch.")
    require(dist.get("DomainName")==inv["domain"] and re.fullmatch(r"[a-z0-9]+\.cloudfront\.net",inv["domain"]),"CloudFront domain mismatch.")
    dc=dist.get("DistributionConfig",{}); origins=dc.get("Origins",{}).get("Items",[])
    require(any(o.get("DomainName","").startswith(b+".s3.") and o.get("OriginAccessControlId") for o in origins),"CloudFront origin mismatch.")
    require(dc.get("Enabled") is True and dist.get("Status")=="Deployed","CloudFront not ready.")
    return inv

def prepare_release(p,cfg,artifact):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg); path=artifact_path(p,artifact)
    files=manifest(path)
    record={"kind":"release","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),"artifact":path.relative_to(p.root).as_posix(),"files":files,"cost":plan["cost"],"created":now().isoformat()}
    p.save("release-review.json",record); p.stage("RELEASE_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Review artifact for any sensitive content. Publishing replaces matching keys; old keys retained."}

def approve(p,cfg,kind):
    assert_plan(p,cfg); r=p.get(kind+"-review.json"); ident=identity(cfg)
    require(r["config"]==fingerprint(cfg) and r["identity"]==ident,"Review identity or config changed.")
    require(sys.stdin.isatty() and sys.stdout.isatty(),"Approval requires human interactive terminal; do not automate or pipe input.")
    fp=fingerprint(r); challenge=f"APPROVE {kind.upper()} {cfg['account_id']} {fp[:12]}"
    output({"kind":kind,"account":cfg["account_id"],"region":cfg["region"],"environment":cfg["environment"],"cost":r["cost"],"fingerprint":fp,"changes":r.get("changes"),"artifact":r.get("artifact"),"file_count":len(r.get("files",{}))})
    require(input("Human only: type "+challenge+" : ").strip()==challenge,"Approval declined.")
    p.save(kind+"-approval.json",{"review":fp,"approved_at":now().isoformat(),"nonce":secrets.token_hex(16)})
    p.log("LOCAL_APPROVAL_RECORDED",kind=kind,fingerprint=fp)
    return {"approved":kind,"expires_in_minutes":60}

def checked_review(p,cfg,kind):
    plan=assert_plan(p,cfg); r=p.get(kind+"-review.json"); a=p.get(kind+"-approval.json")
    require(r["kind"]==kind and r["config"]==fingerprint(cfg) and r["architecture"]==fingerprint(plan),"Review no longer matches plan/config.")
    require(r["identity"]==identity(cfg),"Identity changed.")
    require(a["review"]==fingerprint(r),"Approval does not match exact review.")
    age=(now()-dt.datetime.fromisoformat(a["approved_at"])).total_seconds()
    require(0<=age<=3600,"Approval expired.")
    return r

def consume(p,kind):
    p.p(kind+"-approval.json").unlink(); p.log("APPROVAL_CONSUMED",kind=kind)

def provision(p,cfg):
    r=checked_review(p,cfg,"infra"); verify_state_bucket(cfg)
    require(r["files"]==verify_tf_inputs(p,cfg) and r["plan_file_sha256"]==filehash(p.tf/"approved.tfplan"),"Terraform files or binary plan changed.")
    require(check_changes(json.loads(tf_run(p,cfg,"show","-json","approved.tfplan")))==r["changes"],"Plan review changed.")
    consume(p,"infra"); p.stage("PROVISIONING")
    try:
        tf_run(p,cfg,"apply","-input=false","-no-color","approved.tfplan",timeout=2400)
        o=json.loads(tf_run(p,cfg,"output","-json"))
        inv={"config":fingerprint(cfg),**{k:o[k]["value"] for k in ("bucket","distribution_id","domain")}}
        p.save("inventory.json",inv); verify_inventory(p,cfg); p.stage("PROVISIONED")
        return inv
    except Exception:
        p.stage("PROVISION_RECONCILE_REQUIRED"); raise

def deploy(p,cfg):
    r=checked_review(p,cfg,"release"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    path=artifact_path(p,r["artifact"]); require(manifest(path)==r["files"],"Artifact changed; prepare and approve again.")
    consume(p,"release"); p.stage("PUBLISHING")
    try:
        ordered=sorted(r["files"],key=lambda k:(k=="index.html",k))
        for key in ordered:
            source=path/key; require(not source.is_symlink() and filehash(source)==r["files"][key]["sha256"],"Artifact changed during publication.")
            data=source.read_bytes(); require(digest(data)==r["files"][key]["sha256"],"Artifact changed during read.")
            with tempfile.TemporaryDirectory(prefix="adie-upload-") as staging:
                snapshot=Path(staging)/"payload"; snapshot.write_bytes(data)
                aws(cfg,"s3api","put-object","--bucket",inv["bucket"],"--key",key,"--body",str(snapshot),"--expected-bucket-owner",cfg["account_id"],"--content-type",mimetypes.guess_type(key)[0] or "application/octet-stream","--cache-control","no-cache",timeout=120)
        invalidation=aws(cfg,"cloudfront","create-invalidation","--distribution-id",inv["distribution_id"],"--paths","/*")
        iid=invalidation["Invalidation"]["Id"]; aws(cfg,"cloudfront","wait","invalidation-completed","--distribution-id",inv["distribution_id"],"--id",iid,timeout=900)
        url="https://"+inv["domain"]+"/"
        with urllib.request.urlopen(url,timeout=25) as response:
            require(response.status==200 and response.geturl()==url and digest(response.read(25*1024*1024+1))==r["files"]["index.html"]["sha256"],"HTTPS content verification failed.")
        p.stage("VERIFIED_INDEX",url=url,invalidation=iid)
        return {"url":url,"verified":"HTTPS index bytes match approved build; manual browser/routes/assets tests still required.","invalidation":iid}
    except Exception:
        p.stage("RELEASE_RECONCILE_REQUIRED"); raise

def doctor():
    return {"version":VERSION,"python":sys.version.split()[0],"tools":{x:bool(shutil.which(x)) for x in ("aws","terraform","git","gh","docker","node","npm")},"note":"Presence only. Verify versions from trusted installers and authenticate separately."}

def init(p,a):
    require(not p.p("project.json").exists(),"Already initialized; review config before any change.")
    c=validate_config({"name":a.name,"account_id":a.account,"profile":a.profile,"region":a.region,"repository":a.repository,"environment":a.environment,"mode":a.mode,"currency":"USD","monthly_limit":a.budget,"state_bucket":a.state_bucket})
    ig=p.root/".gitignore"; require(not ig.is_symlink(),"Unsafe .gitignore.")
    old=ig.read_text(encoding="utf-8") if ig.exists() else ""
    if ".adie/" not in old.splitlines(): ig.write_text(old.rstrip()+"\n.adie/\n",encoding="utf-8")
    p.dir.mkdir(mode=0o700,exist_ok=True); p.save("project.json",c); p.stage("INITIALIZED"); return c

def report(p):
    result={"version":VERSION}
    for name in ("project","state","plan","inventory","discovery"):
        if p.p(name+".json").exists(): result[name]=p.get(name+".json")
    result["limitations"]="Local records, not live confirmation. Costs are user-supplied estimates. Review GitHub CI, external DNS, backups and browser tests separately."
    return result

def discover(p,c):
    ident=identity(c)
    res=aws(c,"resourcegroupstaggingapi","get-resources","--tag-filters","Key=ADIEProject,Values="+c["name"],"Key=Environment,Values="+c["environment"])
    info={"identity":ident,"tagged_arns":[x["ResourceARN"] for x in res.get("ResourceTagMappingList",[])],"complete":False,"note":"Tag-based regional discovery is incomplete; untagged, global and unsupported resources need separate review."}
    p.save("discovery.json",info); p.log("READ_ONLY_DISCOVERY"); return info

def github_check(p,c):
    # Only read the known target, not arbitrary remote URLs.
    local=run(["git","config","--get","remote.origin.url"],cwd=p.root).strip()
    match=re.fullmatch(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?",local)
    require(match and match[1].lower()==c["repository"].lower(),"Git origin is missing/mismatched or not a supported GitHub URL. Review with owner; do not change it automatically.")
    repo=json.loads(run(["gh","repo","view",c["repository"],"--json","nameWithOwner,visibility,defaultBranchRef,viewerPermission"],cwd=p.root))
    require(repo.get("nameWithOwner","").lower()==c["repository"].lower(),"GitHub repository mismatch.")
    branch=(repo.get("defaultBranchRef") or {}).get("name")
    return {"repository":repo["nameWithOwner"],"visibility":repo.get("visibility"),"default_branch":branch,"viewer_permission":repo.get("viewerPermission"),"origin_matches":True,"warning":"Read only; environment, branch protection and OIDC still require admin review."}

def github_template(p,c,a):
    gh=github_check(p,c)
    require(gh["default_branch"]=="main","V1 workflow assumes main; reviewed adaptation needed for other release branches.")
    inv=verify_inventory(p,c); identity(c)
    require(re.fullmatch(r"arn:aws:iam::"+c["account_id"]+r":role/[A-Za-z0-9_+=,.@/-]{1,128}",a.role),"Role must belong to configured account.")
    require(re.fullmatch(r"[A-Za-z0-9_./-]+",a.artifact) and ".." not in Path(a.artifact).parts and not a.artifact.startswith(("/", ".")),"Unsafe output directory.")
    wf=(ASSETS/"github/static-deploy.yml.txt").read_text(encoding="utf-8")
    for key,value in {"@ROLE@":a.role,"@REGION@":c["region"],"@ACCOUNT@":c["account_id"],"@BUCKET@":inv["bucket"],"@DIST@":inv["distribution_id"],"@DOMAIN@":inv["domain"],"@ENV@":c["environment"],"@ARTIFACT@":a.artifact,"@REPO@":c["repository"]}.items(): wf=wf.replace(key,value)
    dst=p.p("github-static-review.yml.txt"); dst.write_text(wf,encoding="utf-8")
    return {"review_only":str(dst),"note":"No GitHub settings modified. Administrator must independently configure OIDC role trust and protected environment, review pinned actions, artifact provenance and browser validation. See 06-github.md."}

def parser():
    pa=argparse.ArgumentParser(description=__doc__); pa.add_argument("--project",default="."); pa.add_argument("--version",action="version",version=VERSION); sub=pa.add_subparsers(dest="cmd",required=True)
    for cmd in ("doctor","inspect","discover","github-check","estimate","status","report","resume","audit","diagnose","optimize","provision","deploy","tf-plan","backup","rollback","stop","start","destroy","logs","update"): sub.add_parser(cmd)
    x=sub.add_parser("init")
    for k in ("name","account","profile","region","repository"): x.add_argument("--"+k,required=True)
    x.add_argument("--environment",choices=["development","staging","production"],required=True); x.add_argument("--mode",choices=["new","existing"],required=True); x.add_argument("--budget",type=float,required=True); x.add_argument("--state-bucket",default="")
    x=sub.add_parser("plan"); x.add_argument("--pattern",choices=["static","guided"],required=True); x.add_argument("--estimate",type=float,required=True); x.add_argument("--priced-on",required=True); x.add_argument("--source",required=True); x.add_argument("--assumptions",required=True)
    x=sub.add_parser("prepare-static"); x.add_argument("--spa",action="store_true")
    x=sub.add_parser("prepare-release"); x.add_argument("--artifact",required=True)
    x=sub.add_parser("approve"); x.add_argument("--kind",choices=["infra","release"],required=True)
    x=sub.add_parser("github-template"); x.add_argument("--role",required=True); x.add_argument("--artifact",required=True)
    return pa

def main(argv=None):
    a=parser().parse_args(argv)
    try:
        p=Project(a.project)
        if a.cmd=="doctor": result=doctor()
        elif a.cmd=="inspect": result=inspect(p.root)
        elif a.cmd=="init":
            with p.lock(): result=init(p,a)
        elif a.cmd=="report": result=report(p)
        else:
            c=p.config()
            if a.cmd=="discover":
                with p.lock(): result=discover(p,c)
            elif a.cmd=="plan":
                with p.lock():
                    plan=plan_object(c,inspect(p.root),a); p.save("plan.json",plan); p.stage("PLANNED"); result=plan
            elif a.cmd=="estimate": result=p.get("plan.json")["cost"]
            elif a.cmd=="prepare-static":
                with p.lock(): result=prepare_static(p,c,a.spa)
            elif a.cmd=="tf-plan":
                with p.lock(): result=prepare_tf_plan(p,c)
            elif a.cmd=="approve":
                with p.lock(): result=approve(p,c,a.kind)
            elif a.cmd=="provision":
                with p.lock(): result=provision(p,c)
            elif a.cmd=="prepare-release":
                with p.lock(): result=prepare_release(p,c,a.artifact)
            elif a.cmd=="deploy":
                with p.lock(): result=deploy(p,c)
            elif a.cmd=="github-check": result=github_check(p,c)
            elif a.cmd=="github-template":
                with p.lock(): result=github_template(p,c,a)
            elif a.cmd in ("status","resume","audit"):
                result={"identity":identity(c),"record":report(p),"action":"Read-only; reconcile externally before any retry."}
                if p.p("inventory.json").exists(): result["static_inventory_verified"]=verify_inventory(p,c)
            else:
                result={"status":"GUIDED_ONLY","task":a.cmd,"reference":"references/10-operations.md","action":"No resource mutation executed. Gather scoped evidence, propose reviewed remediation/admin handoff."}
        output(result); return 0
    except (Refusal, OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as e:
        print("ADIE refused or failed: "+(str(e) if isinstance(e,Refusal) else type(e).__name__)+". No automatic retry. Reconcile if an operation was in progress.",file=sys.stderr); return 2
if __name__=="__main__": raise SystemExit(main())
