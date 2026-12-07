import json,re,requests,yaml
from urllib.parse import urlparse

def load_spec(text,url):
    if url:
        if urlparse(url).scheme not in ("http","https"): raise ValueError("Spec URL must use HTTP/HTTPS")
        r=requests.get(url,timeout=10); r.raise_for_status(); text=r.text
    try: doc=json.loads(text)
    except Exception: doc=yaml.safe_load(text)
    if not isinstance(doc,dict) or not isinstance(doc.get("paths"),dict): raise ValueError("Invalid OpenAPI document: paths is missing")
    return doc

def ops(doc):
    out=[]
    for path,item in doc["paths"].items():
        if not isinstance(item,dict): continue
        for method,op in item.items():
            if method.lower() in ("get","head","options","post","put","patch","delete") and isinstance(op,dict):
                out.append({"path":path,"method":method.upper(),"summary":op.get("summary",""),
                            "operation_id":op.get("operationId",""),"security":op.get("security",doc.get("security",[]))})
    return out

def url_for(base,path,obj=None):
    if obj is not None: path=re.sub(r"\\{[^}]+\\}",str(obj),path)
    if "{" in path or "}" in path: return None
    return base.rstrip("/")+"/"+path.lstrip("/")

def probe(url,method,token,timeout,verify):
    h={"Accept":"application/json, */*"}
    if token: h["Authorization"]="Bearer "+token
    try:
        r=requests.request(method,url,headers=h,timeout=timeout,verify=verify,allow_redirects=False)
        return {"status":r.status_code,"length":len(r.content),"sample":r.text[:180].replace("\\n"," "),"error":None}
    except requests.RequestException as e: return {"status":None,"length":0,"sample":"","error":str(e)}

def scan_openapi(text,spec_url,base,valid,invalid,roles,ids,timeout,verify):
    doc=load_spec(text,spec_url); operations=ops(doc); findings=[]; endpoints=[]; skipped=[]
    ids=[str(x) for x in (ids or ["1","2"])][:4]
    for op in operations:
        ep=f'{op["method"]} {op["path"]}'
        if op["method"] not in ("GET","HEAD","OPTIONS"):
            skipped.append({"endpoint":ep,"reason":"Non-safe method skipped"}); continue
        u=url_for(base,op["path"])
        if not u:
            skipped.append({"endpoint":ep,"reason":"Unresolved path parameter"}); continue
        anon=probe(u,op["method"],"",timeout,verify); bad=probe(u,op["method"],invalid,timeout,verify)
        good=probe(u,op["method"],valid,timeout,verify) if valid else None
        row={"endpoint":ep,"summary":op["summary"],"anonymous":anon,"invalid_token":bad,"valid_token":good}
        if op["security"] and anon["status"] and 200<=anon["status"]<300:
            findings.append({"severity":"High","category":"Authentication","title":"Potential unauthenticated access","detail":"OpenAPI declares security, but anonymous request returned 2xx. Verify intended policy.","endpoint":ep,"evidence":f'HTTP {anon["status"]}'})
        if op["security"] and bad["status"] and 200<=bad["status"]<300:
            findings.append({"severity":"Medium","category":"Authentication","title":"Invalid token accepted","detail":"Invalid bearer token received 2xx. Verify authentication enforcement.","endpoint":ep,"evidence":f'HTTP {bad["status"]}'})
        if "{" in op["path"] and len(ids)>=2:
            u1=url_for(base,op["path"],ids[0]); u2=url_for(base,op["path"],ids[1])
            if u1 and u2:
                p1=probe(u1,op["method"],valid,timeout,verify); p2=probe(u2,op["method"],valid,timeout,verify)
                row["object_id_probes"]=[{"id":ids[0],**p1},{"id":ids[1],**p2}]
                if p1["status"] and p2["status"] and 200<=p1["status"]<300 and 200<=p2["status"]<300:
                    findings.append({"severity":"Info","category":"BOLA","title":"Two object IDs returned success","detail":"A lead only. Validate with separate accounts and known object ownership; 2xx alone does not prove BOLA.","endpoint":ep,"evidence":f'IDs {ids[0]} and {ids[1]} returned 2xx'})
        role_results={k:probe(u,op["method"],v,timeout,verify) for k,v in (roles or {}).items() if v}
        if len(role_results)>1:
            row["role_probes"]=role_results
            if all(x["status"] and 200<=x["status"]<300 for x in role_results.values()):
                findings.append({"severity":"Info","category":"BFLA","title":"Endpoint accessible to supplied roles","detail":"Compare this result with intended role policy; access by all roles may be expected.","endpoint":ep,"evidence":", ".join(role_results)})
        endpoints.append(row)
    counts={s:sum(f["severity"]==s for f in findings) for s in ("Critical","High","Medium","Low","Info")}
    return {"title":doc.get("info",{}).get("title","OpenAPI API"),"openapi_version":doc.get("openapi",doc.get("swagger","Unknown")),
        "target":base,"total_operations":len(operations),"tested_operations":len(endpoints),"skipped_operations":skipped,
        "endpoints":endpoints,"findings":findings,"counts":counts,
        "notice":"Only GET/HEAD/OPTIONS were executed. BOLA/BFLA are heuristic leads requiring authorized manual validation."}
