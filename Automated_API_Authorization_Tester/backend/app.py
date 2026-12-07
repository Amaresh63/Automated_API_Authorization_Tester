import os, uuid
from pathlib import Path
from functools import wraps
from flask import Flask, request, jsonify, session, redirect, url_for, render_template
from scanner import scan_openapi

ROOT=Path(__file__).resolve().parent.parent
app=Flask(__name__,template_folder="../frontend",static_folder="../frontend/static")
app.secret_key=os.environ.get("APP_SECRET_KEY","change-this-local-demo-secret")
app.config["MAX_CONTENT_LENGTH"]=5*1024*1024
USER=os.environ.get("DEMO_USER","admin"); PASSWORD=os.environ.get("DEMO_PASSWORD","Admin@123")

def auth(f):
    @wraps(f)
    def w(*a,**k):
        if not session.get("user"): return jsonify(error="Authentication required"),401
        return f(*a,**k)
    return w

@app.get("/")
def home():
    return render_template("index.html",username=session["user"]) if session.get("user") else redirect(url_for("login"))
@app.get("/login")
def login(): return render_template("login.html")
@app.post("/api/login")
def do_login():
    d=request.get_json(silent=True) or {}
    if d.get("username")==USER and d.get("password")==PASSWORD:
        session["user"]=USER; return jsonify(ok=True)
    return jsonify(error="Invalid username or password"),401
@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)
@app.post("/api/scan")
@auth
def scan():
    d=request.get_json(silent=True) or {}
    if not d.get("spec_text") and not d.get("spec_url"): return jsonify(error="Provide an OpenAPI document or URL"),400
    if not d.get("base_url","").startswith(("http://","https://")): return jsonify(error="Enter a valid target base URL"),400
    try:
        result=scan_openapi(d.get("spec_text",""),d.get("spec_url",""),d["base_url"],d.get("bearer_token",""),
            d.get("invalid_token","invalid-token-for-test"),d.get("role_tokens",{}),d.get("object_ids",["1","2"]),
            min(max(int(d.get("timeout",8)),2),20),bool(d.get("verify_tls",True)))
        result["scan_id"]=str(uuid.uuid4())[:8]; return jsonify(result)
    except Exception as e: return jsonify(error=str(e)),400
@app.post("/api/upload")
@auth
def upload():
    f=request.files.get("file")
    if not f: return jsonify(error="Select a file"),400
    if not f.filename.lower().endswith((".yaml",".yml",".json")): return jsonify(error="Upload YAML or JSON"),400
    return jsonify(filename=f.filename,spec_text=f.read().decode("utf-8-sig"))
@app.get("/api/sample-spec")
@auth
def sample(): return jsonify(spec_text=(ROOT/"vulnerable_openapi_lab"/"openapi.yaml").read_text(encoding="utf-8"))
@app.get("/health")
def health(): return jsonify(status="ok")
if __name__=="__main__": app.run(host="127.0.0.1",port=5000,debug=True)
