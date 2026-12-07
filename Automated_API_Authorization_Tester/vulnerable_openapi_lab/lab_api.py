from flask import Flask,jsonify,request
app=Flask(__name__)
TOKENS={"admin-token":"admin","user-token":"user","guest-token":"guest"}
STUDENTS={"1":{"id":1,"name":"Asha","grade":"A"},"2":{"id":2,"name":"Ravi","grade":"B"}}
def role(): return TOKENS.get(request.headers.get("Authorization","").replace("Bearer ",""))
@app.get("/health")
def health(): return jsonify(status="lab up")
@app.get("/api/public")
def public(): return jsonify(message="public endpoint")
@app.get("/api/profile/<student_id>")
def profile(student_id):
    if not role(): return jsonify(error="authentication required"),401
    return jsonify(STUDENTS.get(student_id,{"error":"not found"}))
@app.get("/api/admin/reports")
def reports():
    if not role(): return jsonify(error="authentication required"),401
    return jsonify(reports=["internal-report-1","internal-report-2"])
@app.get("/api/account")
def account():
    if not role(): return jsonify(error="authentication required"),401
    return jsonify(role=role(),message="authenticated")
if __name__=="__main__": app.run(host="127.0.0.1",port=8000,debug=True)
