# Automated API Authorization Vulnerability Tester

A local Flask application for authorized API security learning and testing.

## Requirements
- Python 3.10+
- Windows/macOS/Linux

## Run on Windows (VS Code terminal)
From the extracted project root:

```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python backend\app.py
```

If PowerShell blocks activation, use Command Prompt:
```bat
venv\Scripts\activate.bat
```

Open http://127.0.0.1:5000

**Demo login:** `admin` / `Admin@123`

Change the demo credentials before sharing the machine. In PowerShell, set these before starting the app:
```powershell
$env:DEMO_USER="yourname"
$env:DEMO_PASSWORD="a-strong-password"
$env:APP_SECRET_KEY="a-long-random-secret"
```

## Run the local vulnerable practice API
Open a second terminal at the project root:
```powershell
.\venv\Scripts\Activate.ps1
python vulnerable_openapi_lab\lab_api.py
```
Lab base URL: http://127.0.0.1:8000

In the dashboard:
1. Click **Load demo OpenAPI**.
2. Keep target URL `http://127.0.0.1:8000`.
3. Valid bearer token: `user-token`.
4. Role tokens: admin=`admin-token`, user=`user-token`, guest=`guest-token`.
5. Object IDs: `1,2`.
6. Run scan.

The lab deliberately contains insecure access control examples for practice:
- `/api/profile/{student_id}` has no per-user object ownership check (BOLA-style).
- `/api/admin/reports` does not enforce an admin role (BFLA-style).

## What this starter does
- Upload/paste OpenAPI JSON or YAML, or fetch a specification URL.
- Enumerate operations and send anonymous/invalid/optional valid bearer token probes.
- Compare supplied role tokens and try supplied object IDs on path parameters.
- Display results and download a JSON report.

## Safety and limitations
- Scan only systems you own or have explicit authorization to test.
- Safe-by-default: only GET, HEAD and OPTIONS are executed. POST/PUT/PATCH/DELETE are skipped.
- Keep the intentionally vulnerable lab bound to localhost. Do not expose it to a network.
- BOLA/BFLA outputs are heuristic leads, not proof. Validate using separate accounts, known ownership, and a documented role policy.
- Complex `$ref` resolution, OAuth, cookies, API keys, mTLS, request-body generation, pagination and deep response comparison are not implemented.
- This is an educational starter, not a substitute for a professional security assessment.
# This is the readme file