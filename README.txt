AINCRAD CLIENT — NEW BACKEND STARTER

This is a separate starter backend/admin panel. It does NOT modify the uploaded APK
or restore deleted original server data.

Run on a computer/server:
  python -m venv .venv
  source .venv/bin/activate       # Windows: .venv\Scripts\activate
  pip install -r requirements.txt
  export ADMIN_PASSWORD='set-a-strong-password'
  export APP_SECRET='set-a-long-random-secret'
  python app.py

Open http://127.0.0.1:5000/admin/login

API example:
POST /api/v1/login
JSON: {"username":"demo","password":"demo-pass","device_id":"device-id"}
The response format is an example and may need to be adapted to the APK's exact
request/response protocol. The APK currently contains a private-network endpoint
10.18.32.87:8080/myApp/HelloWorld; this address is not a public hosted API.

Before production:
- Deploy behind HTTPS.
- Use an expiring signed token and validate it on protected endpoints.
- Add CSRF protection and rate limiting.
- Store secrets only in environment variables.
- Restrict admin access and back up the database.
