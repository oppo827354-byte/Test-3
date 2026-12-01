import os, sqlite3, secrets, hashlib, hmac
from functools import wraps
from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

APP_SECRET = os.environ.get("APP_SECRET") or secrets.token_hex(32)
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
DB_PATH = os.environ.get("DB_PATH", "users.db")

app = Flask(__name__)
app.secret_key = APP_SECRET
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            device_id TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapper

@app.route("/", methods=["GET"])
def home():
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if not ADMIN_PASSWORD:
        return "Set ADMIN_PASSWORD environment variable before starting.", 500
    if request.method == "POST":
        provided = request.form.get("password", "")
        if hmac.compare_digest(provided, ADMIN_PASSWORD):
            session["admin"] = True
            return redirect(url_for("admin_dashboard"))
        flash("Incorrect admin password")
    return render_template("login.html")

@app.post("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))

@app.route("/admin", methods=["GET"])
@admin_required
def admin_dashboard():
    with db() as con:
        users = con.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    return render_template("dashboard.html", users=users)

@app.post("/admin/users/add")
@admin_required
def add_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not username or not password:
        flash("Username and password are required")
    else:
        try:
            with db() as con:
                con.execute("INSERT INTO users(username,password_hash) VALUES(?,?)",
                           (username, generate_password_hash(password)))
            flash("User added")
        except sqlite3.IntegrityError:
            flash("Username already exists")
    return redirect(url_for("admin_dashboard"))

@app.post("/admin/users/<int:user_id>/toggle")
@admin_required
def toggle_user(user_id):
    with db() as con:
        con.execute("UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?",
                   (user_id,))
    return redirect(url_for("admin_dashboard"))

@app.post("/admin/users/<int:user_id>/reset-device")
@admin_required
def reset_device(user_id):
    with db() as con:
        con.execute("UPDATE users SET device_id=NULL WHERE id=?", (user_id,))
    flash("Device binding reset")
    return redirect(url_for("admin_dashboard"))

@app.post("/api/v1/login")
def api_login():
    """New example login endpoint. Client request: JSON {username,password,device_id}."""
    data = request.get_json(silent=True) or {}
    username, password = data.get("username", ""), data.get("password", "")
    device_id = data.get("device_id", "")
    if not username or not password or not device_id:
        return jsonify(ok=False, error="missing_fields"), 400
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            return jsonify(ok=False, error="invalid_credentials"), 401
        if not user["active"]:
            return jsonify(ok=False, error="account_disabled"), 403
        if user["device_id"] and user["device_id"] != device_id:
            return jsonify(ok=False, error="device_mismatch"), 403
        if not user["device_id"]:
            con.execute("UPDATE users SET device_id=? WHERE id=?", (device_id, user["id"]))
    # Replace with a signed, expiring token before production use.
    return jsonify(ok=True, message="authenticated")

@app.get("/api/v1/health")
def health():
    return jsonify(ok=True, service="new-backend")

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
