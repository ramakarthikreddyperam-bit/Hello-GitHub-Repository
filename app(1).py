"""
Patient Flow Management System - prototype
Stack: Python Flask + SQLite (swap to MySQL later) + Bootstrap (CDN)

Run:   pip install flask
       python app.py
Open:  http://127.0.0.1:5000

Demo logins (fictional test accounts - change before any real use):
  admin / admin123        reception / recep123    nurse / nurse123
  doctor / doctor123      lab / lab123            pharmacy / pharm123
"""
import os
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from jinja2 import DictLoader
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-in-production")
DATABASE = os.environ.get("PFMS_DB", "patient_flow.db")

ROLES = ["receptionist", "nurse", "doctor", "service", "admin"]


# --------------------------------------------------------------------------
# Database helpers
# --------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query(sql, args=(), one=False):
    rows = get_db().execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


SCHEMA = """
CREATE TABLE IF NOT EXISTS department (
    department_id INTEGER PRIMARY KEY AUTOINCREMENT,
    department_name TEXT UNIQUE NOT NULL,
    code TEXT UNIQUE NOT NULL,
    location TEXT
);
CREATE TABLE IF NOT EXISTS staff (
    staff_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    department_id INTEGER REFERENCES department(department_id),
    login_id TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS patient (
    patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    date_of_birth TEXT,
    contact_number TEXT,
    address TEXT
);
CREATE TABLE IF NOT EXISTS visit (
    visit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    visit_code TEXT UNIQUE NOT NULL,
    patient_id INTEGER NOT NULL REFERENCES patient(patient_id),
    visit_date TEXT NOT NULL,
    token_number TEXT,
    current_department_id INTEGER REFERENCES department(department_id),
    current_status TEXT NOT NULL DEFAULT 'Registered',
    last_updated TEXT
);
CREATE TABLE IF NOT EXISTS queue (
    queue_id INTEGER PRIMARY KEY AUTOINCREMENT,
    visit_id INTEGER NOT NULL REFERENCES visit(visit_id),
    department_id INTEGER NOT NULL REFERENCES department(department_id),
    queue_number INTEGER NOT NULL,
    token TEXT NOT NULL,
    queue_status TEXT NOT NULL DEFAULT 'Waiting',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS service_record (
    service_id INTEGER PRIMARY KEY AUTOINCREMENT,
    visit_id INTEGER NOT NULL REFERENCES visit(visit_id),
    queue_id INTEGER NOT NULL REFERENCES queue(queue_id),
    staff_id INTEGER NOT NULL REFERENCES staff(staff_id),
    service_type TEXT,
    start_time TEXT,
    end_time TEXT,
    status TEXT
);
"""


def init_db():
    db = sqlite3.connect(DATABASE)
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM department").fetchone()[0] == 0:
        depts = [("Triage", "TR", "Ground Floor"),
                 ("General Consultation", "GC", "Room 101"),
                 ("Laboratory", "LAB", "Block B"),
                 ("Pharmacy", "PH", "Ground Floor"),
                 ("Billing", "BL", "Reception Wing")]
        db.executemany("INSERT INTO department(department_name, code, location) "
                       "VALUES (?,?,?)", depts)
        ids = {r[0]: r[1] for r in db.execute(
            "SELECT code, department_id FROM department")}
        staff = [("System Admin", "admin", None, "admin", "admin123"),
                 ("Front Desk", "receptionist", None, "reception", "recep123"),
                 ("Nurse Asha", "nurse", ids["TR"], "nurse", "nurse123"),
                 ("Dr. Rao", "doctor", ids["GC"], "doctor", "doctor123"),
                 ("Lab Tech", "service", ids["LAB"], "lab", "lab123"),
                 ("Pharmacist", "service", ids["PH"], "pharmacy", "pharm123")]
        for name, role, dept, login, pw in staff:
            db.execute("INSERT INTO staff(name, role, department_id, login_id, "
                       "password_hash) VALUES (?,?,?,?,?)",
                       (name, role, dept, login, generate_password_hash(pw)))
    db.commit()
    db.close()


# --------------------------------------------------------------------------
# Authentication / role-based access
# --------------------------------------------------------------------------
@app.before_request
def load_user():
    g.user = None
    if "staff_id" in session:
        g.user = query("SELECT s.*, d.department_name FROM staff s "
                       "LEFT JOIN department d ON d.department_id = s.department_id "
                       "WHERE staff_id = ?", (session["staff_id"],), one=True)


def login_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            if roles and g.user["role"] not in roles:
                abort(403)                      # TC10: no permission -> denied
            return view(*args, **kwargs)
        return wrapped
    return decorator


def can_access_dept(dept_id):
    return g.user["role"] == "admin" or g.user["department_id"] == dept_id


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", msg="Access denied: you do not have "
                           "permission to open this page."), 403


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = query("SELECT * FROM staff WHERE login_id = ?",
                     (request.form["login_id"].strip(),), one=True)
        if user and check_password_hash(user["password_hash"],
                                        request.form["password"]):
            session.clear()
            session["staff_id"] = user["staff_id"]
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")      # TC02
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Core business logic
# --------------------------------------------------------------------------
def add_to_queue(visit_id, dept_id):
    """Generate a token and place the visit in the department's waiting queue."""
    dept = query("SELECT * FROM department WHERE department_id = ?",
                 (dept_id,), one=True)
    today = datetime.now().strftime("%Y-%m-%d")
    seq = query("SELECT COUNT(*) c FROM queue WHERE department_id = ? "
                "AND created_at LIKE ?", (dept_id, today + "%"), one=True)["c"] + 1
    token = f"{dept['code']}-{seq:03d}"
    qid = execute("INSERT INTO queue(visit_id, department_id, queue_number, token, "
                  "queue_status, created_at) VALUES (?,?,?,?, 'Waiting', ?)",
                  (visit_id, dept_id, seq, token, now()))
    execute("UPDATE visit SET current_department_id = ?, current_status = 'Waiting', "
            "last_updated = ? WHERE visit_id = ?", (dept_id, now(), visit_id))
    return qid, token


def create_visit(patient_id, dept_id):
    year = datetime.now().year
    seq = query("SELECT COUNT(*) c FROM visit WHERE visit_code LIKE ?",
                (f"V{year}-%",), one=True)["c"] + 1
    vid = execute("INSERT INTO visit(visit_code, patient_id, visit_date, "
                  "current_status, last_updated) VALUES (?,?,?, 'Registered', ?)",
                  (f"V{year}-{seq:03d}", patient_id, now(), now()))
    _qid, token = add_to_queue(vid, dept_id)
    execute("UPDATE visit SET token_number = ? WHERE visit_id = ?", (token, vid))
    return vid, token


def position_in_queue(q):
    """Number of patients waiting ahead of this queue entry (FIFO)."""
    return query("SELECT COUNT(*) c FROM queue WHERE department_id = ? AND "
                 "queue_status = 'Waiting' AND queue_id < ?",
                 (q["department_id"], q["queue_id"]), one=True)["c"]


# --------------------------------------------------------------------------
# Routes - dashboard & patients (receptionist)
# --------------------------------------------------------------------------
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required()
def dashboard():
    depts = query("SELECT d.*, (SELECT COUNT(*) FROM queue q WHERE q.department_id = "
                  "d.department_id AND q.queue_status = 'Waiting') AS waiting "
                  "FROM department d ORDER BY department_name")
    if g.user["role"] not in ("admin",):
        depts = [d for d in depts if d["department_id"] == g.user["department_id"]]
    return render_template("dashboard.html", depts=depts)


@app.route("/patients", methods=["GET", "POST"])
@login_required("receptionist", "admin")
def patients():
    if request.method == "POST":                                     # TC03
        name = request.form["name"].strip()
        if not name:
            flash("Patient name is required.", "danger")
        else:
            pid = execute("INSERT INTO patient(name, date_of_birth, contact_number, "
                          "address) VALUES (?,?,?,?)",
                          (name, request.form.get("dob"),
                           request.form.get("contact"), request.form.get("address")))
            flash(f"Patient registered with ID P{1000 + pid}.", "success")
            return redirect(url_for("patient_detail", pid=pid))
    q = request.args.get("q", "").strip()
    rows = []
    if q:                                                            # TC04
        like = f"%{q}%"
        digits = q.upper().lstrip("P")
        pid = int(digits) - 1000 if digits.isdigit() else -1
        rows = query("SELECT * FROM patient WHERE patient_id = ? OR name LIKE ? "
                     "OR contact_number LIKE ?", (pid, like, like))
    return render_template("patients.html", rows=rows, q=q)


@app.route("/patients/<int:pid>")
@login_required("receptionist", "admin")
def patient_detail(pid):
    p = query("SELECT * FROM patient WHERE patient_id = ?", (pid,), one=True)
    if p is None:
        abort(404)
    visits = query("SELECT v.*, d.department_name FROM visit v LEFT JOIN department d "
                   "ON d.department_id = v.current_department_id WHERE patient_id = ? "
                   "ORDER BY visit_id DESC", (pid,))
    depts = query("SELECT * FROM department ORDER BY department_name")
    return render_template("patient.html", p=p, visits=visits, depts=depts)


@app.route("/patients/<int:pid>/visit", methods=["POST"])
@login_required("receptionist", "admin")
def new_visit(pid):                                                  # TC05, TC06
    if query("SELECT 1 FROM patient WHERE patient_id = ?", (pid,), one=True) is None:
        abort(404)
    open_visit = query("SELECT 1 FROM visit WHERE patient_id = ? AND "
                       "current_status != 'Visit Closed'", (pid,), one=True)
    if open_visit:
        flash("This patient already has an open visit.", "warning")
        return redirect(url_for("patient_detail", pid=pid))
    _vid, token = create_visit(pid, int(request.form["department_id"]))
    flash(f"Visit created. Token: {token}", "success")
    return redirect(url_for("patient_detail", pid=pid))


# --------------------------------------------------------------------------
# Routes - department queues (nurse / doctor / service staff)
# --------------------------------------------------------------------------
@app.route("/queue/<int:dept_id>")
@login_required()
def queue_view(dept_id):
    if not can_access_dept(dept_id):
        abort(403)
    dept = query("SELECT * FROM department WHERE department_id = ?",
                 (dept_id,), one=True) or abort(404)
    base = ("SELECT q.*, v.visit_code, v.patient_id, p.name AS patient_name "
            "FROM queue q JOIN visit v ON v.visit_id = q.visit_id "
            "JOIN patient p ON p.patient_id = v.patient_id "
            "WHERE q.department_id = ? AND {cond} ORDER BY q.queue_id {order}")
    return render_template(
        "queue.html", dept=dept,
        waiting=query(base.format(cond="q.queue_status = 'Waiting'", order=""),
                      (dept_id,)),
        in_progress=query(base.format(cond="q.queue_status = 'In Progress'",
                                      order=""), (dept_id,)),
        others=query(base.format(
            cond="q.queue_status IN ('Completed','Referred') AND "
                 "date(q.created_at) = date('now','localtime')",
            order="DESC"), (dept_id,)),
        depts=query("SELECT * FROM department WHERE department_id != ? "
                    "ORDER BY department_name", (dept_id,)))


@app.route("/queue/<int:dept_id>/next", methods=["POST"])
@login_required()
def call_next(dept_id):                                              # TC07
    if not can_access_dept(dept_id):
        abort(403)
    q = query("SELECT * FROM queue WHERE department_id = ? AND "
              "queue_status = 'Waiting' ORDER BY queue_id LIMIT 1",
              (dept_id,), one=True)                                  # FIFO rule
    if q is None:
        flash("No patients are waiting.", "info")
    else:
        dept = query("SELECT department_name FROM department WHERE department_id = ?",
                     (dept_id,), one=True)
        execute("UPDATE queue SET queue_status = 'In Progress' WHERE queue_id = ?",
                (q["queue_id"],))
        execute("UPDATE visit SET current_status = 'In Progress', last_updated = ? "
                "WHERE visit_id = ?", (now(), q["visit_id"]))
        execute("INSERT INTO service_record(visit_id, queue_id, staff_id, "
                "service_type, start_time, status) VALUES (?,?,?,?,?, 'In Progress')",
                (q["visit_id"], q["queue_id"], g.user["staff_id"],
                 dept["department_name"], now()))
        flash(f"Now serving {q['token']}.", "success")
    return redirect(url_for("queue_view", dept_id=dept_id))


def _load_active_entry(qid):
    q = query("SELECT * FROM queue WHERE queue_id = ?", (qid,), one=True)
    if q is None:
        abort(404)
    if not can_access_dept(q["department_id"]):
        abort(403)
    if q["queue_status"] != "In Progress":
        abort(400, "Only a patient who is In Progress can be completed or referred.")
    return q


def _finish_service(q, status):
    execute("UPDATE queue SET queue_status = ? WHERE queue_id = ?",
            (status, q["queue_id"]))
    execute("UPDATE service_record SET end_time = ?, status = ? WHERE queue_id = ?",
            (now(), status, q["queue_id"]))


@app.route("/queue/entry/<int:qid>/complete", methods=["POST"])
@login_required()
def complete(qid):                                                   # TC09
    q = _load_active_entry(qid)
    _finish_service(q, "Completed")
    pending = query("SELECT 1 FROM queue WHERE visit_id = ? AND queue_status IN "
                    "('Waiting','In Progress')", (q["visit_id"],), one=True)
    if pending is None:
        execute("UPDATE visit SET current_status = 'Visit Closed', last_updated = ? "
                "WHERE visit_id = ?", (now(), q["visit_id"]))
        flash("Service completed and visit closed.", "success")
    else:
        flash("Service completed.", "success")
    return redirect(url_for("queue_view", dept_id=q["department_id"]))


@app.route("/queue/entry/<int:qid>/refer", methods=["POST"])
@login_required()
def refer(qid):                                                      # TC08
    q = _load_active_entry(qid)
    target = int(request.form["department_id"])
    if target == q["department_id"]:
        flash("Choose a different department.", "warning")
    else:
        _finish_service(q, "Referred")
        _qid, token = add_to_queue(q["visit_id"], target)
        flash(f"Patient referred. New token: {token}", "success")
    return redirect(url_for("queue_view", dept_id=q["department_id"]))


# --------------------------------------------------------------------------
# Public status check (patient) - shows NO personal details
# --------------------------------------------------------------------------
@app.route("/status", methods=["GET", "POST"])
def status():
    result = None
    if request.method == "POST":
        code = request.form["code"].strip().upper()
        row = query("SELECT v.*, d.department_name, d.location FROM visit v "
                    "LEFT JOIN department d ON d.department_id = v.current_department_id "
                    "WHERE v.visit_code = ? OR v.visit_id IN (SELECT visit_id FROM queue "
                    "WHERE token = ?)", (code, code), one=True)
        if row is None:
            flash("No visit found for that visit number / token.", "danger")
        else:
            q = query("SELECT * FROM queue WHERE visit_id = ? ORDER BY queue_id DESC "
                      "LIMIT 1", (row["visit_id"],), one=True)
            result = {"visit": row, "queue": q,
                      "ahead": position_in_queue(q) if q and
                      q["queue_status"] == "Waiting" else None}
    return render_template("status.html", result=result)


# --------------------------------------------------------------------------
# Administrator: staff, departments, reports
# --------------------------------------------------------------------------
@app.route("/admin", methods=["GET", "POST"])
@login_required("admin")
def admin():
    if request.method == "POST":
        form = request.form
        try:
            if form["kind"] == "department":
                execute("INSERT INTO department(department_name, code, location) "
                        "VALUES (?,?,?)", (form["name"], form["code"].upper(),
                                           form["location"]))
            elif form["kind"] == "staff" and form["role"] in ROLES:
                execute("INSERT INTO staff(name, role, department_id, login_id, "
                        "password_hash) VALUES (?,?,?,?,?)",
                        (form["name"], form["role"], form["department_id"] or None,
                         form["login_id"], generate_password_hash(form["password"])))
            flash("Saved.", "success")
        except sqlite3.IntegrityError:
            flash("That name / code / login already exists.", "danger")
    return render_template(
        "admin.html", roles=ROLES,
        staff=query("SELECT s.*, d.department_name FROM staff s LEFT JOIN department d "
                    "ON d.department_id = s.department_id ORDER BY role, name"),
        depts=query("SELECT * FROM department ORDER BY department_name"))


@app.route("/reports")
@login_required("admin")
def reports():
    today = datetime.now().strftime("%Y-%m-%d") + "%"
    return render_template(
        "reports.html",
        visits_today=query("SELECT COUNT(*) c FROM visit WHERE visit_date LIKE ?",
                           (today,), one=True)["c"],
        by_status=query("SELECT current_status, COUNT(*) c FROM visit "
                        "GROUP BY current_status"),
        per_dept=query("SELECT d.department_name, "
                       "SUM(q.queue_status='Waiting') waiting, "
                       "SUM(q.queue_status='In Progress') active, "
                       "SUM(q.queue_status IN ('Completed','Referred')) done "
                       "FROM department d LEFT JOIN queue q "
                       "ON q.department_id = d.department_id "
                       "GROUP BY d.department_id ORDER BY d.department_name"),
        avg_service=query("SELECT service_type, ROUND(AVG((julianday(end_time) - "
                          "julianday(start_time)) * 1440), 1) mins FROM service_record "
                          "WHERE end_time IS NOT NULL GROUP BY service_type"))


# --------------------------------------------------------------------------
# Templates (kept in-file so the project is a single runnable script)
# --------------------------------------------------------------------------
BADGE = ("{% set c = {'Waiting':'warning text-dark','In Progress':'primary',"
         "'Completed':'success','Referred':'info text-dark','Visit Closed':'secondary',"
         "'Registered':'light text-dark border'} %}")

TEMPLATES = {
    "base.html": """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Patient Flow Management System</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body class="bg-light">
<nav class="navbar navbar-dark bg-primary mb-4"><div class="container">
<a class="navbar-brand" href="{{ url_for('dashboard') }}">Patient Flow</a>
<div class="d-flex gap-3 align-items-center">
<a class="text-white" href="{{ url_for('status') }}">Check status</a>
{% if g.user %}<span class="text-white-50">{{ g.user.name }} ({{ g.user.role }})</span>
<a class="btn btn-sm btn-light" href="{{ url_for('logout') }}">Logout</a>{% endif %}
</div></div></nav>
<div class="container">
{% with msgs = get_flashed_messages(with_categories=true) %}{% for cat, m in msgs %}
<div class="alert alert-{{ cat }}">{{ m }}</div>{% endfor %}{% endwith %}
{% block body %}{% endblock %}
</div></body></html>""",

    "error.html": """{% extends 'base.html' %}{% block body %}
<div class="alert alert-danger">{{ msg }}</div>{% endblock %}""",

    "login.html": """{% extends 'base.html' %}{% block body %}
<div class="row justify-content-center"><div class="col-md-4"><div class="card p-4">
<h4 class="mb-3">Staff login</h4>
<form method="post">
<input class="form-control mb-2" name="login_id" placeholder="Username" required autofocus>
<input class="form-control mb-3" type="password" name="password" placeholder="Password" required>
<button class="btn btn-primary w-100">Login</button></form></div></div></div>
{% endblock %}""",

    "dashboard.html": """{% extends 'base.html' %}{% block body %}
<h4>Dashboard</h4>
<div class="mb-3">
{% if g.user.role in ('receptionist','admin') %}<a class="btn btn-primary" href="{{ url_for('patients') }}">Patients &amp; visits</a>{% endif %}
{% if g.user.role == 'admin' %}<a class="btn btn-outline-primary" href="{{ url_for('admin') }}">Manage users / departments</a>
<a class="btn btn-outline-primary" href="{{ url_for('reports') }}">Reports</a>{% endif %}
</div>
<div class="row g-3">{% for d in depts %}<div class="col-md-4"><div class="card"><div class="card-body">
<h6>{{ d.department_name }} <small class="text-muted">{{ d.location }}</small></h6>
<p class="display-6 mb-2">{{ d.waiting }} <small class="fs-6 text-muted">waiting</small></p>
{% if g.user.role != 'receptionist' %}<a class="btn btn-sm btn-primary" href="{{ url_for('queue_view', dept_id=d.department_id) }}">Open queue</a>{% endif %}
</div></div></div>{% endfor %}</div>{% endblock %}""",

    "patients.html": """{% extends 'base.html' %}{% block body %}
<div class="row g-4"><div class="col-md-6"><div class="card p-3">
<h5>Search patient</h5>
<form class="d-flex gap-2 mb-3"><input class="form-control" name="q" value="{{ q }}" placeholder="Patient ID (P1001), name or phone">
<button class="btn btn-secondary">Search</button></form>
{% if q and not rows %}<p class="text-muted">No matching patient.</p>{% endif %}
<ul class="list-group">{% for r in rows %}<li class="list-group-item">
<a href="{{ url_for('patient_detail', pid=r.patient_id) }}">P{{ 1000 + r.patient_id }} - {{ r.name }}</a>
</li>{% endfor %}</ul></div></div>
<div class="col-md-6"><div class="card p-3"><h5>Register new patient</h5>
<form method="post">
<input class="form-control mb-2" name="name" placeholder="Full name" required>
<input class="form-control mb-2" type="date" name="dob">
<input class="form-control mb-2" name="contact" placeholder="Contact number">
<textarea class="form-control mb-2" name="address" placeholder="Address"></textarea>
<button class="btn btn-primary">Register</button></form></div></div></div>{% endblock %}""",

    "patient.html": """{% extends 'base.html' %}{% block body %}""" + BADGE + """
<a href="{{ url_for('patients') }}">&larr; Back</a>
<div class="card p-3 my-3"><h5>P{{ 1000 + p.patient_id }} - {{ p.name }}</h5>
<div class="text-muted">DOB: {{ p.date_of_birth or '-' }} | Contact: {{ p.contact_number or '-' }} | {{ p.address or '' }}</div></div>
<div class="card p-3 mb-3"><h6>Create visit &amp; generate token</h6>
<form method="post" action="{{ url_for('new_visit', pid=p.patient_id) }}" class="d-flex gap-2">
<select class="form-select" name="department_id">{% for d in depts %}
<option value="{{ d.department_id }}">{{ d.department_name }}</option>{% endfor %}</select>
<button class="btn btn-primary text-nowrap">Create visit</button></form></div>
<h6>Visit history</h6>
<table class="table table-sm bg-white"><tr><th>Visit</th><th>Token</th><th>Department</th><th>Status</th><th>Updated</th></tr>
{% for v in visits %}<tr><td>{{ v.visit_code }}</td><td>{{ v.token_number }}</td><td>{{ v.department_name }}</td>
<td><span class="badge bg-{{ c[v.current_status] }}">{{ v.current_status }}</span></td><td>{{ v.last_updated }}</td></tr>{% endfor %}
</table>{% endblock %}""",

    "queue.html": """{% extends 'base.html' %}{% block body %}""" + BADGE + """
<div class="d-flex justify-content-between align-items-center mb-3">
<h4>{{ dept.department_name }} queue</h4>
<form method="post" action="{{ url_for('call_next', dept_id=dept.department_id) }}">
<button class="btn btn-success">Call next patient</button></form></div>

<h6>In progress</h6>
<table class="table bg-white"><tr><th>Token</th><th>Patient</th><th>Visit</th><th>Actions</th></tr>
{% for q in in_progress %}<tr><td>{{ q.token }}</td><td>{{ q.patient_name }}</td><td>{{ q.visit_code }}</td><td>
<form method="post" action="{{ url_for('complete', qid=q.queue_id) }}" class="d-inline">
<button class="btn btn-sm btn-success">Complete</button></form>
<form method="post" action="{{ url_for('refer', qid=q.queue_id) }}" class="d-inline-flex gap-1 ms-2">
<select name="department_id" class="form-select form-select-sm">{% for d in depts %}
<option value="{{ d.department_id }}">{{ d.department_name }}</option>{% endfor %}</select>
<button class="btn btn-sm btn-info">Refer</button></form></td></tr>
{% else %}<tr><td colspan="4" class="text-muted">Nobody in progress.</td></tr>{% endfor %}</table>

<h6>Waiting ({{ waiting|length }})</h6>
<table class="table bg-white"><tr><th>#</th><th>Token</th><th>Patient</th><th>Visit</th><th>Since</th></tr>
{% for q in waiting %}<tr><td>{{ loop.index }}</td><td>{{ q.token }}</td><td>{{ q.patient_name }}</td>
<td>{{ q.visit_code }}</td><td>{{ q.created_at }}</td></tr>
{% else %}<tr><td colspan="5" class="text-muted">Queue is empty.</td></tr>{% endfor %}</table>

<h6>Handled today</h6>
<table class="table table-sm bg-white"><tr><th>Token</th><th>Patient</th><th>Status</th></tr>
{% for q in others %}<tr><td>{{ q.token }}</td><td>{{ q.patient_name }}</td>
<td><span class="badge bg-{{ c[q.queue_status] }}">{{ q.queue_status }}</span></td></tr>{% endfor %}</table>
{% endblock %}""",

    "status.html": """{% extends 'base.html' %}{% block body %}""" + BADGE + """
<div class="row justify-content-center"><div class="col-md-6"><div class="card p-4">
<h5>Check your queue status</h5>
<form method="post" class="d-flex gap-2 mb-3">
<input class="form-control" name="code" placeholder="Visit number (V2026-001) or token (GC-001)" required>
<button class="btn btn-primary">Check</button></form>
{% if result %}{% set v = result.visit %}
<table class="table mb-0">
<tr><th>Visit</th><td>{{ v.visit_code }}</td></tr>
<tr><th>Token</th><td>{{ result.queue.token if result.queue else v.token_number }}</td></tr>
<tr><th>Status</th><td><span class="badge bg-{{ c[v.current_status] }}">{{ v.current_status }}</span></td></tr>
<tr><th>Go to</th><td>{{ v.department_name or '-' }} {% if v.location %}({{ v.location }}){% endif %}</td></tr>
{% if result.ahead is not none %}<tr><th>Patients ahead</th><td>{{ result.ahead }}</td></tr>{% endif %}
<tr><th>Last updated</th><td>{{ v.last_updated }}</td></tr></table>{% endif %}
</div></div></div>{% endblock %}""",

    "admin.html": """{% extends 'base.html' %}{% block body %}
<div class="row g-4"><div class="col-md-6"><div class="card p-3"><h5>Add staff</h5>
<form method="post"><input type="hidden" name="kind" value="staff">
<input class="form-control mb-2" name="name" placeholder="Full name" required>
<input class="form-control mb-2" name="login_id" placeholder="Login ID" required>
<input class="form-control mb-2" type="password" name="password" placeholder="Password" required>
<select class="form-select mb-2" name="role">{% for r in roles %}<option>{{ r }}</option>{% endfor %}</select>
<select class="form-select mb-2" name="department_id"><option value="">No department</option>
{% for d in depts %}<option value="{{ d.department_id }}">{{ d.department_name }}</option>{% endfor %}</select>
<button class="btn btn-primary">Add staff</button></form></div></div>
<div class="col-md-6"><div class="card p-3"><h5>Add department / service point</h5>
<form method="post"><input type="hidden" name="kind" value="department">
<input class="form-control mb-2" name="name" placeholder="Department name" required>
<input class="form-control mb-2" name="code" placeholder="Short code (e.g. XR)" required>
<input class="form-control mb-2" name="location" placeholder="Room / location">
<button class="btn btn-primary">Add department</button></form></div></div></div>
<h6 class="mt-4">Staff</h6>
<table class="table table-sm bg-white"><tr><th>Name</th><th>Login</th><th>Role</th><th>Department</th></tr>
{% for s in staff %}<tr><td>{{ s.name }}</td><td>{{ s.login_id }}</td><td>{{ s.role }}</td><td>{{ s.department_name or '-' }}</td></tr>{% endfor %}
</table>{% endblock %}""",

    "reports.html": """{% extends 'base.html' %}{% block body %}
<h4>Reports</h4><p>Visits created today: <strong>{{ visits_today }}</strong></p>
<div class="row"><div class="col-md-4"><h6>Visits by status</h6>
<table class="table table-sm bg-white">{% for r in by_status %}<tr><td>{{ r.current_status }}</td><td>{{ r.c }}</td></tr>{% endfor %}</table></div>
<div class="col-md-8"><h6>Department load</h6>
<table class="table table-sm bg-white"><tr><th>Department</th><th>Waiting</th><th>Active</th><th>Done</th></tr>
{% for r in per_dept %}<tr><td>{{ r.department_name }}</td><td>{{ r.waiting or 0 }}</td><td>{{ r.active or 0 }}</td><td>{{ r.done or 0 }}</td></tr>{% endfor %}</table>
<h6>Average service time (minutes)</h6>
<table class="table table-sm bg-white">{% for r in avg_service %}<tr><td>{{ r.service_type }}</td><td>{{ r.mins }}</td></tr>
{% else %}<tr><td class="text-muted">No completed services yet.</td></tr>{% endfor %}</table></div></div>
{% endblock %}""",
}
app.jinja_loader = DictLoader(TEMPLATES)


@app.context_processor
def inject_badges():
    return {"c": {"Waiting": "warning text-dark", "In Progress": "primary",
                  "Completed": "success", "Referred": "info text-dark",
                  "Visit Closed": "secondary", "Registered": "light text-dark border"}}


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
