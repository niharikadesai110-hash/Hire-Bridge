import io, os, secrets, sqlite3
from functools import wraps
from flask import (Flask, g, render_template, request, redirect, url_for,
                   session, flash, abort, send_file)
from werkzeug.security import generate_password_hash, check_password_hash
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "db.sqlite")
PDF = os.path.join(BASE, "interview_details.pdf")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(16)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE,
  password TEXT, role TEXT, phone TEXT DEFAULT '', company TEXT DEFAULT '',
  skills TEXT DEFAULT '', education TEXT DEFAULT '', experience TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, employer_id INTEGER, title TEXT,
  location TEXT, type TEXT, salary TEXT, description TEXT, status TEXT DEFAULT 'Open');
CREATE TABLE IF NOT EXISTS applications(id INTEGER PRIMARY KEY, job_id INTEGER,
  user_id INTEGER, status TEXT DEFAULT 'Applied', date TEXT, time TEXT, venue TEXT,
  UNIQUE(job_id, user_id));
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

def q(sql, args=(), one=False):
    rows = db().execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows

def run(sql, args=()):
    db().execute(sql, args)
    db().commit()

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def init_db():
    con = sqlite3.connect(DB)
    con.executescript(SCHEMA)
    if not con.execute("SELECT 1 FROM users").fetchone():
        pw = generate_password_hash("demo123")
        con.executemany(
            "INSERT INTO users(name,email,password,role,phone,company,skills,education,experience)"
            " VALUES(?,?,?,?,?,?,?,?,?)", [
            ("Priya Nair", "hr@technova.com", pw, "employer", "9800000001", "TechNova", "", "", ""),
            ("Rahul Shah", "jobs@greenleaf.com", pw, "employer", "9800000002", "GreenLeaf Labs", "", "", ""),
            ("Asha Patil", "asha@example.com", pw, "seeker", "9800000003", "", "Python, Flask, SQL", "BCA", "Fresher"),
            ("Kiran Rao", "kiran@example.com", pw, "seeker", "9800000004", "", "HTML, CSS, JavaScript", "BE CSE", "1 year"),
            ("Meera Joshi", "meera@example.com", pw, "seeker", "9800000005", "", "Excel, Power BI", "BSc", "2 years")])
        con.executemany(
            "INSERT INTO jobs(employer_id,title,location,type,salary,description,status)"
            " VALUES(?,?,?,?,?,?,?)", [
            (1, "Python Developer", "Bengaluru", "Full-time", "₹6-8 LPA", "Build Flask APIs.", "Open"),
            (1, "Frontend Developer", "Pune", "Full-time", "₹5-7 LPA", "Create responsive interfaces.", "Open"),
            (1, "QA Intern", "Belagavi", "Internship", "₹15,000/month", "Test web applications.", "Closed"),
            (2, "Data Analyst", "Hubballi", "Full-time", "₹4-6 LPA", "Build reports and dashboards.", "Open"),
            (2, "UI Designer", "Remote", "Contract", "₹50,000/month", "Design product screens.", "Open")])
        con.executemany(
            "INSERT INTO applications(job_id,user_id,status,date,time,venue) VALUES(?,?,?,?,?,?)", [
            (1, 3, "Selected", "2027-01-15", "10:30", "TechNova Office, Bengaluru"),
            (2, 4, "Applied", None, None, None),
            (4, 5, "Applied", None, None, None),
            (1, 4, "Rejected", None, None, None)])
    con.commit()
    con.close()

@app.before_request
def load_user():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)
    g.user = q("SELECT * FROM users WHERE id=?", (session.get("uid"),), True)

def login_required(role=None):
    def deco(f):
        @wraps(f)
        def wrap(*a, **k):
            if not g.user:
                return redirect(url_for("login"))
            if role and g.user["role"] != role:
                abort(403)
            return f(*a, **k)
        return wrap
    return deco

@app.route("/")
def home():
    stats = q("""SELECT (SELECT COUNT(*) FROM jobs WHERE status='Open') jobs,
        (SELECT COUNT(*) FROM users WHERE role='employer') employers,
        (SELECT COUNT(*) FROM users WHERE role='seeker') seekers""", one=True)
    jobs = q("""SELECT j.*, u.company FROM jobs j JOIN users u ON u.id=j.employer_id
        WHERE status='Open' ORDER BY j.id DESC LIMIT 3""")
    return render_template("home.html", stats=stats, jobs=jobs)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        name, email = f["name"].strip(), f["email"].strip().lower()
        if not name or not email or len(f["password"]) < 6 or f["role"] not in ("employer", "seeker"):
            flash("Fill in all fields. Password needs 6+ characters.")
        elif q("SELECT 1 FROM users WHERE email=?", (email,), True):
            flash("That email is already registered. Please log in.")
        else:
            run("INSERT INTO users(name,email,password,role,company) VALUES(?,?,?,?,?)",
                (name, email, generate_password_hash(f["password"]), f["role"], f.get("company", "")))
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = q("SELECT * FROM users WHERE email=?", (request.form["email"].strip().lower(),), True)
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session["uid"] = u["id"]
            return redirect(url_for("dashboard"))
        flash("Wrong email or password.")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required()
def dashboard():
    if g.user["role"] == "employer":
        where, title = "j.employer_id=?", "Applications per job"
        bar = q("""SELECT j.title label, COUNT(a.id) n FROM jobs j
            LEFT JOIN applications a ON a.job_id=j.id WHERE j.employer_id=? GROUP BY j.id""", (g.user["id"],))
    else:
        where, title = "a.user_id=?", "Open jobs by location"
        bar = q("SELECT location label, COUNT(*) n FROM jobs WHERE status='Open' GROUP BY location")
    pie = q(f"""SELECT a.status label, COUNT(*) n FROM applications a
        JOIN jobs j ON j.id=a.job_id WHERE {where} GROUP BY a.status""", (g.user["id"],))
    pack = lambda rows: {"labels": [r["label"] for r in rows], "data": [r["n"] for r in rows]}
    return render_template("dashboard.html", bar=pack(bar), pie=pack(pie), title=title)

@app.route("/add", methods=["GET", "POST"])
@login_required("employer")
def add():
    if request.method == "POST":
        vals = [request.form[k].strip() for k in ("title", "location", "type", "salary", "description")]
        if all(vals):
            run("INSERT INTO jobs(employer_id,title,location,type,salary,description) VALUES(?,?,?,?,?,?)",
                (g.user["id"], *vals))
            flash("Job published.")
            return redirect(url_for("view"))
        flash("Fill in all fields.")
    return render_template("add.html")

@app.route("/view")
@login_required()
def view():
    s, loc = request.args.get("q", ""), request.args.get("location", "")
    sql = """SELECT j.*, u.company, a.status applied FROM jobs j JOIN users u ON u.id=j.employer_id
        LEFT JOIN applications a ON a.job_id=j.id AND a.user_id=?
        WHERE (j.title LIKE ? OR u.company LIKE ? OR j.description LIKE ?) AND j.location LIKE ?"""
    args = [g.user["id"], f"%{s}%", f"%{s}%", f"%{s}%", f"%{loc}%"]
    if g.user["role"] == "employer":
        sql += " AND j.employer_id=?"
        args.append(g.user["id"])
    jobs = q(sql + " ORDER BY j.id DESC", args)
    job_id = request.args.get("job", type=int)
    job, applicants = None, []
    if job_id and g.user["role"] == "employer":
        job = q("SELECT * FROM jobs WHERE id=? AND employer_id=?", (job_id, g.user["id"]), True) or abort(404)
        applicants = q("""SELECT a.*, u.name, u.email, u.phone, u.skills, u.education, u.experience
            FROM applications a JOIN users u ON u.id=a.user_id WHERE a.job_id=?""", (job_id,))
    return render_template("view.html", jobs=jobs, job=job, applicants=applicants)

@app.route("/apply/<int:job_id>", methods=["POST"])
@login_required("seeker")
def apply(job_id):
    q("SELECT 1 FROM jobs WHERE id=? AND status='Open'", (job_id,), True) or abort(404)
    run("INSERT OR IGNORE INTO applications(job_id,user_id) VALUES(?,?)", (job_id, g.user["id"]))
    flash("Application sent.")
    return redirect(url_for("view"))

@app.route("/status/<int:job_id>", methods=["POST"])
@login_required("employer")
def status(job_id):
    run("""UPDATE jobs SET status=CASE status WHEN 'Open' THEN 'Closed' ELSE 'Open' END
        WHERE id=? AND employer_id=?""", (job_id, g.user["id"]))
    return redirect(url_for("view"))

def application(app_id):
    return q("""SELECT a.*, j.title, j.employer_id, u.name, u.email, e.company, e.name hr, e.email hr_email
        FROM applications a JOIN jobs j ON j.id=a.job_id JOIN users u ON u.id=a.user_id
        JOIN users e ON e.id=j.employer_id WHERE a.id=?""", (app_id,), True) or abort(404)

def make_pdf(a):
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    c.setFillColorRGB(.08, .13, .24)
    c.rect(0, h - 90, w, 90, fill=1, stroke=0)
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(50, h - 55, f"{a['company']} - Interview Letter")
    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica", 12)
    y = h - 130
    for line in [f"Dear {a['name']},", "",
                 f"You have been selected for an interview for the position of {a['title']}.", "",
                 f"Date: {a['date']}", f"Time: {a['time']}", f"Venue / link: {a['venue']}", "",
                 "Please bring your resume, a photo ID and your certificates.", "",
                 "Regards,", a["hr"], a["hr_email"]]:
        for part in simpleSplit(line, "Helvetica", 12, w - 100) or [""]:
            c.drawString(50, y, part)
            y -= 20
    c.save()
    data = buf.getvalue()
    with open(PDF, "wb") as fh:
        fh.write(data)
    return data

@app.route("/decide/<int:app_id>", methods=["POST"])
@login_required("employer")
def decide(app_id):
    a = application(app_id)
    if a["employer_id"] != g.user["id"]:
        abort(403)
    f = request.form
    if f["action"] == "Selected":
        if not (f["date"] and f["time"] and f["venue"].strip()):
            flash("Add the interview date, time and venue to select a candidate.")
        else:
            run("UPDATE applications SET status='Selected',date=?,time=?,venue=? WHERE id=?",
                (f["date"], f["time"], f["venue"].strip(), app_id))
            make_pdf(application(app_id))
            flash("Candidate selected. Interview letter created.")
    else:
        run("UPDATE applications SET status='Rejected' WHERE id=?", (app_id,))
    return redirect(url_for("view", job=a["job_id"]))

@app.route("/pdf/<int:app_id>")
@login_required("seeker")
def pdf(app_id):
    a = application(app_id)
    if a["user_id"] != g.user["id"] or a["status"] != "Selected":
        abort(403)
    return send_file(io.BytesIO(make_pdf(a)), mimetype="application/pdf",
                     as_attachment=True, download_name="interview_details.pdf")

@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    if request.method == "POST":
        keys = ("name", "phone", "company", "skills", "education", "experience")
        run(f"UPDATE users SET {','.join(k + '=?' for k in keys)} WHERE id=?",
            [request.form.get(k, g.user[k]).strip() for k in keys] + [g.user["id"]])
        flash("Profile saved.")
        return redirect(url_for("profile"))
    apps = q("""SELECT a.*, j.title, u.company FROM applications a JOIN jobs j ON j.id=a.job_id
        JOIN users u ON u.id=j.employer_id WHERE a.user_id=?""", (g.user["id"],))
    return render_template("profile.html", apps=apps)

init_db()
if __name__ == "__main__":
    app.run()