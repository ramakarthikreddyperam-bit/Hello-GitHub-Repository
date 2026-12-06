"""Automated checks mirroring sample test cases TC01-TC10. Run: python test_app.py"""
import os, tempfile
os.environ["PFMS_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
import app as m

m.init_db()
c = m.app.test_client()
login = lambda u, p: c.post("/login", data={"login_id": u, "password": p}, follow_redirects=True)

def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    assert cond, name

r = login("reception", "wrong");               check("TC02 invalid login denied", b"Invalid username" in r.data)
r = login("reception", "recep123");            check("TC01 valid login opens dashboard", b"Dashboard" in r.data)
r = c.post("/patients", data={"name": "Test Patient", "dob": "2000-01-01", "contact": "9999999999"}, follow_redirects=True)
check("TC03 patient registered", b"P1001" in r.data)
r = c.get("/patients?q=P1001");                check("TC04 search by patient ID", b"Test Patient" in r.data)
r = c.post("/patients/1/visit", data={"department_id": 1}, follow_redirects=True)
check("TC05 visit + token generated", b"TR-001" in r.data and b"V2026-001" in r.data.replace(b"V%d" % m.datetime.now().year, b"V2026"))
r = c.get("/queue/1");                         check("TC10 receptionist blocked from queue", r.status_code == 403)
r = c.get("/admin");                           check("TC10 receptionist blocked from admin", r.status_code == 403)
c.get("/logout")
login("nurse", "nurse123")
r = c.get("/queue/1");                         check("TC06 visit in correct waiting queue", b"TR-001" in r.data)
r = c.post("/queue/1/next", follow_redirects=True); check("TC07 status In Progress", b"Now serving TR-001" in r.data)
r = c.post("/queue/entry/1/refer", data={"department_id": 2}, follow_redirects=True)
check("TC08 referral recorded", b"GC-001" in r.data)
r = c.get("/queue/2");                         check("nurse blocked from other dept queue", r.status_code == 403)
c.get("/logout")
login("doctor", "doctor123")
c.post("/queue/2/next"); r = c.post("/queue/entry/2/complete", follow_redirects=True)
check("TC09 visit closed after all services", b"visit closed" in r.data)
c.get("/logout")
r = c.post("/status", data={"code": "GC-001"}); check("public status shows no patient name", b"Visit Closed" in r.data and b"Test Patient" not in r.data)
login("admin", "admin123")
check("admin reports page loads", c.get("/reports").status_code == 200)
check("admin page loads", c.get("/admin").status_code == 200)
print("\nAll tests passed.")
