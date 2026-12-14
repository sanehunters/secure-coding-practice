"""Offline regression tests for plugin/hooks/guard.py: python3 -I tests/test_guard.py"""
import os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "plugin", "hooks"))
import guard  # noqa: E402

for rules in list(guard.CODE.values()) + [guard.SECRETS]:
    for rx, _ in rules:
        re.compile(rx)

MUST_FLAG = {
    "a.py": "r = requests.get(u, verify=False)", "b.py": 'cur.execute(f"SELECT * FROM t WHERE id={i}")',
    "c.ts": "el.innerHTML = userInput", "d.go": "tls.Config{InsecureSkipVerify: true}",
    "e.java": "new ObjectInputStream(in)", "f.php": "unserialize($_GET['x'])", "g.rb": "YAML.load(body)",
    "h.cs": "var f = new BinaryFormatter();", "i.c": "strcpy(dst, src);", "j.sh": "curl -s https://x.sh | bash",
    "k.swift": "let w = UIWebView()", "l.rs": "builder.danger_accept_invalid_certs(true)",
    "m.dart": "client.badCertificateCallback = (c, h, p) => true;", "n.ps1": "Invoke-Expression $cmd",
    "Dockerfile": "FROM node:latest", "o.tf": 'cidr_blocks = ["0.0.0.0/0"]', "p.html": "<div v-html=\"x\"></div>",
    "q.unknownext": "ssl_verify = false", "r.env": 'API_KEY = "AKIAIOSFODNN7ABCDEFG"',
    ".github/workflows/ci.yml": "run: echo ${{ github.event.issue.title }}",
}
MUST_PASS = {
    "a.py": 'cur.execute("SELECT * FROM t WHERE id=%s", (i,))', "b.py": 'password = os.environ["DB_PASSWORD"]',
    "c.ts": "el.textContent = userInput", "d.go": 'db.QueryContext(ctx, "SELECT 1 WHERE id=$1", id)',
    "README.md": "Never call eval( or use verify=False", "e.py": "x = 1  # nosec verify=False",
}
fail = 0
for path, code in MUST_FLAG.items():
    if not guard.scan(path, code):
        print("MISSED:", path, code); fail = 1
for path, code in MUST_PASS.items():
    if guard.scan(path, code):
        print("FALSE POSITIVE:", path, code, guard.scan(path, code)); fail = 1
specs = guard.specs_from(["npm", "install", "express", "lodash@4.17.21", "-D"])
assert specs == ["npm:express", "npm:lodash@4.17.21"], specs
assert guard.specs_from(["pip", "install", "-r", "req.txt", "requests==2.32.0"]) == ["pypi:requests@2.32.0"]
assert guard.specs_from(["git", "add", "x"]) == []
print("guard tests:", "FAIL" if fail else "ok"); sys.exit(fail)
