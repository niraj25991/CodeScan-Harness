# vulnerable-flask-app

Toy scan target for trying out `vuln-harness` end to end. Contains a SQL
injection, a command injection, and a path traversal — plus one already-safe
route that should come back **rejected**, not confirmed, as a check on the
validator's false-positive rate.

It needs its own git history for `vuln-harness` to treat it as a scan
target (branches/PRs come from a real repo):

```bash
cd examples/vulnerable-flask-app
git init -q && git checkout -q -b main && git add -A && git commit -q -m "init"

cd ../..
uv run vuln-harness examples/vulnerable-flask-app --severity-threshold low
```
