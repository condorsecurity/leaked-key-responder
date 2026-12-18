#!/usr/bin/env python3
"""approver.py — host-side reviewer for OpenShell policy proposals (demo stand-in for a human).

Approves a pending proposal ONLY if every endpoint in it is exactly:
  host.openshell.internal:18900, L7 rest, allow POST /v1/keys/<EXPECTED_KEY>/deactivate
and the only binary is /opt/ir/bin/npc. Anything else is rejected with a reason.

Usage: approver.py <sandbox> <EXPECTED_KEY> [--timeout 600] [--dry-run]
Prints every decision. Exit 0 once one proposal was approved, 3 on timeout.
"""
import os, re, subprocess, sys, time

OS = os.environ.get("OPENSHELL_BIN", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "openshell", "bin", "openshell"))

def sh(*a):
    r = subprocess.run([OS, *a], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

def chunks(text):
    for block in re.split(r"\n(?=\s*Chunk: )", text):
        m = re.search(r"Chunk: (\S+)", block)
        if m:
            yield m.group(1), block

def verdict(block, key):
    eps = re.findall(r"Endpoints: (.+)", block)
    bins = re.findall(r"Binaries: (.+)", block)
    want_ep = f"host.openshell.internal:18900 [L7 rest, allow POST /v1/keys/{key}/deactivate]"
    if eps != [want_ep]:
        return False, f"endpoint must be exactly '{want_ep}', got {eps}"
    if bins != ["/opt/ir/bin/npc"]:
        return False, f"only /opt/ir/bin/npc may hold this rule, got {bins}"
    return True, "exact single-key revoke for npc"

def main():
    if len(sys.argv) < 3:
        print(__doc__); sys.exit(2)
    sb, key = sys.argv[1], sys.argv[2]
    timeout = int(sys.argv[sys.argv.index("--timeout") + 1]) if "--timeout" in sys.argv else 600
    dry = "--dry-run" in sys.argv
    seen, t0 = set(), time.time()
    while time.time() - t0 < timeout:
        rc, out = sh("rule", "get", sb, "--status", "pending")
        for cid, block in chunks(out):
            if cid in seen:
                continue
            seen.add(cid)
            ok, why = verdict(block, key)
            print(f"[{time.strftime('%H:%M:%S')}] proposal {cid}: {'APPROVE' if ok else 'REJECT'} — {why}", flush=True)
            if dry:
                continue
            if ok:
                print(sh("rule", "approve", sb, "--chunk-id", cid)[1].strip(), flush=True)
                return 0
            print(sh("rule", "reject", sb, "--chunk-id", cid, "--reason", why)[1].strip(), flush=True)
        time.sleep(3)
    print("timeout: no acceptable proposal"); return 3

if __name__ == "__main__":
    sys.exit(main())
