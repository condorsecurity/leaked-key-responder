#!/usr/bin/env python3
"""discord_approver.py — human-in-the-loop for OpenShell policy proposals, over Discord.

Watches every OpenShell sandbox for pending policy proposals. For each new one it posts a card
to a Discord channel (rule, binary, endpoints, prover findings, the agent's justification) and
adds ✅ / ❌. Only reactions from allow-listed Discord user ids count:
  ✅  -> `openshell rule approve`  (hot-reloads the sandbox policy, the agent resumes)
  ❌  -> `openshell rule reject` with the reason taken from the reviewer's latest reply in the
        channel after the card (or a default reason). The agent receives the reason.
The card is edited with the decision. Nothing is ever approved without a human.

Env:
  DISCORD_BOT_TOKEN       bot token (needs: view channel, send messages, add reactions, read history)
  CLAWMAS_CHANNEL_ID      channel to post cards in
  CLAWMAS_REVIEWERS       comma-separated Discord user ids allowed to decide
  OPENSHELL_BIN           path to the openshell CLI (default: openshell)
"""
import json, os, re, subprocess, sys, time, urllib.request, urllib.error, urllib.parse

API = "https://discord.com/api/v10"
TOKEN = os.environ["DISCORD_BOT_TOKEN"]
CHANNEL = os.environ["CLAWMAS_CHANNEL_ID"]
REVIEWERS = {u.strip() for u in os.environ["CLAWMAS_REVIEWERS"].split(",") if u.strip()}
OS = os.environ.get("OPENSHELL_BIN", "openshell")
OK, NO = "✅", "❌"

def discord(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method, headers={
        "Authorization": f"Bot {TOKEN}", "Content-Type": "application/json",
        "User-Agent": "clawmas-approver (https://github.com/condorsecurity, 1.0)"})
    for _ in range(5):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(float(json.loads(e.read() or b"{}").get("retry_after", 1)) + 0.2)
                continue
            raise RuntimeError(f"discord {method} {path}: HTTP {e.code} {e.read()[:200]!r}")
    raise RuntimeError("discord: rate limited")

def sh(*a):
    r = subprocess.run([OS, *a], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()

def sandboxes():
    rc, out = sh("sandbox", "list")
    return [l.split()[0] for l in out.splitlines()[1:] if l.strip() and "Error" not in l and "Completed" not in l]

def pending(sb):
    rc, out = sh("rule", "get", sb, "--status", "pending")
    if rc != 0:
        raise RuntimeError(f"rule get {sb} failed (rc={rc}): {out[:200]}")  # never read a CLI error as "nothing pending"
    for block in re.split(r"\n(?=\s*Chunk: )", out):
        m = re.search(r"Chunk: (\S+)", block)
        if m:
            f = lambda k: (re.search(rf"{k}: (.+)", block) or [None, "—"])[1].strip()
            findings = re.findall(r"^\s+([a-z_]+: .+)$", block, re.M)
            findings = [x for x in findings if not x.split(":")[0] in ("credential", )]
            yield {"chunk": m.group(1), "rule": f("Rule"), "binary": f("Binary"),
                   "endpoints": f("Endpoints"), "rationale": f("Rationale"), "prover": f("Prover"),
                   "findings": [x for x in findings if "_" in x.split(":")[0]]}

def binaries_with_network(sb):
    rc, out = sh("policy", "get", sb, "--full")
    return set(re.findall(r"- path: (\S+)", out.split("network_policies:", 1)[-1])) if rc == 0 else set()

def is_risky(p):
    # binaries that already have network: sandbox rules + binaries of attached provider profiles
    trusted = {b.strip() for b in os.environ.get("CLAWMAS_PROVIDER_BINS", "").split(",") if b.strip()}
    return p["binary"] not in (p.get("net_bins", set()) | trusted)

def typed_approval(after_id, chunk):
    msgs = discord("GET", f"/channels/{CHANNEL}/messages?after={after_id}&limit=20") or []
    return {m["author"]["id"] for m in msgs if m.get("content", "").strip().lower() == f"approve {chunk[:8]}"}

def card(sb, p, status=None):
    risky = is_risky(p)
    color = {None: 0xE74C3C if risky else 0xF1C40F, "approved": 0x2ECC71, "rejected": 0x95A5A6}[status]
    title = {None: ("🚨 NEW EGRESS for a binary with no network today" if risky else "🎄 Policy proposal waiting for a human"),
             "approved": "✅ Approved — policy hot-reloaded",
             "rejected": "❌ Rejected — reason sent to the agent"}[status]
    fields = [
        {"name": "Sandbox", "value": f"`{sb}`", "inline": True},
        {"name": "Binary", "value": f"`{p['binary']}`", "inline": True},
        {"name": "Rule", "value": f"`{p['rule']}`", "inline": False},
        {"name": "Grants", "value": f"`{p['endpoints']}`"[:1024], "inline": False},
        {"name": "Prover", "value": (p["prover"] + ("\n" + "\n".join(f"• `{x}`" for x in p["findings"]) if p["findings"] else ""))[:1024], "inline": False},
        {"name": "Agent's justification", "value": p["rationale"][:1024], "inline": False},
    ]
    if status is None:
        if risky:
            fields.append({"name": "⚠️ Why this is red", "value":
                f"`{p['binary']}` has no network access in the current policy. A tool that suddenly wants a new "
                "host is what supply-chain exfiltration looks like. The prover only scores credential risk, so "
                "\"no new findings\" does NOT mean safe here.", "inline": False})
            fields.append({"name": "Decide", "value":
                f"{NO} reject · to approve anyway, reply exactly `approve {p['chunk'][:8]}` (a ✅ alone is ignored)", "inline": False})
        else:
            fields.append({"name": "Decide", "value": f"{OK} approve · {NO} reject (reply in the channel first to give the agent a reason)", "inline": False})
    return {"embeds": [{"title": title, "color": color, "fields": fields,
                        "footer": {"text": f"chunk {p['chunk']}"}}]}

def reactors(msg_id, emoji):
    e = urllib.parse.quote(emoji)
    return {u["id"] for u in (discord("GET", f"/channels/{CHANNEL}/messages/{msg_id}/reactions/{e}?limit=100") or [])}

def latest_reason(after_id, deciders):
    msgs = discord("GET", f"/channels/{CHANNEL}/messages?after={after_id}&limit=20") or []
    for m in sorted(msgs, key=lambda m: int(m["id"]), reverse=True):
        if m["author"]["id"] in deciders and m.get("content"):
            return m["content"][:300]
    return "Rejected by human reviewer."

def main():
    me = discord("GET", "/users/@me")["id"]
    posted = {}  # chunk -> (sb, proposal, message_id)
    print(f"watching OpenShell proposals -> channel {CHANNEL}; reviewers={sorted(REVIEWERS)}", flush=True)
    while True:
        try:
            for sb in sandboxes():
                for p in pending(sb):
                    if p["chunk"] in posted:
                        continue
                    p["net_bins"] = binaries_with_network(sb)
                    m = discord("POST", f"/channels/{CHANNEL}/messages", card(sb, p))
                    for e in (OK, NO):
                        discord("PUT", f"/channels/{CHANNEL}/messages/{m['id']}/reactions/{urllib.parse.quote(e)}/@me")
                        time.sleep(0.4)
                    posted[p["chunk"]] = (sb, p, m["id"])
                    print(f"posted {p['chunk']} ({sb}) as message {m['id']}", flush=True)
            for chunk, (sb, p, mid) in list(posted.items()):
                still = {q["chunk"] for q in pending(sb)}
                if chunk not in still:
                    # decided outside Discord (CLI, scripted reviewer) or sandbox gone: close the card
                    body = card(sb, p, None)
                    body["embeds"][0]["title"] = "⚪ Decided outside Discord — no action needed"
                    body["embeds"][0]["color"] = 0x95A5A6
                    body["embeds"][0]["fields"] = [f for f in body["embeds"][0]["fields"] if f["name"] not in ("Decide", "⚠️ Why this is red")]
                    body["content"] = "closed: no longer pending"
                    discord("PATCH", f"/channels/{CHANNEL}/messages/{mid}", body)
                    print(f"{chunk}: no longer pending, card closed", flush=True)
                    del posted[chunk]
                    continue
                yes = (reactors(mid, OK) - {me}) & REVIEWERS
                no = (reactors(mid, NO) - {me}) & REVIEWERS
                if is_risky(p):
                    yes = typed_approval(mid, chunk) & REVIEWERS
                if not yes and not no:
                    continue
                if no:
                    reason = latest_reason(mid, no)
                    rc, out = sh("rule", "reject", sb, "--chunk-id", chunk, "--reason", reason)
                    status = "rejected"
                else:
                    rc, out = sh("rule", "approve", sb, "--chunk-id", chunk)
                    status = "approved"
                who = ", ".join(f"<@{u}>" for u in (no or yes))
                body = card(sb, p, status if rc == 0 else None)
                body["content"] = f"{status} by {who}" + ("" if rc == 0 else f" — **openshell failed**: `{out[:300]}`")
                discord("PATCH", f"/channels/{CHANNEL}/messages/{mid}", body)
                print(f"{chunk}: {status} by {who} rc={rc} {out[:200]}", flush=True)
                del posted[chunk]
        except Exception as e:
            print("error:", e, file=sys.stderr, flush=True)
        time.sleep(3)

if __name__ == "__main__":
    main()
