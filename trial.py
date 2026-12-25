"""Run the real commands on names with accents and other alphabets.
usage: trial.py LABEL ARTIFACTS WORKFOLDER"""
import json, os, pathlib, shutil, sqlite3, subprocess, sys, zipfile

label, art, work = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
work.mkdir(parents=True)


def run(tool, *args, cfg="cfg", **extra):
    env = {**os.environ, "MVT_CONFIG_FOLDER": str(work / cfg), "MVT_DATA_FOLDER": str(work / "data"),
           "MVT_NETWORK_ACCESS_ALLOWED": "false", **extra}
    p = subprocess.run([shutil.which(tool), *map(str, args)], env=env, capture_output=True)
    return p.returncode, p.stdout + p.stderr


def say(*a):
    print("RESULT", label, "|", *a, flush=True)


def log_facts(folder):
    raw = (folder / "command.log").read_bytes()
    try:
        raw.decode("utf-8")
        kind = "utf-8"
    except UnicodeDecodeError as e:
        kind = f"NOT utf-8 ({raw[e.start:e.start+1].hex()})"
    return raw.decode("utf-8", "replace"), kind, raw.count(b"\n")


# A: a backup in a folder with such a name
for n, name in enumerate(["Backup", "Jos\u00e9", "\u0422\u0435\u043b\u0435\u0444\u043e\u043d", "\u0635\u0648\u0631\u0629"]):
    src, out = work / name, work / f"out-a{n}"
    shutil.copytree(art / "ios_backup", src)
    code, screen = run("mvt-ios", "check-backup", "--output", out, src)
    text, kind, lines = log_facts(out)
    say("A folder", ascii(name), "exit", code, "| command.log", lines, "lines,", kind,
        "| path line readable:", f"Checking iTunes backup located at: {src}" in text,
        "| logging errors on screen:", screen.count(b"--- Logging error ---"))

# B: an alert about an attachment with such a name
src, out = work / "b", work / "out-b"
shutil.copytree(art / "ios_backup", src)
db = sqlite3.connect(src / "3d" / "3d0d7e5fb2ce288813306e4d4636395e047a3d28")
db.execute("CREATE TABLE attachment (created_date INTEGER, start_date INTEGER, filename TEXT, is_outgoing INTEGER, "
           "user_info BLOB, transfer_name TEXT, total_bytes INTEGER, is_sticker INTEGER)")
db.execute("CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER)")
for f in ["/var/tmp/photo-1", "/var/tmp/\u0635\u0648\u0631\u0629-1"]:
    db.execute("INSERT INTO attachment VALUES (700000000, 700000000, ?, 0, NULL, 'a', 1, 0)", (f,))
db.commit(); db.close()
code, screen = run("mvt-ios", "check-backup", "--output", out, src)
text, kind, lines = log_facts(out)
alerts = [a["message"] for a in json.loads((out / "alerts.json").read_text(encoding="utf-8")) if "iMessage attachment" in a["message"]]
say("B exit", code, "| alerts.json:", len(alerts), "attachment alerts | command.log:", text.count("Suspicious iMessage attachment"),
    "| logging errors on screen:", screen.count(b"--- Logging error ---"))
if b"--- Logging error ---" in screen:
    i = screen.index(b"--- Logging error ---")
    part = screen[i:].decode("utf-8", "replace").splitlines()
    say("B screen:", ascii(part[0]), "...", ascii(next((x for x in part if "Error:" in x), "?"))[:200])

# C: intrusion logs, once as a folder with a text file and once inside a zip
path = "/sdcard/Download/R\u00e9servation \u0635\u0648\u0631\u0629.pdf"
line = json.dumps({"security_event": {"event_id": 3, "event_time": 1700000000000000000, "adb_sync_recv_file": {"path": path}}}, ensure_ascii=False)
for kind in ("txt", "zip"):
    d = work / f"logs-{kind}"; d.mkdir()
    if kind == "txt":
        (d / "events.txt").write_text(line + "\n", encoding="utf-8")
    else:
        with zipfile.ZipFile(d / "events.zip", "w") as z:
            z.writestr("events.txt", line + "\n")
    out = work / f"out-c-{kind}"
    code, screen = run("mvt-android", "check-intrusion-logs", "--output", out, d)
    got = [r["adb_sync_recv_file"]["path"] for r in json.loads((out / "security_event.json").read_text(encoding="utf-8"))]
    say("C", kind, "exit", code, "| path in security_event.json is right:", got == [path], "|", ascii(got)[:260])

# D: a path typed into config.yaml
iocs = work / "Jos\u00e9" / "iocs.stix2"
iocs.write_text(json.dumps({"type": "bundle", "id": "bundle--1", "objects": [
    {"type": "malware", "id": "malware--1", "name": "x", "is_family": False},
    {"type": "indicator", "id": "indicator--1", "pattern_type": "stix", "pattern": "[domain-name:value='a.example.org']"},
    {"type": "relationship", "id": "relationship--1", "relationship_type": "indicates", "source_ref": "indicator--1", "target_ref": "malware--1"}]}))
(work / "cfg-d").mkdir()
(work / "cfg-d" / "config.yaml").write_text(f"STIX2: '{iocs}'\n", encoding="utf-8")
(work / "empty").mkdir()
for turn in (1, 2):
    code, screen = run("mvt-ios", "check-iocs", work / "empty", cfg="cfg-d")
    found = b"Loaded a total of 1 unique indicators" in b" ".join(screen.split())
    say("D run", turn, "exit", code, "| indicator loaded:", found, "| config.yaml now:", ascii((work / "cfg-d" / "config.yaml").read_bytes().decode("latin-1").strip())[-60:])
    if not found:
        say("D screen:", ascii(b" ".join(screen.split()).decode("utf-8", "replace"))[-300:])
