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



def stix(path, pattern):
    path.write_text(json.dumps({"type": "bundle", "id": "bundle--1", "objects": [
        {"type": "malware", "id": "malware--1", "name": "x", "is_family": False},
        {"type": "indicator", "id": "indicator--1", "pattern_type": "stix", "pattern": pattern},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "indicates", "source_ref": "indicator--1", "target_ref": "malware--1"}]},
        ensure_ascii=False), encoding="utf-8")


# E: does an indicator with such a name match, from a folder and from a zip?
path = "/sdcard/Download/R\u00e9servation.pdf"
stix(work / "name.stix2", f"[file:path='{path}']")
line = json.dumps({"security_event": {"event_id": 3, "event_time": 1700000000000000000, "adb_sync_recv_file": {"path": path}}}, ensure_ascii=False)
for kind in ("txt", "zip"):
    d = work / f"logs-{kind}"; d.mkdir()
    if kind == "txt":
        (d / "events.txt").write_text(line + "\n", encoding="utf-8")
    else:
        with zipfile.ZipFile(d / "events.zip", "w") as z:
            z.writestr("events.txt", line + "\n")
    out = work / f"out-{kind}"
    code, screen = run("mvt-android", "check-intrusion-logs", "--iocs", work / "name.stix2", "--output", out, d)
    f = out / "alerts.json"
    say("E", kind, "exit", code, "| alerts:", len(json.loads(f.read_text(encoding="utf-8"))) if f.exists() else 0)

# F: redirected screen output, with and without UTF-8 mode
src = work / "\u0635\u0648\u0631\u0629"
shutil.copytree(art / "ios_backup", src)
for mode in ("0", "1"):
    out = work / f"out-f{mode}"
    code, screen = run("mvt-ios", "check-backup", "--output", out, src, PYTHONUTF8=mode)
    text, kind, lines = log_facts(out)
    say("F PYTHONUTF8 =", mode, "exit", code, "| logging errors on screen:", screen.count(b"--- Logging error ---"),
        "| lines on screen:", screen.count(b"\n"), "| command.log", lines, "lines", kind)

# G: config.yaml saved as ANSI
(work / "Jos\u00e9").mkdir()
iocs = work / "Jos\u00e9" / "iocs.stix2"
stix(iocs, "[domain-name:value='a.example.org']")
(work / "empty").mkdir()
for enc in ("utf-8", "cp1252"):
    cfg = work / f"cfg-{enc}"; cfg.mkdir()
    (cfg / "config.yaml").write_text(f"STIX2: '{iocs}'\n", encoding=enc)
    for mode in ("0", "1"):
        (cfg / "config.yaml").write_text(f"STIX2: '{iocs}'\n", encoding=enc)
        code, screen = run("mvt-ios", "check-iocs", work / "empty", cfg=f"cfg-{enc}", PYTHONUTF8=mode)
        flat = b" ".join(screen.split())
        err = [x for x in screen.decode("utf-8", "replace").splitlines() if "Error" in x]
        say("G saved as", enc, "PYTHONUTF8 =", mode, "exit", code, "| indicator loaded:", b"Loaded a total of 1 unique indicators" in flat, "|", ascii(err[-1:])[:160])
