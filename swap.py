import pathlib
for f in ("config", "indicators", "plugin_config"):
    p = pathlib.Path(f"plain/src/mvt/common/{f}.py")
    s = p.read_text(encoding="utf-8")
    assert "from appdirs import" in s
    p.write_text(s.replace("from appdirs import", "from platformdirs import"), encoding="utf-8")
print("plain copy swapped")
