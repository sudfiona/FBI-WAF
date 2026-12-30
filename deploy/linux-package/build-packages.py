#!/usr/bin/env python3
"""Build self-contained Linux amd64 & arm64 tar.gz installer bundles with POSIX permissions and LF endings."""
import hashlib
import io
import os
import pathlib
import tarfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
PKG_SRC = ROOT / "deploy" / "linux-package"
WEBSITE_RELEASES = ROOT / "website" / "releases"
RULES_DIR = ROOT / "src" / "fbiwaf" / "internal" / "ruleset" / "rules"
BUILD_DIR = ROOT / "_build"
DIST_DIR = ROOT / "dist"
VERSION = "2.2.0"

DIST_DIR.mkdir(parents=True, exist_ok=True)


def add_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int) -> None:
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = int(time.time())
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    tf.addfile(ti, io.BytesIO(data))


def read_lf(path: pathlib.Path) -> bytes:
    raw = path.read_bytes()
    return raw.replace(b"\r\n", b"\n")


def build_arch(arch: str) -> pathlib.Path:
    bin_path = BUILD_DIR / f"fbiwaf-linux-{arch}"
    if not bin_path.is_file():
        raise FileNotFoundError(f"Missing binary: {bin_path}")

    pkg_name = f"fbi-waf-{VERSION}-linux-{arch}"
    out_path = DIST_DIR / f"{pkg_name}.tar.gz"

    with tarfile.open(out_path, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        add_bytes(tf, f"{pkg_name}/install.sh", read_lf(PKG_SRC / "install.sh"), 0o755)
        add_bytes(tf, f"{pkg_name}/uninstall.sh", read_lf(PKG_SRC / "uninstall.sh"), 0o755)
        add_bytes(tf, f"{pkg_name}/README-LINUX.md", read_lf(PKG_SRC / "README-LINUX.md"), 0o644)
        add_bytes(tf, f"{pkg_name}/bin/fbiwaf", bin_path.read_bytes(), 0o755)
        add_bytes(tf, f"{pkg_name}/bin/fbiwaf-cert", read_lf(PKG_SRC / "fbiwaf-cert.sh"), 0o755)
        add_bytes(tf, f"{pkg_name}/bin/fbiwaf-reset-password", read_lf(PKG_SRC / "fbiwaf-reset-password.sh"), 0o755)
        update_sh = PKG_SRC / "fbiwaf-update.sh"
        if not update_sh.is_file():
            update_sh = ROOT / "website" / "update.sh"
        if update_sh.is_file():
            add_bytes(tf, f"{pkg_name}/bin/fbiwaf-update", read_lf(update_sh), 0o755)

        if RULES_DIR.is_dir():
            for conf in sorted(RULES_DIR.glob("*.conf")):
                add_bytes(tf, f"{pkg_name}/rules/{conf.name}", read_lf(conf), 0o644)

    return out_path


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    outputs = []
    for arch in ("amd64", "arm64"):
        out = build_arch(arch)
        outputs.append(out)
        print(f"[OK] Built {out} ({out.stat().st_size} bytes)")

    sums_lines = []
    for out in outputs:
        digest = sha256_file(out)
        sums_lines.append(f"{digest}  {out.name}")
        print(f"     SHA256: {digest}  {out.name}")

    sums_path = DIST_DIR / f"fbi-waf-{VERSION}-linux-SHA256SUMS.txt"
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8", newline="\n")
    print(f"[OK] Wrote {sums_path}")

    # Sync release artifacts and latest.json into website/releases/
    import json
    import shutil
    WEBSITE_RELEASES.mkdir(parents=True, exist_ok=True)
    pkg_meta = {}
    for out in outputs:
        dst = WEBSITE_RELEASES / out.name
        shutil.copy2(out, dst)
        arch_key = "linux-amd64" if "amd64" in out.name else "linux-arm64"
        pkg_meta[arch_key] = {
            "file": out.name,
            "url": f"https://waf.plus/releases/{out.name}",
            "sha256": sha256_file(dst),
            "size": dst.stat().st_size,
        }
    shutil.copy2(sums_path, WEBSITE_RELEASES / sums_path.name)
    latest = {
        "product": "FBI-WAF Pro",
        "version": VERSION,
        "released_at": time.strftime("%Y-%m-%d", time.gmtime()),
        "website": "https://waf.plus",
        "changelog_url": "https://waf.plus/changelog.html",
        "install_script": "https://waf.plus/install.sh",
        "update_script": "https://waf.plus/update.sh",
        "uninstall_script": "https://waf.plus/uninstall.sh",
        "reset_password_script": "https://waf.plus/reset-password.sh",
        "releases_base_url": "https://waf.plus/releases",
        "packages": pkg_meta,
        "checksums_url": f"https://waf.plus/releases/{sums_path.name}",
    }
    latest_path = WEBSITE_RELEASES / "latest.json"
    latest_path.write_text(json.dumps(latest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"[OK] Synced website/releases/ and {latest_path}")

    # Sync latest Markdown docs into website/resources/
    website_dir = ROOT / "website"
    res_dir = website_dir / "resources"
    res_dir.mkdir(parents=True, exist_ok=True)
    for src_doc, dst_name in (
        (ROOT / "CHANGELOG.md", "CHANGELOG.md"),
        (ROOT / "docs" / "product" / "USER-GUIDE.md", "USER-GUIDE.md"),
    ):
        if src_doc.is_file():
            shutil.copy2(src_doc, res_dir / dst_name)

    # Build clean waf-plus-website-<VERSION>.tar.gz (excludes qa/ and legacy release tarballs)
    site_out = DIST_DIR / f"waf-plus-website-{VERSION}.tar.gz"
    with tarfile.open(site_out, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        for path in sorted(website_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(website_dir)
            parts = rel.parts
            if parts[0] == "qa":
                continue
            if parts[0] == "releases":
                name = path.name
                if name != "latest.json" and f"-{VERSION}-" not in name:
                    continue
            arcname = rel.as_posix()
            if path.suffix in (".sh",):
                add_bytes(tf, arcname, read_lf(path), 0o755)
            elif path.suffix in (".html", ".css", ".js", ".svg", ".md", ".json", ".txt"):
                add_bytes(tf, arcname, read_lf(path), 0o644)
            else:
                add_bytes(tf, arcname, path.read_bytes(), 0o644)

    site_sha = sha256_file(site_out)
    site_sha_path = DIST_DIR / f"waf-plus-website-{VERSION}.tar.gz.sha256"
    site_sha_path.write_text(f"{site_sha}  {site_out.name}\n", encoding="utf-8", newline="\n")
    print(f"[OK] Built {site_out} ({site_out.stat().st_size} bytes)")
    print(f"     SHA256: {site_sha}  {site_out.name}")


if __name__ == "__main__":
    main()
