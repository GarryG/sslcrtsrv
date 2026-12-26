#!/usr/bin/env python3
"""
Build the Windows client package: a PyInstaller "onedir" build of
scs-client.exe, zipped with the install scripts.

Run on Windows (the release workflow's build-windows job):

    pip install cryptography rich pyinstaller
    python packaging/windows/build_windows.py [--output-dir dist]

Produces <output-dir>/sslcrtsrv-client-windows-<version>-x64.zip containing

    sslcrtsrv-client/scs-client/      the frozen client (scs-client.exe + _internal)
    sslcrtsrv-client/install.ps1      install to Program Files, secure %ProgramData%\\sslcrtsrv
    sslcrtsrv-client/register-task.ps1  Task Scheduler job for retrieve
    sslcrtsrv-client/uninstall.ps1
    sslcrtsrv-client/README-Windows.txt, LICENSE

Only the client's modules are bundled: the list comes from
debian/sslcrtsrv-client.install (the same source build-tarballs.py uses),
staged into a separate directory so PyInstaller cannot pick up server
modules (database, SQLAlchemy, ...) from the source tree. The staged package
gets a PACKAGE_TYPE marker "windows" (see common/client_utils.py's
detect_package_type()); on Linux the script works too, for testing the
staging and the PyInstaller run, but the result is then not a Windows build.
"""

import argparse
import os
import re
import shutil
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SRC_PACKAGE = os.path.join(ROOT, "src", "sslcrtsrv")
CLIENT_INSTALL_FILE = os.path.join(ROOT, "debian", "sslcrtsrv-client.install")
DIST_PACKAGES_PREFIX = "usr/lib/python3/dist-packages/sslcrtsrv/"
PACKAGE_TYPE = "windows"
SCRIPTS = ("install.ps1", "register-task.ps1", "uninstall.ps1", "README-Windows.txt")
# Never bundled, even if installed in the build environment.
EXCLUDES = ("sqlalchemy", "alembic", "textual", "pytz", "josepy", "pymysql", "psycopg2",
            "maxminddb", "IP2Location", "tkinter", "unittest", "pydoc")


def get_version():
    with open(os.path.join(SRC_PACKAGE, "__init__.py")) as f:
        match = re.search(r'__version__\s*=\s*"([^"]+)"', f.read())
    if not match:
        sys.exit("Cannot read __version__ from src/sslcrtsrv/__init__.py")
    return match.group(1)


def client_module_paths():
    """sslcrtsrv/-relative paths of the client package's Python files."""
    paths = []
    with open(CLIENT_INSTALL_FILE) as f:
        for line in f:
            line = line.strip()
            if not line.startswith(DIST_PACKAGES_PREFIX):
                continue
            relative = line[len(DIST_PACKAGES_PREFIX):]
            if relative.endswith(".py"):
                paths.append(relative)
    if "client.py" not in paths:
        sys.exit(f"{CLIENT_INSTALL_FILE} lists no client.py - wrong file?")
    return paths


def stage_sources(stage_dir):
    package_dir = os.path.join(stage_dir, "sslcrtsrv")
    for relative in client_module_paths():
        source = os.path.join(SRC_PACKAGE, relative)
        target = os.path.join(package_dir, relative)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copy2(source, target)
    marker = os.path.join(package_dir, "PACKAGE_TYPE")
    with open(marker, "w") as f:
        f.write(PACKAGE_TYPE + "\n")
    entry = os.path.join(stage_dir, "scs_client_entry.py")
    with open(entry, "w") as f:
        f.write("import sys\nfrom sslcrtsrv.client import main\n\nif __name__ == '__main__':\n    sys.exit(main())\n")
    return entry, marker


def run_pyinstaller(entry, marker, stage_dir, work_dir, dist_dir):
    import PyInstaller.__main__
    args = [
        entry,
        "--name", "scs-client",
        "--onedir",
        "--console",
        "--noconfirm",
        "--clean",
        "--paths", stage_dir,
        "--add-data", f"{marker}{os.pathsep}sslcrtsrv",
        "--workpath", work_dir,
        "--distpath", dist_dir,
        "--specpath", work_dir,
    ]
    for module in EXCLUDES:
        args += ["--exclude-module", module]
    PyInstaller.__main__.run(args)
    return os.path.join(dist_dir, "scs-client")


def make_zip(bundle_dir, output_dir, version):
    os.makedirs(output_dir, exist_ok=True)
    zip_path = os.path.join(output_dir, f"sslcrtsrv-client-windows-{version}-x64.zip")
    top = "sslcrtsrv-client"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for dirpath, _dirnames, filenames in os.walk(bundle_dir):
            for name in filenames:
                path = os.path.join(dirpath, name)
                arcname = os.path.join(top, "scs-client", os.path.relpath(path, bundle_dir))
                zf.write(path, arcname)
        for name in SCRIPTS:
            zf.write(os.path.join(HERE, name), f"{top}/{name}")
        zf.write(os.path.join(ROOT, "LICENSE"), f"{top}/LICENSE")
        zf.writestr(f"{top}/VERSION", version + "\n")
    return zip_path


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--output-dir", default=os.path.join(ROOT, "dist"))
    parser.add_argument("--build-dir", default=os.path.join(ROOT, "build", "windows"))
    args = parser.parse_args()

    version = get_version()
    if os.path.exists(args.build_dir):
        shutil.rmtree(args.build_dir)
    stage_dir = os.path.join(args.build_dir, "stage")
    entry, marker = stage_sources(stage_dir)
    bundle_dir = run_pyinstaller(entry, marker, stage_dir, os.path.join(args.build_dir, "work"),
                                 os.path.join(args.build_dir, "dist"))
    zip_path = make_zip(bundle_dir, args.output_dir, version)
    print(f"Built {zip_path}")


if __name__ == "__main__":
    main()
