"""Build the current ContextLatch wheel and verify its public imports.

This is a local release check. It does not publish the package or contact a
package index. The built artifact and install target live in a temporary
directory and are removed automatically.
"""

from __future__ import annotations

import os
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "contextlatch-session-middleware"
EXPECTED_VERSION = "0.4.0"
EXPECTED_WHEEL = "contextlatch_session_middleware-0.4.0-py3-none-any.whl"


def run(command, *, env=None, cwd=ROOT):
    print("$ " + " ".join(str(part) for part in command), flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)


def main():
    with tempfile.TemporaryDirectory(prefix="contextlatch-release-") as temporary:
        temporary_path = Path(temporary)
        source_copy = temporary_path / "source"
        wheelhouse = temporary_path / "wheelhouse"
        target = temporary_path / "installed"
        source_copy.mkdir()
        wheelhouse.mkdir()
        shutil.copy2(ROOT / "pyproject.toml", source_copy / "pyproject.toml")
        shutil.copy2(ROOT / "README.md", source_copy / "README.md")
        for package_dir in ("contextlatch", "contextlatch_core"):
            shutil.copytree(ROOT / package_dir, source_copy / package_dir)

        run([
            sys.executable, "-m", "pip", "wheel", "--no-deps",
            "--no-build-isolation", "--no-cache-dir", "--wheel-dir",
            str(wheelhouse), ".",
        ], cwd=source_copy)
        wheel = wheelhouse / EXPECTED_WHEEL
        if not wheel.is_file():
            built = ", ".join(path.name for path in wheelhouse.glob("*.whl")) or "none"
            raise RuntimeError(
                f"Expected {EXPECTED_WHEEL}; the build produced: {built}. "
                "Update EXPECTED_VERSION only after a deliberate package release."
            )

        run([
            sys.executable, "-m", "pip", "install", "--no-deps",
            "--no-cache-dir", "--target", str(target), str(wheel),
        ])
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(target)
        run([
            sys.executable, "-c",
            "from importlib.metadata import version; "
            "from pathlib import Path; "
            "import contextlatch; "
            "from contextlatch import ContextLatchMiddleware, FlaskContextLatch, SessionContextGate; "
            f"assert version('{PACKAGE}') == '{EXPECTED_VERSION}'; "
            "assert Path(contextlatch.__file__).resolve().is_relative_to(Path(__import__('os').environ['PYTHONPATH']).resolve()); "
            "assert all((ContextLatchMiddleware, FlaskContextLatch, SessionContextGate)); "
            "print('Installed wheel metadata and public imports verified.')",
        ], env=environment, cwd=temporary_path)
        release_dir = ROOT / "dist"
        release_dir.mkdir(exist_ok=True)
        release_artifact = release_dir / EXPECTED_WHEEL
        shutil.copy2(wheel, release_artifact)
        digest = hashlib.sha256(release_artifact.read_bytes()).hexdigest()
        print(f"Release check passed: {PACKAGE} {EXPECTED_VERSION}")
        print(f"Verified local artifact: {release_artifact}")
        print(f"SHA-256: {digest}")


if __name__ == "__main__":
    main()
