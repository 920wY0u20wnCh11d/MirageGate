#!/usr/bin/env python3
"""Use a Docker CLI config that works when the credential helper does not.

Docker stores registry logins in an external helper when
``~/.docker/config.json`` contains ``credsStore`` or ``credHelpers``.  The
helper needs a desktop session (D-Bus, X11, macOS Keychain, ...); in a
headless shell, over SSH, or from a service manager it exits non-zero.  The
CLI then aborts any operation that resolves a registry image, including
``docker compose build``, with::

    error getting credentials - err: exit status 1, out: `Cannot autolaunch
    D-Bus without X11 $DISPLAY`

Every base image in this project is public and needs no credentials.  When a
configured helper is unusable this script writes a sanitized copy of the
config - same inline ``auths``, but pointed at a bundled no-credentials
helper instead of the broken one - next to the original, links the CLI
plugin/context/build-cache directories so compose keeps working, and prints
the directory for ``DOCKER_CONFIG``.  When every helper responds, it prints
nothing and the caller keeps the normal config.

Set ``MIRAGE_DOCKER_AUTH_FALLBACK=disabled`` to opt out.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FALLBACK_DIRNAME = ".miragegate-fallback"
HELPER_TIMEOUT = 5.0
# Directories next to config.json that the CLI reads and that must survive
# the DOCKER_CONFIG relocation.  cli-plugins keeps `docker compose` working;
# contexts keeps a non-default docker context (rootless, remote daemon); buildx
# keeps the existing build cache instead of cold-starting a second one.
LINKED_DIRS = ("cli-plugins", "contexts", "buildx")

# Name of the bundled helper that reports "no credentials".  compose/buildx
# probes *some* helper even when the config names none, so the fallback config
# must name one that cannot fail; inline ``auths`` are still consulted first.
NEUTRAL_HELPER = "miragegate-none"
SHIM_NAME = f"docker-credential-{NEUTRAL_HELPER}"


def source_config_dir() -> Path:
    """Return the Docker CLI config directory currently in effect."""
    configured = os.environ.get("DOCKER_CONFIG", "")
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".docker"


def helper_names(config: dict) -> list[str]:
    """List the distinct credential helpers the config asks Docker to run."""
    names: list[str] = []

    store = config.get("credsStore")
    if isinstance(store, str) and store.strip():
        names.append(store.strip())

    helpers = config.get("credHelpers")
    if isinstance(helpers, dict):
        for value in helpers.values():
            if isinstance(value, str) and value.strip() and value.strip() not in names:
                names.append(value.strip())
    return names


def helper_works(name: str) -> tuple[bool, str]:
    """Probe one helper.  Returns (usable, reason-if-not)."""
    executable = shutil.which(f"docker-credential-{name}")
    if not executable:
        return False, "executable not found"
    try:
        proc = subprocess.run(
            [executable, "list"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=HELPER_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return False, f"timed out after {HELPER_TIMEOUT:.0f}s"
    except OSError as exc:
        return False, str(exc)
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        return False, detail[0] if detail else f"exit {proc.returncode}"
    return True, ""


def fallback_config(config: dict) -> dict:
    """Copy of ``config`` pointed at the neutral helper.

    Inline ``auths`` survive, so private registries that were logged in
    without the store keep working; registries whose credentials lived only
    in the unusable store resolve anonymously (and fail their pull) instead of
    aborting unrelated public-image builds.
    """
    data = copy.deepcopy(config)
    data["credsStore"] = NEUTRAL_HELPER
    data.pop("credHelpers", None)
    return data


def install_shim(destination: Path) -> None:
    """Drop the neutral helper into the fallback config directory."""
    binary_dir = destination / "bin"
    binary_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(binary_dir, 0o700)
    shim = Path(__file__).resolve().with_name(SHIM_NAME)
    target = binary_dir / SHIM_NAME
    shutil.copyfile(shim, target)
    os.chmod(target, 0o755)


def write_fallback(source: Path, config: dict) -> Path:
    """Write the fallback config, helper shim and directory links."""
    destination = source / FALLBACK_DIRNAME
    destination.mkdir(mode=0o700, exist_ok=True)
    os.chmod(destination, 0o700)

    payload = json.dumps(fallback_config(config), indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".config.", suffix=".json", dir=destination)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, destination / "config.json")
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise

    install_shim(destination)

    for name in LINKED_DIRS:
        target = source / name
        link = destination / name
        if not target.is_dir() or link.is_symlink() or link.exists():
            continue
        try:
            link.symlink_to(target.resolve(), target_is_directory=True)
        except OSError:
            # A missing link only costs plugin/context discovery, not builds.
            pass
    return destination


def main() -> int:
    if os.environ.get("MIRAGE_DOCKER_AUTH_FALLBACK", "").lower() in {
        "0", "false", "off", "disabled", "no",
    }:
        return 0

    source = source_config_dir()
    # DOCKER_CONFIG may already point at the fallback from a parent process.
    if source.name == FALLBACK_DIRNAME:
        return 0

    config_path = source / "config.json"
    if not config_path.is_file():
        return 0
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    if not isinstance(config, dict):
        return 0

    names = helper_names(config)
    if not names:
        return 0

    broken: list[tuple[str, str]] = []
    for name in names:
        usable, reason = helper_works(name)
        if not usable:
            broken.append((name, reason))
    if not broken:
        return 0

    for name, reason in broken:
        print(
            f"warning: docker credential helper 'docker-credential-{name}' is "
            f"unusable ({reason})",
            file=sys.stderr,
        )
    try:
        destination = write_fallback(source, config)
    except OSError as exc:
        print(f"warning: cannot write fallback Docker config: {exc}", file=sys.stderr)
        return 0

    print(
        f"warning: using a fallback Docker config at {destination} "
        "(neutral helper, public images need no login)",
        file=sys.stderr,
    )
    print(
        "warning: repair the credential helper/keyring, or keep this "
        "DOCKER_CONFIG, to silence this",
        file=sys.stderr,
    )
    print(destination)
    return 0


if __name__ == "__main__":
    sys.exit(main())
