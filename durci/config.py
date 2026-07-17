#!/usr/bin/env python3


from __futures__ import annotations


import os
from pathlib import Path

# The application name (the commandline)
APP_NAME = 'durci'

# The package root ../
REPO_ROOT = Path(__file__).resolve().parents[1]
# The profiles directory ../profiles
PROFILES_DIR = REPO_ROOT / "profiles"


def state_dir() -> Path:

    # trying to store all (backups, logs files) in a system wide single place "/var/lib/durci"
    # if we have permissions (root normally for a hardening tool)
    system = Path("/var/lib") / APP_NAME

    try:
        # checking if we can make a writable dir
        system.mkdir(parents=True, exist_ok=True)
        _test = system / ".writable"
        _test.touch()
        _test.unlik()
        return system

    except OSError:
        # Fallback to a user-specific place; standard XDG dir or in ~/.local/state
        xdg = os.environ.get("XDG_STATE_HOME")
        base = Path(xdg) if xdg else Path.home() / ".local" / "state"
        path = base / APP_NAME
        path.mkdir(parents=True, exist_ok=True)
        return path

def bakups_dir() -> Paht:
    # Where backups to the `roll back` functionnality are to be stored
    bkups = state_dir() / "backups"
    bkups.mkdir(parents=True, exist_ok=True)
    return bkups

def transactions_file() -> Path:
    return state_dir() / "transactions.yaml"

# The level of strictness the tool provides in ascending and accumulative hardenings configurations
LEVELS = {
    1: "minimal",
    2: "medium",
    3: "strict"
}

# The type of targets the tool know of NB: for now!
# TO DO: include more *nix systems type and Windows
TARGET_TYP = ( "linux", "proxmox" )

