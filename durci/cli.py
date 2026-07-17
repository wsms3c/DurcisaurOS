#!/usr/bin/env python3

"""
`durci` command-line entry point
- parse arguments, ask for missing ones interactively if there is no args it is a guided session.
- invocation with full args is scriptable for CI.
- here we build transport and profiles and gelegate to the orchestrator.
- all the security logic is in core/control not here.
- passwords / keys are handeled via the class `Secret` and never stored.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from durci import config
from durci.core import profile as profile_mod
from durci.core import transaction as txn_mod
from durci.core.orchestrator import Orchestrator
from durci.transport.base import Transport
from durci.transport.local import LocalTransport
from durci.ui.console import Console
from durci.utils.secrets import Secret

# building the arguement parser
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArguementParser(
        prog = "durci",
        description = "A system hardening tool in alignement with CIS/ANSSI recommandations.
        Un util pour durcir les systèmes conformément aux recommandations CIS/ANSSI",
    )
    parser.add_argument("verb", nargs="?", choices=["audit", "harden", "rollback"],
                   help="what to do (prompted if omitted)")
    parser.add_argument("--target", help="'local', 'IP' or 'IP:PORT' (prompted if omitted)")
    parser.add_argument("--type", choices=config.TARGET_TYPES, default="linux",
                   help="target OS family (default: linux)")
    parser.add_argument("--level", type=int, choices=[1, 2, 3],
                   help="security level 1=minimal 2=medium 3=strict")
    parser.add_argument("--profile", help="path to a profile YAML (overrides --level default)")
    parser.add_argument("--report", help="write a Markdown audit report to this path")
    parser.add_argument("--check", action="store_true",
                   help="dry-run: show proposed changes, apply nothing")
    parser.add_argument("--engine", choices=["native", "ansible"], default="native",
                   help="execution engine for hardening (default: native)")
    parser.add_argument("--export", help="output directory for --engine ansible")
    parser.add_argument("--yes", action="store_true",
                   help="assume yes to all confirmations (non-interactive)")
    # SSH options (only used for remote targets)
    parser.add_argument("--user", default="root", help="SSH username (default: root)")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument("--key", help="SSH private key file (else prompts for a password)")
    return parser

def make_transport(target: str, args: argparse.Namespace, console: Console ) -> Transport:
    if target == "local":
        return LocalTransport()

    host, _, port = target.partition(":")
    port = int(port_s) if port_s else args.port

    # lazy import of ssh (paramiko) if target is not local
    from durci.transport.ssh import SSHTransport

    password = None
    if not args.key:
       console.info(f"Authenticating to {host} as {args.user} (nothing is stored)")
       password = Secret.prompt(f"SSH password for {args.user}@{host} ")
    return SSHTransport(host, port=port, username=args.user, password=password, key_filename=args.key)

def resolve_profile(args: argparse.Namespace, level: int):
    path = Path(args.profile) if args.profile else profile_mod.default_profile_path(args.type, level)

    if not path.exist():
        return FileNotFoundError(f"Profile not found at {path}")
    return profile_mod.load_profile(path)

# handeling the three main verbs

def do_audit(args: argparse.Namespace, console: Console) -> int:
    target = args.target or console.Ask("Target", default="local")
    level = args.level or int(console.Ask("Level", choices=["1", "2", "3"], default="1"))
    prof = resolve_profile(target, level)

    with make_transport(target, args, console) as transport:
        console.info(f"Auditing {transport.name} against {prof.name} ...")
        orc = Orchestrator(transport, prof)
        results = orc.audit()

    console.audit_table(results)
    console.summary(results)

    if args.report:
        from durci.core.report import render_markdown
        md = render_markdown(results, target=target, profile=prof, level=level)
        Path(args.report).write_text(md)
        console.success(f"Report written at {args.report}")

    return 0


def do_harden(args: argparse.Namespace, console: Console) -> int:
    target = args.target or console.ask("Target", default="local")
    level = args.level or int(console.ask("Level", choices=["1", "2", "3"], default="2"))
    prof = resolve_profile(args, level)

    if args.engine == "ansible":
        # lazy import for ansible format functionalities
        from durci.engines.ansible import export_playbook
        output = Path(args.export or "./durci-playbook")
        console.info(f"Exporting {prof.name} as an ansible playbook to {output}")
        export_playbook(prof, output) # raise NotImplementedError
        return 0

    dry_run = args.check
    if dry_run:
        console.warn("DRY-RUN: Proposed tweaks will be showed but NOT applied. ")

    def confirm(control, change) -> bool:
        console.propose(control, change)
        return console.confirm("Apply this change? ", default=False)

    with make_transport(target, args, console) as transport:
        console.info(f"Hardening {transport.name} to level {level} ({prof.name}) ")
        orc = Orchestrator(target, prof)
        results = orc.harden(
            dry_run=dry_run,
            confirm=None if dry_run else confirm,
            on_check=None,
        )
    if dry_run:
        for res in results:
            if res.change and (res.change.diff or res.change.note):
                console.propose(res.control, res.change)
    applied = sum(1 for r in results if r.change and r.change.applied)
    console.summary(results)
    if not dry_run:
        console.success(f"{applied} change(s) applied. Undo with: durci rollback")
    return 0


def do_rollback(args: argparse.Namespace, console: Console) -> int:
    runs = txn_mod.list_runs()
    if not runs:
        console.error("No transactions recorded — nothing to roll back.")
        return 1

    console.info("Recorded hardening runs:")
    for r in runs:
        console.print(f"  {r['run_id']}  ({len(r['actions'])} action(s))")

    target = args.target or console.ask("Target to roll back on", default="local")
    if not console.confirm(f"Roll back the latest run on {target}?", default=False):
        console.info("Aborted.")
        return 0

    with make_transport(target, args, console) as transport:
        steps = txn_mod.rollback(None, transport)
    for s in steps:
        console.success(s)
    return 0


# Entry point
def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(assume_yes=args.yes)
    console.banner()

    verb = args.verb or console.ask("Action", choices=["audit", "harden", "rollback"], default="audit")


    try:
        handler = {"audit": do_audit, "harden": do_harden, "rollback": do_rollback}[verb]
        handler(args, console)
    except (FileNotFoundError, LookupError, NotImplementedError, RuntimeError) as exc:
        console.error(str(exc))
        return 1
    except KeyboardInterrupt:
        console.print()
        console.warn("Interrupted.")
        return 130


if __name__ == '__main__':
    sys.exit(main())

