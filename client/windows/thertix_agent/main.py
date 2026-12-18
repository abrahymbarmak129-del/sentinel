"""Command line entry point.

    python -m thertix_agent              start the agent and open the local UI
    python -m thertix_agent --no-ui      run headless (warnings still show)
    python -m thertix_agent --simulate   seed demo detections, then serve the UI
    python -m thertix_agent --self-test  run the built in checks and exit
    python -m thertix_agent --diagnose   print what the agent can see on this PC
    python -m thertix_agent --scan PATH  scan one file or folder and print the verdict
    python -m thertix_agent --scan-usb E scan a drive now, block what it finds, print the result
    python -m thertix_agent --devices    list the removable drives this PC can see
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import threading
import time
import webbrowser
from typing import Any, Dict, Optional

from . import __version__, config as config_mod
from . import platform_win
from .auth import Session
from .notify import Notifier
from .quarantine import Quarantine
from .report import Reporter
from .reputation import Reputation
from .store import Store
from .sync import SyncWorker
from .ui import UiServer
from .watcher import Agent


def setup_logging() -> str:
    path = config_mod.log_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        handlers=[logging.FileHandler(path, encoding="utf-8")],
    )
    return path


def build(cfg: Dict[str, Any]):
    os.makedirs(config_mod.app_data_dir(), exist_ok=True)
    store = Store(config_mod.db_path())
    quarantine = Quarantine(config_mod.quarantine_dir(cfg), store)
    agent_cfg = cfg.get("agent") or {}
    notifier = Notifier(
        lang=agent_cfg.get("language") or "en",
        enabled=bool(agent_cfg.get("notify", True)),
        min_severity=agent_cfg.get("notify_min_severity") or "medium",
    )
    reputation = Reputation(cfg, store)
    session = Session(cfg)
    sync = SyncWorker(cfg, store, session)
    reporter = Reporter(cfg, store)
    agent = Agent(cfg, store, quarantine, notifier, reputation, sync, reporter=reporter)
    return store, quarantine, notifier, reputation, sync, session, agent, reporter


def diagnose(cfg: Dict[str, Any], agent: Agent) -> int:
    status = agent.status()
    print("Thertix Endpoint Agent %s" % __version__)
    print("platform            : %s" % sys.platform)
    print("data directory      : %s" % config_mod.app_data_dir())
    print("config file         : %s" % config_mod.current_path())
    print("quarantine folder   : %s" % config_mod.quarantine_dir(cfg))
    print("running as admin    : %s" % platform_win.is_admin())
    print("watch folders       : %s" % ", ".join(status["watch_dirs"]) or "(none)")
    print("platform url        : %s" % ((cfg.get("platform") or {}).get("base_url") or "(not set)"))
    print("publishable key     : %s" % ("set" if (cfg.get("platform") or {}).get("publishable_key") else "missing"))
    auth = agent.sync.session.status()
    print("signed in           : %s" % (auth["email"] if auth["signed_in"] else "no"))
    print("reputation lookup   : %s" % ("enabled" if agent.reputation.available else "disabled"))
    procs = platform_win.list_processes()
    print("processes visible   : %d" % len(procs))
    conns = platform_win.list_connections(procs)
    print("connections visible : %d" % len(conns))
    print("startup entries     : %d" % len(platform_win.list_autoruns()))
    from . import scanner as scanner_mod
    from .usb import list_drives
    report = agent.reporter.status() if agent.reporter is not None else {}
    if report.get("enabled"):
        print("dashboard reporting : on -> %s" % report.get("url"))
    elif not report.get("token_present", False):
        print("dashboard reporting : off (no ingest key set: THERTIX_INGEST_TOKEN or the Settings page)")
    else:
        print("dashboard reporting : off (no ingest URL)")
    print("scanner layers      : %s" % ", ".join(
        ["hash", "content", "structure", "archive"] + (["defender"] if scanner_mod.defender_path() else [])))
    print("signatures loaded   : %d" % len(scanner_mod.load_signatures(cfg)["hashes"]))
    drives = list_drives(include_fixed=bool((cfg.get("usb") or {}).get("include_fixed", False)))
    print("removable drives    : %s" % (", ".join(
        "%s (%s)" % (d["root"], d.get("label") or "no label") for d in drives) or "none attached"))
    return 0


def self_test() -> int:
    """Small built in sanity check that does not need a display."""
    import unittest

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tests_dir = os.path.join(root, "tests")
    if not os.path.isdir(tests_dir):
        print("tests folder not found next to the package; run tests/run_tests.py instead")
        return 1
    sys.path.insert(0, root)
    suite = unittest.defaultTestLoader.discover(tests_dir, pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(prog="thertix-agent", description="Thertix Windows endpoint agent")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--no-ui", action="store_true", help="do not start the local web UI")
    parser.add_argument("--no-agent", action="store_true", help="start the UI only (no scanning)")
    parser.add_argument("--port", type=int, default=None, help="local UI port (default 8787)")
    parser.add_argument("--headless", action="store_true", help="do not open a browser window")
    parser.add_argument("--simulate", action="store_true", help="seed demo detections before serving")
    parser.add_argument("--data-dir", default=None, help="override the data directory")
    parser.add_argument("--lang", choices=["en", "ar"], default=None)
    parser.add_argument("--self-test", action="store_true", help="run the test suite and exit")
    parser.add_argument("--diagnose", action="store_true", help="print what the agent can see and exit")
    parser.add_argument("--scan", default=None, metavar="PATH", help="scan a file or folder and print the verdict")
    parser.add_argument("--block", action="store_true", help="with --scan on a folder: block what it finds instead of only reporting")
    parser.add_argument("--scan-usb", default=None, metavar="DRIVE", help="scan a drive now and block what it finds")
    parser.add_argument("--devices", action="store_true", help="list removable drives and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    if args.data_dir:
        os.environ["THERTIX_DATA_DIR"] = os.path.abspath(args.data_dir)
    if args.lang:
        os.environ["THERTIX_LANG"] = args.lang

    log_file = setup_logging()
    cfg = config_mod.load()
    if args.lang:
        cfg.setdefault("agent", {})["language"] = args.lang
    store, quarantine, notifier, reputation, sync, session, agent, reporter = build(cfg)
    logging.getLogger("thertix").info("starting agent version %s, log %s", __version__, log_file)

    if args.diagnose:
        return diagnose(cfg, agent)

    if args.devices:
        from .usb import list_drives
        drives = list_drives(include_fixed=bool((cfg.get("usb") or {}).get("include_fixed", False)))
        if not drives:
            print("no removable drive attached")
        for drive in drives:
            print("%s  %-16s %-8s %8.1f GB  serial %s" % (
                drive["root"], (drive.get("label") or "-")[:16], drive.get("filesystem") or "-",
                (drive.get("size_bytes") or 0) / 1e9, drive.get("serial") or "-"))
        store.close()
        return 0

    if args.scan:
        outcome = agent.scan_path_now(args.scan, block=bool(args.block))
        store.close()
        if not outcome.get("ok"):
            print("scan failed: %s" % outcome.get("error"))
            return 2
        if outcome.get("kind") == "folder":
            summary = outcome["summary"]
            print("folder %s" % summary["root"])
            print("  files seen    : %d" % summary["files_seen"])
            print("  files scanned : %d" % summary["files_scanned"])
            print("  skipped       : %d (media, not hashed)" % summary["files_skipped"])
            print("  malicious     : %d" % len(summary["malicious"]))
            print("  suspicious    : %d" % len(summary["suspicious"]))
            if summary["stopped_early"]:
                print("  stopped early : %s" % summary["stopped_early"])
            for item in summary["malicious"] + summary["suspicious"]:
                print("   %-11s %s" % (item["verdict"], item["path"]))
                for finding in item.get("findings") or []:
                    print("      - %s (%s, %s)" % (finding.get("id"), finding.get("layer"), finding.get("evidence")))
        else:
            result = outcome["result"]
            print("%s: %s (score %s, %s ms, layers: %s)" % (
                result["path"], result["verdict"].upper(), result["score"], result["duration_ms"],
                ", ".join(result["layers"]) or "none"))
            print("sha256: %s" % (result["sha256"] or "-"))
            for finding in result["findings"]:
                print("  - %-28s %-9s %-9s %s" % (
                    finding.get("id"), finding.get("layer"), finding.get("severity"), finding.get("evidence")))
            for note in result["notes"]:
                print("  note: %s" % note)
        return 0

    if args.scan_usb:
        record = agent.scan_usb_now(args.scan_usb)
        store.close()
        print("drive %s: %s (%d file(s) blocked)" % (record["root"], record["verdict"], len(record.get("blocked") or [])))
        for item in record.get("malicious") or []:
            print("  malicious  %s" % item.get("path"))
        for item in record.get("suspicious") or []:
            print("  suspicious %s" % item.get("path"))
        for item in record.get("blocked") or []:
            print("  blocked    %s (%s)" % (item.get("path"), item.get("method")))
        for item in record.get("left_in_place") or []:
            print("  NOT blocked %s (%s)" % (item.get("path"), item.get("reason")))
        return 0

    if args.simulate:
        from . import demo
        demo_root = os.path.join(config_mod.app_data_dir(), "demo")
        summary = demo.seed(agent, cfg, demo_root)
        print("demo seeded: %(detections)d detections, %(events)d events, %(quarantined)d quarantined" % summary)

    if not args.no_agent:
        agent.start()

    ui: Optional[UiServer] = None
    port = args.port or int((cfg.get("agent") or {}).get("ui_port") or 8787)
    if not args.no_ui:
        for candidate in range(port, port + 8):
            try:
                ui = UiServer(agent, store, quarantine, sync, reputation, cfg, session=session, port=candidate)
                url = ui.start()
                print("Thertix agent UI: %s" % url)
                break
            except OSError as exc:
                if candidate == port + 7:
                    print("could not bind the local UI port: %s" % exc)
                    ui = None
        if ui and not args.headless:
            threading.Timer(0.8, lambda: webbrowser.open(ui.url())).start()

    if args.no_agent and args.no_ui:
        print("nothing to do: both the agent and the UI are disabled")
        return 2

    print("Thertix endpoint agent running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        agent.stop()
        if ui:
            ui.stop()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
