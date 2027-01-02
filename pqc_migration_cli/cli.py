"""Console script entry points for pqc-migration-skill."""

import sys

from . import __version__, ensure_scripts_path

USAGE = """\
usage: pqc-migration-skill <command> [args...]

Post-Quantum Cryptography (PQC) audit and migration CLI.

commands:
  scan [args...]      Scan a repository for quantum-vulnerable crypto
  cert [args...]      Inspect a single X.509 certificate (.pem/.der/.cer/.crt)
  tls [args...]       Probe a live TLS endpoint for hybrid X25519MLKEM768
  tls-logs [args...]  Summarize negotiated TLS groups from server logs (offline)
  install [args...]   Install slash commands / skills for coding agents
  selftest            Run the built-in scanner self-test

options:
  -h, --help          Show this help message and exit
  -V, --version       Show version and exit
"""


def _dispatch(command, args, prog):
    ensure_scripts_path()
    old_argv = sys.argv
    sys.argv = [prog] + list(args)
    try:
        if command == "scan":
            import scan_repo
            res = scan_repo.main()
        elif command == "cert":
            import cert_inspect
            res = cert_inspect.main()
        elif command == "tls":
            import check_tls
            res = check_tls.main()
        elif command == "tls-logs":
            import summarize_tls_logs
            res = summarize_tls_logs.main()
        elif command == "install":
            import install_commands
            res = install_commands.main()
        elif command == "selftest":
            import selftest
            res = selftest.main()
        else:
            print(f"error: unknown command '{command}'\n", file=sys.stderr)
            print(USAGE, file=sys.stderr, end="")
            return 2
        return res if isinstance(res, int) else 0
    finally:
        sys.argv = old_argv


def scan_main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    return _dispatch("scan", args, "pqc-scan")


def cert_main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    return _dispatch("cert", args, "pqc-cert")


def tls_main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    return _dispatch("tls", args, "pqc-check-tls")


def tls_logs_main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    return _dispatch("tls-logs", args, "pqc-tls-logs")


def install_main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    return _dispatch("install", args, "pqc-install")


def selftest_main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    return _dispatch("selftest", args, "pqc-selftest")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help"):
        print(USAGE, end="")
        return 0
    if args[0] in ("-V", "--version"):
        print(f"pqc-migration-skill {__version__}")
        return 0
    command, rest = args[0], args[1:]
    return _dispatch(command, rest, f"pqc-migration-skill {command}")
