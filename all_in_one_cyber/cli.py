import click
from rich.console import Console

console = Console()


@click.group()
@click.version_option(message="%(version)s")
def main():
    """All-in-One Cybersecurity Tool (defensive only)."""
    pass


@main.command()
@click.argument("target")
def scan(target):
    """Run a basic passive scan against TARGET (placeholder)."""
    console.print(f"[green]Starting passive scan for[/green] {target}")
    # Placeholder for actual implementation
    console.print({"target": target, "status": "not-implemented"})


@main.command()
def version():
    """Show version."""
    import pkgutil
    from . import __version__

    console.print(f"all_in_one_cyber {__version__}")


@main.command()
@click.argument("target")
@click.option("--cert-details", is_flag=True, help="Show parsed certificate details")
@click.option("--warn-days", type=int, default=None, help="Warn if cert expires within this many days (0 to disable)")
@click.option("--output", type=click.Choice(["text", "json", "table"]), default=None, help="Output format")
@click.option("--json-file", type=click.Path(dir_okay=False, writable=True), default=None, help="Write JSON output to file")
def passive(target, cert_details: bool, warn_days: int, output: str, json_file: str):
    """Run a passive recon against TARGET (DNS + HTTP headers)."""
    from .passive import gather_passive
    import sys
    from pathlib import Path

    console.print(f"[green]Running passive recon for[/green] {target}")
    # load defaults from config if not provided
    from .config import load_config
    cfg = load_config()

    if warn_days is None:
        warn_days = cfg.get("warn_days", 30)
    if output is None:
        output = cfg.get("output", "text")

    result = gather_passive(target)

    def _print_text():
        if cert_details:
            sslinfo = result.get("ssl") or {}
            console.print("[bold]Certificate:[/bold]")
            console.print(f"Issuer: {sslinfo.get('issuer_cn')}")
            console.print(f"Subject: {sslinfo.get('subject_cn')}")
            console.print(f"Valid From: {sslinfo.get('not_before')}")
            console.print(f"Valid Until: {sslinfo.get('not_after')}")
            console.print(f"SANs: {sslinfo.get('subject_alt_names')}")
            console.print(f"Days until expiry: {sslinfo.get('days_until_expiry')}")

            days = sslinfo.get('days_until_expiry')
            if isinstance(days, int) and warn_days > 0 and days <= warn_days:
                console.print(f"[bold red]WARNING:[/bold red] Certificate expires in {days} days")
                sys.exit(2)
        else:
            console.print(result)

    def _print_json():
        import json

        out = {
            "target": result.get("target"),
            "resolved_ips": result.get("resolved_ips"),
            "http": result.get("http"),
            "ssl": result.get("ssl"),
        }
        # If cert expiry within warn_days, include warning and exit non-zero
        days = None
        try:
            days = result.get("ssl", {}).get("days_until_expiry")
        except Exception:
            days = None
        if isinstance(days, int) and warn_days > 0 and days <= warn_days:
            out["warning"] = f"Certificate expires in {days} days"
            print(json.dumps(out))
            if json_file:
                Path(json_file).write_text(json.dumps(out))
            sys.exit(2)
        if json_file:
            Path(json_file).write_text(json.dumps(out))
        print(json.dumps(out))

    def _print_table():
        from rich.table import Table

        table = Table(title=f"Passive recon: {target}")
        table.add_column("Field")
        table.add_column("Value")
        table.add_row("Resolved IPs", ", ".join(result.get("resolved_ips") or []))
        http = result.get("http") or {}
        table.add_row("HTTP status", str(http.get("status_code")))
        if cert_details:
            sslinfo = result.get("ssl") or {}
            table.add_row("Issuer", str(sslinfo.get("issuer_cn")))
            table.add_row("Subject", str(sslinfo.get("subject_cn")))
            table.add_row("Valid Until", str(sslinfo.get("not_after")))
            table.add_row("Days until expiry", str(sslinfo.get("days_until_expiry")))
            days = sslinfo.get("days_until_expiry")
            if isinstance(days, int) and warn_days > 0 and days <= warn_days:
                console.print(table)
                console.print(f"[bold red]WARNING:[/bold red] Certificate expires in {days} days")
                sys.exit(2)
        console.print(table)

    if output == "text":
        _print_text()
    elif output == "json":
        _print_json()
    else:
        _print_table()


@main.command()
@click.argument("targets", nargs=-1)
@click.option("--cert-details", is_flag=True, help="Show parsed certificate details")
@click.option("--warn-days", type=int, default=None, help="Warn if cert expires within this many days (0 to disable)")
@click.option("--output", type=click.Choice(["text", "json", "table"]), default=None, help="Output format")
@click.option("--json-file", type=click.Path(dir_okay=False, writable=True), default=None, help="Write JSON output to file")
@click.option("--workers", type=int, default=None, help="Number of worker threads to use (defaults to auto)")
@click.option("--timeout", type=float, default=None, help="Per-target timeout in seconds (float)")
@click.option("--retries", type=int, default=None, help="Number of retries on failure per target")
@click.option("--backoff", type=float, default=None, help="Initial backoff seconds between retries (exponential)")
@click.option("--backoff-jitter", type=float, default=None, help="Max random jitter seconds added to backoff sleep")
@click.option("--retryable-errors", multiple=True, help="Error strings which are retryable (can be repeated)")
@click.option("--retryable-exceptions", multiple=True, help="Exception class names which are retryable (can be repeated)")
def scan(targets, cert_details: bool, warn_days: int, output: str, json_file: str, workers: int, timeout: float, retries: int, backoff: float, backoff_jitter: float, retryable_errors: tuple, retryable_exceptions: tuple):
    """Run a scan (orchestrates modules) against one or more TARGETS."""
    from .passive import gather_passive
    from .config import load_config
    from pathlib import Path
    import json
    import sys

    cfg = load_config()
    if warn_days is None:
        warn_days = cfg.get("warn_days", 30)
    if output is None:
        output = cfg.get("output", "text")
    if timeout is None:
        timeout = cfg.get("timeout", None)
    if retries is None:
        retries = cfg.get("retries", 0)
    if backoff is None:
        backoff = cfg.get("backoff", 0.5)
    if backoff_jitter is None:
        backoff_jitter = cfg.get("backoff_jitter", 0.0)
    # normalize retryable lists (CLI options override config if provided)
    if retryable_errors:
        retryable_errors_list = list(retryable_errors)
    else:
        retryable_errors_list = cfg.get("retryable_errors", []) or []
    if retryable_exceptions:
        retryable_exceptions_list = list(retryable_exceptions)
    else:
        retryable_exceptions_list = cfg.get("retryable_exceptions", []) or []

    if not targets:
        console.print("[red]No targets specified. Provide at least one target.[/red]")
        sys.exit(1)

    # run passive gather in parallel for multiple targets, with retries
    from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError
    import os
    import time

    results = []
    max_workers = workers if (workers and workers > 0) else min(32, (os.cpu_count() or 1) + 4)
    # wrapper to call gather_passive with retries and exponential backoff
    import random

    def call_with_retries(tgt):
        attempt = 0
        cur_backoff = backoff or 0
        while True:
            attempt += 1
            try:
                res = gather_passive(tgt)
                # consider returned dict with 'error' as failure eligible for retry
                if isinstance(res, dict) and res.get("error"):
                    errstr = str(res.get("error"))
                    can_retry = (not retryable_errors_list) or any(errstr == e for e in retryable_errors_list)
                    if can_retry and attempt <= retries:
                        jitter = random.uniform(0, backoff_jitter or 0)
                        time.sleep(cur_backoff + jitter)
                        cur_backoff = cur_backoff * 2 if cur_backoff else 0
                        continue
                    return res
                return res
            except Exception as e:
                exc_name = e.__class__.__name__
                exc_full = f"{e.__class__.__module__}.{exc_name}"
                can_retry_exc = (not retryable_exceptions_list) or any(exc_name == x or exc_full == x for x in retryable_exceptions_list)
                if can_retry_exc and attempt <= retries:
                    jitter = random.uniform(0, backoff_jitter or 0)
                    time.sleep(cur_backoff + jitter)
                    cur_backoff = cur_backoff * 2 if cur_backoff else 0
                    continue
                return {"target": tgt, "error": str(e)}

    future_map = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        for t in targets:
            future_map[ex.submit(call_with_retries, t)] = t

        # collect results per-future, enforcing per-target timeout when specified
        for fut, tgt in list(future_map.items()):
            try:
                if timeout is not None:
                    res = fut.result(timeout=timeout)
                else:
                    res = fut.result()
                results.append(res)
            except TimeoutError:
                fut.cancel()
                results.append({"target": tgt, "error": "timeout"})
            except Exception as e:
                results.append({"target": tgt, "error": str(e)})

    if output == "json":
        out = {"results": results}
        # check warnings across results
        warn_msgs = []
        for r in results:
            days = r.get("ssl", {}).get("days_until_expiry")
            if isinstance(days, int) and warn_days > 0 and days <= warn_days:
                warn_msgs.append(f"{r.get('target')}: cert expires in {days} days")
        if warn_msgs:
            out["warnings"] = warn_msgs
            print(json.dumps(out))
            if json_file:
                Path(json_file).write_text(json.dumps(out))
            sys.exit(2)
        if json_file:
            Path(json_file).write_text(json.dumps(out))
        print(json.dumps(out))
        return

    if output == "table":
        from rich.table import Table
        table = Table(title="Scan results")
        table.add_column("Target")
        table.add_column("IPs")
        table.add_column("HTTP")
        table.add_column("DaysUntilExpiry")
        for r in results:
            table.add_row(
                r.get("target") or "",
                ", ".join(r.get("resolved_ips") or []),
                str((r.get("http") or {}).get("status_code")),
                str((r.get("ssl") or {}).get("days_until_expiry")),
            )
        console.print(table)
        # warn if any expiring
        for r in results:
            days = r.get("ssl", {}).get("days_until_expiry")
            if isinstance(days, int) and warn_days > 0 and days <= warn_days:
                console.print(f"[bold red]WARNING:[/bold red] {r.get('target')} certificate expires in {days} days")
                sys.exit(2)
        return

    # text output
    for r in results:
        console.print(f"[green]Target:[/green] {r.get('target')}")
        console.print(r)
        days = r.get("ssl", {}).get("days_until_expiry")
        if isinstance(days, int) and warn_days > 0 and days <= warn_days:
            console.print(f"[bold red]WARNING:[/bold red] {r.get('target')} certificate expires in {days} days")
            sys.exit(2)



@main.command()
@click.argument("target")
@click.option("--action", type=click.Choice(["suggest", "block", "alert"]), default="suggest", help="Recommended remediation action")
@click.option("--webhook", type=str, default=None, help="Optional webhook URL to POST an alert to (dry-run by default)")
@click.option("--soar-url", type=str, default=None, help="Optional SOAR/EDR API URL to POST an event to")
@click.option("--soar-token", type=str, default=None, help="Optional SOAR/EDR API token (Bearer). Not stored on disk.")
@click.option("--apply", is_flag=True, help="Attempt to apply changes (explicit consent required)")
@click.option("--force", is_flag=True, help="Force applying changes (must be combined with --apply and confirmation)")
def remediate(target: str, action: str, webhook: str, soar_url: str, soar_token: str, apply: bool, force: bool):
    """Perform safe remediation suggestions for TARGET (dry-run).

    This command is intentionally conservative: it will suggest firewall commands and
    can POST a JSON alert to a webhook. It does not execute firewall changes by default.
    """
    from .passive import gather_passive
    from .remediation import generate_firewall_command, send_webhook_alert, apply_firewall_command

    console.print(f"[yellow]Gathering information for remediation of[/yellow] {target}")
    res = gather_passive(target)
    ips = res.get("resolved_ips") or []

    payload = {
        "target": target,
        "resolved_ips": ips,
        "http": res.get("http"),
        "ssl": res.get("ssl"),
        "recommended_action": action,
    }

    # Send webhook first if requested
    if webhook:
        console.print(f"[blue]Sending alert to webhook (dry-run):[/blue] {webhook}")
        ok = send_webhook_alert(webhook, payload)
        console.print(f"Webhook result: {ok}")

    # Optionally send to SOAR/EDR
    if soar_url:
        console.print(f"[blue]Sending event to SOAR/EDR endpoint (dry-run unless --apply --force and confirmation):[/blue] {soar_url}")
        soar_resp = send_to_soar(soar_url, soar_token, payload)
        console.print(f"SOAR response: {soar_resp}")

    if not ips:
        console.print("[yellow]No resolved IPs found; nothing to remediate.[/yellow]")
        return

    console.print("[bold]Remediation suggestions (dry-run):[/bold]")
    suggestions = []
    for ip in ips:
        cmd = generate_firewall_command(ip, action="block")
        console.print(f" - {cmd}")
        suggestions.append(cmd)

    # If user asked to apply, require explicit confirmation or env guard
    if apply:
        if not force:
            console.print("[red]Apply requested but --force not provided. To execute live changes require --apply --force.[/red]")
            console.print("Dry-run only: no system changes were made.")
            return

        # Confirm: either environment variable must be set OR interactive confirmation accepted
        import os

        env_guard = os.environ.get("ALLINONE_ALLOW_FIREWALL_CHANGES") == "1"
        confirmed = False
        if env_guard:
            confirmed = True
        else:
            console.print("[red]About to APPLY firewall changes to the local host.[/red]")
            console.print("This action is potentially disruptive. Type 'YES' to confirm:")
            try:
                ans = input().strip()
            except Exception:
                ans = ""
            if ans == "YES":
                confirmed = True

        if not confirmed:
            console.print("Confirmation not provided. Aborting apply. Dry-run only.")
            return

        # Execute the commands and report results
        executed = []
        for c in suggestions:
            res = execute_firewall_command(c, execute=True)
            executed.append(res)
            console.print(f"Executed: {res}")

        # If SOAR configured, send post-apply event
        if soar_url:
            post_payload = {"target": target, "applied": executed}
            console.print("[blue]Posting apply result to SOAR/EDR endpoint...[/blue]")
            post_resp = send_to_soar(soar_url, soar_token, post_payload)
            console.print(f"SOAR post response: {post_resp}")
    else:
        console.print("Dry-run complete. To apply changes, re-run with --apply --force and set ALLINONE_ALLOW_FIREWALL_CHANGES=1 or confirm interactively.")



@main.command()
@click.option("--critical-ports", default="22,3389", help="Comma-separated list of critical ports to restrict/block by default")
@click.option("--block-ip", multiple=True, help="Specific IP addresses to block immediately (can be repeated)")
@click.option("--apply", is_flag=True, help="Attempt to apply suggested hardening changes (requires --force)")
@click.option("--force", is_flag=True, help="Force apply (must be combined with --apply and confirmation)")
def harden(critical_ports: str, block_ip: tuple, apply: bool, force: bool):
    """Suggest and (optionally) apply basic host hardening steps to make attacks harder.

    This command is conservative: suggestions are printed and nothing is executed unless
    `--apply --force` are provided and explicit confirmation or env guard is present.
    """
    from .remediation import (
        detect_listening_ports,
        generate_port_restriction_command,
        generate_firewall_command,
        execute_firewall_command,
    )
    import os

    console.print("[green]Detecting listening ports...[/green]")
    ports = detect_listening_ports()
    console.print(f"Found {len(ports)} listening entries")
    # Show summary
    for p in ports:
        console.print(f" - {p.get('proto').upper()} {p.get('address')}:{p.get('port')}")

    # Suggest restricting critical ports
    try:
        critical = [int(x.strip()) for x in critical_ports.split(",") if x.strip()]
    except Exception:
        critical = []

    suggestions = []
    for p in ports:
        if p.get("port") in critical:
            cmd = generate_port_restriction_command(p.get("port"), action="block")
            console.print(f"Suggestion: Restrict external access to port {p.get('port')}: {cmd}")
            suggestions.append(cmd)

    # Suggest blocking provided IPs
    for ip in block_ip:
        cmd = generate_firewall_command(ip, action="block")
        console.print(f"Suggestion: Block IP {ip}: {cmd}")
        suggestions.append(cmd)

    if apply:
        if not force:
            console.print("[red]Apply requested but --force not provided. Aborting.[/red]")
            return

        env_guard = os.environ.get("ALLINONE_ALLOW_FIREWALL_CHANGES") == "1"
        confirmed = False
        if env_guard:
            confirmed = True
        else:
            console.print("[red]About to APPLY hardening firewall changes to the local host.[/red]")
            console.print("Type 'YES' to confirm:")
            try:
                ans = input().strip()
            except Exception:
                ans = ""
            if ans == "YES":
                confirmed = True

        if not confirmed:
            console.print("Confirmation not provided. Aborting apply. Dry-run only.")
            return

        results = []
        for c in suggestions:
            res = execute_firewall_command(c, execute=True)
            results.append(res)
            console.print(f"Executed: {res}")
        console.print("Hardening apply complete.")
    else:
        console.print("Dry-run complete. Re-run with --apply --force to execute changes (requires confirmation or ALLINONE_ALLOW_FIREWALL_CHANGES=1).")


@main.command()
@click.option("--log-file", type=click.Path(exists=False), default=None, help="Path to log file to monitor (if omitted, reads stdin)")
@click.option("--pattern", default=r'(?P<ip>\d+\.\d+\.\d+\.\d+)', help="Regex with a named group 'ip' or one capturing group to extract offending IP")
@click.option("--threshold", type=int, default=5, help="Number of offences before banning")
@click.option("--window", type=int, default=60, help="Time window in seconds to count offences")
@click.option("--ban-duration", type=int, default=300, help="Ban duration in seconds")
@click.option("--apply", is_flag=True, help="Apply bans (requires --force)")
@click.option("--force", is_flag=True, help="Force apply (must be combined with --apply and confirmation)")
def monitor(log_file: str, pattern: str, threshold: int, window: int, ban_duration: int, apply: bool, force: bool):
    """Run a simple fail2ban-like monitor on a log file or stdin.

    This tool is conservative: it will not apply firewall bans unless `--apply --force`
    are provided and confirmation is accepted or `ALLINONE_ALLOW_FIREWALL_CHANGES=1`.
    """
    from .monitor import LogMonitor
    import os

    apply_flag = apply and force
    monitor = LogMonitor(pattern=pattern, threshold=threshold, window_seconds=window, ban_duration=ban_duration, apply=apply, force=force)

    if log_file:
        console.print(f"Monitoring file: {log_file}")
        try:
            with open(log_file, "r", encoding="utf-8", errors="ignore") as fh:
                # tail-like behavior: read existing lines then follow
                for ln in fh:
                    for res in monitor.run([ln]):
                        console.print(f"Action: {res}")
                # follow new lines
                while True:
                    where = fh.tell()
                    line = fh.readline()
                    if not line:
                        time.sleep(0.5)
                        fh.seek(where)
                    else:
                        for res in monitor.run([line]):
                            console.print(f"Action: {res}")
        except KeyboardInterrupt:
            console.print("Stopped monitoring.")
    else:
        console.print("Reading lines from stdin... (Ctrl-C to stop)")
        try:
            import sys
            for ln in sys.stdin:
                for res in monitor.run([ln]):
                    console.print(f"Action: {res}")
        except KeyboardInterrupt:
            console.print("Stopped monitoring.")


if __name__ == "__main__":
    main()
