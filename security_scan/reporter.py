"""Rich terminal reporter and JSON exporter."""

import json
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box
from rich.rule import Rule

from .models import Report, Finding, Severity

console = Console()

SEVERITY_STYLES = {
    Severity.PASS: ("[bold green]PASS[/bold green]", "green"),
    Severity.WARN: ("[bold yellow]WARN[/bold yellow]", "yellow"),
    Severity.FAIL: ("[bold red]FAIL[/bold red]", "red"),
    Severity.INFO: ("[bold blue]INFO[/bold blue]", "blue"),
}

SEVERITY_ICONS = {
    Severity.PASS: "✔",
    Severity.WARN: "⚠",
    Severity.FAIL: "✖",
    Severity.INFO: "ℹ",
}

BANNER = r"""
 __  __                     _                 ____
|  \/  | __ _ _ __ ___| |__  _ __ ___   __ _| | | _____      __
| |\/| |/ _` | '__/ __| '_ \| '_ ` _ \ / _` | | |/ _ \ \ /\ / /
| |  | | (_| | |  \__ \ | | | | | | | | (_| | | | (_) \ V  V /
|_|  |_|\__,_|_|  |___/_| |_|_| |_| |_|\__,_|_|_|\___/ \_/\_/

 ____                      _ _         ____
/ ___|  ___  ___ _   _ _ __(_) |_ _   _/ ___|  ___ __ _ _ __
\___ \ / _ \/ __| | | | '__| | __| | | \___ \ / __/ _` | '_ \
 ___) |  __/ (__| |_| | |  | | |_| |_| |___) | (_| (_| | | | |
|____/ \___|\___|\__,_|_|  |_|\__|\__, |____/ \___\__,_|_| |_|
                                    |___/
"""


def print_banner() -> None:
    console.print(BANNER, style="bold blue")
    console.print(
        "  [dim]Powered by[/dim] [bold cyan]Marshmallow.Projects[/bold cyan] "
        "[dim]— Cybersecurity Services[/dim]\n"
    )


def print_report(report: Report, show_fix: bool = False) -> None:
    console.print(Rule(f"[bold]Security Scan: {report.target}[/bold]", style="blue"))
    console.print(f"  [dim]Scan type:[/dim] {report.scan_type}")
    console.print(f"  [dim]Timestamp:[/dim] {report.timestamp}\n")

    table = Table(
        box=box.ROUNDED,
        show_header=True,
        header_style="bold white on dark_blue",
        expand=True,
        padding=(0, 1),
    )
    table.add_column("Status", width=6, justify="center")
    table.add_column("Check", min_width=28)
    table.add_column("Description", min_width=40)

    for finding in report.findings:
        badge, row_style = SEVERITY_STYLES[finding.severity]
        icon = SEVERITY_ICONS[finding.severity]
        table.add_row(
            badge,
            f"[bold]{finding.check_name}[/bold]",
            finding.description,
            style=row_style if finding.severity in (Severity.FAIL,) else None,
        )
        if finding.detail:
            table.add_row(
                "",
                "",
                f"[dim]  {finding.detail}[/dim]",
            )

    console.print(table)

    if show_fix:
        fix_findings = [f for f in report.findings if f.remediation]
        if fix_findings:
            console.print()
            console.print(Rule("[bold yellow]Remediation Guide[/bold yellow]", style="yellow"))
            for finding in fix_findings:
                severity_tag, _ = SEVERITY_STYLES[finding.severity]
                console.print(
                    Panel(
                        f"[bold]{finding.description}[/bold]\n\n{finding.remediation}",
                        title=f"{severity_tag}  {finding.check_name}",
                        border_style="yellow" if finding.severity == Severity.WARN else "red",
                        expand=False,
                    )
                )

    _print_summary(report)


def _print_summary(report: Report) -> None:
    s = report.summary
    console.print()
    console.print(Rule("[bold]Summary[/bold]", style="dim"))

    total = s["total"]
    pass_c = s["pass"]
    warn_c = s["warn"]
    fail_c = s["fail"]
    info_c = s["info"]

    parts = [
        f"[bold green]{pass_c} PASS[/bold green]",
        f"[bold yellow]{warn_c} WARN[/bold yellow]",
        f"[bold red]{fail_c} FAIL[/bold red]",
        f"[bold blue]{info_c} INFO[/bold blue]",
    ]
    console.print(f"  {' · '.join(parts)}  [dim]({total} checks)[/dim]")

    if fail_c > 0:
        console.print(
            f"\n  [bold red]✖ {fail_c} critical issue(s) found.[/bold red] "
            "Run with [bold]--fix[/bold] for remediation steps."
        )
    elif warn_c > 0:
        console.print(
            f"\n  [bold yellow]⚠ {warn_c} warning(s) found.[/bold yellow] "
            "Review and address where possible."
        )
    else:
        console.print("\n  [bold green]✔ All checks passed![/bold green]")

    console.print()


def export_json(report: Report, output_path: str) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(report.to_dict(), f, indent=2)
    console.print(f"\n  [dim]Report exported to:[/dim] [bold]{path.resolve()}[/bold]")
