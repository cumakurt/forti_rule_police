"""
forti_rule_police — FortiGate Firewall Configuration Security Analyzer
Entry point with Click CLI and Rich terminal output.

Copyright (C) 2026  Cuma KURT <cumakurt@gmail.com>
This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published
by the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Developer: Cuma KURT | cumakurt@gmail.com
GitHub:    https://github.com/cumakurt/forti_rule_police
"""

from __future__ import annotations

import sys
import time
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text
from rich import box

from config.settings import APP_NAME, APP_VERSION, DEVELOPER, OUTPUT_DIR
from utils.logger import configure_root_logger, get_logger

if TYPE_CHECKING:
    from analyzer.duplicate_analyzer import DuplicateAnalysisResult
    from analyzer.target_analyzer import TargetAnalysis

logger = get_logger(__name__)
console = Console()


def _print_banner() -> None:
    banner = Text()
    banner.append("  ███████╗ ", style="bold blue")
    banner.append("FORTI RULE POLICE\n", style="bold white")
    banner.append("  ██╔════╝ ", style="bold blue")
    banner.append(f"FortiGate Security Analyzer v{APP_VERSION}\n", style="dim white")
    banner.append("  █████╗   ", style="bold blue")
    banner.append(f"by {DEVELOPER['name']}\n", style="dim white")
    banner.append("  ██╔══╝   ", style="bold blue")
    banner.append(f"{DEVELOPER['github']}\n", style="dim cyan")
    banner.append("  ██║      ", style="bold blue")
    banner.append("─" * 45 + "\n", style="dim")
    banner.append("  ╚═╝      ", style="bold blue")

    console.print(Panel(banner, border_style="blue", padding=(0, 1)))


def _print_duplicate_table(dup_result: DuplicateAnalysisResult) -> None:
    """Print duplicate/shadow/mergeable rule summary to the terminal."""
    if not dup_result or dup_result.total_groups == 0:
        return

    risk_style = {
        "CRITICAL": "bold red",
        "HIGH":     "bold yellow",
        "MEDIUM":   "bold yellow3",
        "LOW":      "bold green",
        "INFO":     "dim white",
    }
    type_label = {
        "exact":     "Exact Duplicate",
        "shadow":    "Shadow Rule",
        "mergeable": "Mergeable",
    }

    table = Table(
        title=f"Duplicate Rule Analysis  ({dup_result.total_groups} groups, "
              f"{dup_result.total_affected_policies} affected policies)",
        box=box.ROUNDED,
        border_style="yellow",
        show_header=True,
        header_style="bold yellow",
        show_lines=True,
    )
    table.add_column("Group ID", style="dim white", min_width=12)
    table.add_column("Type", min_width=16)
    table.add_column("Severity", min_width=9)
    table.add_column("Affected Policies", style="bold white", min_width=28)
    table.add_column("Summary", style="dim white", min_width=50)

    for g in dup_result.groups:
        sev   = g.severity
        ids   = ", ".join(f"#{p.policy_id}" for p in g.policies)
        names = " / ".join(f'"{p.policy_name}"' for p in g.policies[:3])
        if len(g.policies) > 3:
            names += f" (+{len(g.policies) - 3} more)"

        # Brief summary: first sentence of description
        brief = g.description.split(".")[0] + "."

        table.add_row(
            g.group_id,
            type_label.get(g.duplicate_type, g.duplicate_type),
            f"[{risk_style.get(sev, 'white')}]{sev}[/]",
            f"{ids}\n{names}",
            brief,
        )

    console.print(table)


def _print_target_table(target_analyses: list[TargetAnalysis]) -> None:
    """Print a concise terminal table summarising the target IP analysis."""
    from rich.markup import escape

    from analyzer.target_analyzer import TargetAnalysis as _TargetAnalysis

    risk_style = {
        "CRITICAL": "bold red",
        "HIGH":     "bold yellow",
        "MEDIUM":   "bold yellow3",
        "LOW":      "bold green",
        "INFO":     "dim white",
    }

    table = Table(
        title="Target IP Analysis",
        box=box.ROUNDED,
        border_style="magenta",
        show_header=True,
        header_style="bold magenta",
        show_lines=True,
    )
    table.add_column("Target IP", style="bold white", min_width=16)
    table.add_column("Risk", min_width=10)
    table.add_column("Inbound\nPolicies", justify="center", min_width=9)
    table.add_column("Outbound\nPolicies", justify="center", min_width=9)
    table.add_column("Internet\nExposed", justify="center", min_width=10)
    table.add_column("Findings", style="dim white", min_width=50)

    for t in target_analyses:
        if not isinstance(t, _TargetAnalysis):
            continue
        risk = t.highest_risk
        inbound = len(t.inbound)
        outbound = len(t.outbound)
        internet = t.internet_accessible
        summaries = t.risk_summary
        target_ip = t.target_ip

        findings_text = "\n".join(escape(s) for s in summaries) if summaries else "[dim]—[/dim]"
        internet_cell = "[bold red]YES[/bold red]" if internet else "[green]No[/green]"

        table.add_row(
            target_ip,
            f"[{risk_style.get(risk, 'white')}]{risk}[/]",
            str(inbound),
            str(outbound),
            internet_cell,
            findings_text,
        )

    console.print(table)


def _print_summary_table(summary: dict[str, str | int]) -> None:
    table = Table(
        title="Analysis Summary",
        box=box.ROUNDED,
        border_style="blue",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Metric", style="white", min_width=25)
    table.add_column("Value", style="bold white", justify="right", min_width=10)

    risk_styles = {
        "CRITICAL": "bold red",
        "HIGH": "bold yellow",
        "MEDIUM": "bold yellow3",
        "LOW": "bold green",
    }

    table.add_row("Total Policies", str(summary["total_policies"]))
    table.add_row("Active Policies", str(summary["active_policies"]))
    table.add_row("Total Findings", str(summary["total_findings"]))
    table.add_row("─" * 25, "─" * 10)
    table.add_row("CRITICAL", str(summary["critical"]), style=risk_styles["CRITICAL"])
    table.add_row("HIGH", str(summary["high"]), style=risk_styles["HIGH"])
    table.add_row("MEDIUM", str(summary["medium"]), style=risk_styles["MEDIUM"])
    table.add_row("LOW", str(summary["low"]), style=risk_styles["LOW"])
    table.add_row("─" * 25, "─" * 10)
    table.add_row("Zone Violations", str(summary["zone_violations"]))
    table.add_row("Exposed Services", str(summary["exposed_services"]))
    table.add_row("─" * 25, "─" * 10)
    table.add_row("Duplicate Groups", str(summary.get("duplicate_groups", 0)))
    table.add_row("  ↳ Exact Duplicates", str(summary.get("exact_duplicates", 0)))
    table.add_row("  ↳ Shadow Rules", str(summary.get("shadow_rules", 0)))
    table.add_row("  ↳ Mergeable Rules", str(summary.get("mergeable_rules", 0)))
    table.add_row("─" * 25, "─" * 10)
    table.add_row("Security Score", f"{summary['score']}/100")

    console.print(table)


@click.group(invoke_without_command=True)
@click.pass_context
@click.option(
    "--config", "-c",
    required=False,
    type=click.Path(exists=True, dir_okay=False, readable=True),
    help="Path to FortiGate config file (.conf or YAML export format — auto-detected)",
)
@click.option(
    "--targets", "-t",
    default=None,
    type=click.Path(exists=False, dir_okay=False),
    help="Path to target.txt file with IP/CIDR addresses for bidirectional analysis",
)
@click.option(
    "--output", "-o",
    default=None,
    type=click.Path(file_okay=False),
    help="Output directory for reports (default: ./output/)",
)
@click.option(
    "--format", "-f",
    "report_format",
    default="all",
    type=click.Choice(["html", "pdf", "json", "both", "all"], case_sensitive=False),
    show_default=True,
    help="Report output format (both=html+pdf, all=html+pdf+json)",
)
@click.option(
    "--vdom", "-v",
    default="root",
    show_default=True,
    help="VDOM name to analyze (use 'root' for non-VDOM configs)",
)
@click.option(
    "--verbose",
    is_flag=True,
    default=False,
    help="Enable verbose debug logging",
)
@click.option(
    "--no-banner",
    is_flag=True,
    default=False,
    help="Suppress the startup banner",
)
@click.option(
    "--remediation", "-r",
    is_flag=True,
    default=False,
    help="Generate FortiOS CLI remediation script",
)
@click.option(
    "--exceptions",
    default=None,
    type=click.Path(exists=False),
    help="Path to exceptions.yaml (accepted risks)",
)
@click.option(
    "--only-target",
    is_flag=True,
    default=False,
    help="Produce report only for rules matching IPs/subnets in target file (requires --targets)",
)
def cli(
    ctx: click.Context,
    config: str,
    targets: str | None,
    output: str | None,
    report_format: str,
    vdom: str,
    verbose: bool,
    no_banner: bool,
    remediation: bool,
    exceptions: str | None,
    only_target: bool,
) -> None:
    """FortiGate Firewall Configuration Security Analyzer (default command)."""
    if ctx.invoked_subcommand is not None:
        return
    if not config:
        raise click.UsageError("Missing option '--config' / '-c'. Use 'forti_rule_police diff' for config comparison.")
    if only_target and not targets:
        raise click.UsageError("--only-target requires --targets. Specify target file with IPs/subnets.")
    _run_analyze(
        config=config,
        targets=targets,
        output=output,
        report_format=report_format,
        vdom=vdom,
        verbose=verbose,
        no_banner=no_banner,
        remediation=remediation,
        exceptions=exceptions,
        only_target=only_target,
    )


def _run_analyze(
    config: str,
    targets: str | None,
    output: str | None,
    report_format: str,
    vdom: str,
    verbose: bool,
    no_banner: bool,
    remediation: bool,
    exceptions: str | None,
    only_target: bool = False,
) -> None:
    """
    FortiGate Firewall Configuration Security Analyzer.

    Parses a FortiGate configuration file and produces comprehensive HTML and
    PDF security reports with risk scoring, zone isolation analysis, internet
    exposure detection, and MITRE ATT&CK mapping.

    Supports both config formats automatically:
      - Standard .conf format  (config / edit / set / next / end)
      - YAML export format     (indentation-based, exported from FortiGate)

    \b
    Examples:
        forti_rule_police --config firewall.conf
        forti_rule_police --config firewall.yaml
        forti_rule_police --config fw.conf --targets target.txt --format all
        forti_rule_police --config fw.conf --vdom DMZ-VDOM --output ./reports/
    """
    configure_root_logger(verbose=verbose)

    if not no_banner:
        _print_banner()

    start_time = time.time()
    config_path = Path(config)
    output_dir = Path(output) if output else OUTPUT_DIR
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = config_path.stem

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:

            # ----------------------------------------------------------
            # PHASE 1: Parse
            # ----------------------------------------------------------
            from parser.config_parser import detect_format, parse_config

            detected_fmt = detect_format(config_path)
            fmt_label = "YAML export" if detected_fmt == "yaml" else ".conf"
            task = progress.add_task(
                f"[cyan]Parsing configuration file ({fmt_label})...", total=None
            )

            raw_config = parse_config(config_path)

            from parser.policy_parser import parse_policies
            from parser.zone_parser import parse_interfaces, parse_zones, build_zone_interface_map
            from parser.address_parser import parse_addresses, parse_address_groups
            from parser.service_parser import parse_services, parse_service_groups
            from parser.nat_parser import parse_vips, parse_vip_groups

            policies = parse_policies(raw_config, vdom=vdom)
            interfaces = parse_interfaces(raw_config, vdom=vdom)
            zones = parse_zones(raw_config, vdom=vdom)
            addresses = parse_addresses(raw_config, vdom=vdom)
            address_groups = parse_address_groups(raw_config, vdom=vdom)
            services = parse_services(raw_config, vdom=vdom)
            service_groups = parse_service_groups(raw_config, vdom=vdom)
            vips = parse_vips(raw_config, vdom=vdom)
            vip_groups = parse_vip_groups(raw_config, vdom=vdom)

            zone_interface_map = build_zone_interface_map(interfaces, zones)
            progress.update(
                task,
                description=f"[green]✓ Parsing complete  [{fmt_label} | "
                            f"{len(policies)} policies | {len(interfaces)} interfaces]",
            )

            # ----------------------------------------------------------
            # Optional: Filter policies by target IPs/subnets (--only-target)
            # ----------------------------------------------------------
            if only_target and targets:
                from analyzer.target_analyzer import load_targets, filter_policies_by_targets
                target_list = load_targets(targets)
                if not target_list:
                    raise click.UsageError(
                        f"Target file '{targets}' is empty or contains no valid IPs/subnets. "
                        "Add IP addresses or CIDR subnets (one per line)."
                    )
                policies = filter_policies_by_targets(
                    targets=target_list,
                    policies=policies,
                    addresses=addresses,
                    address_groups=address_groups,
                    vips=vips,
                )
                if not policies:
                    raise click.UsageError(
                        f"No firewall rules match the IPs/subnets in '{targets}'. "
                        "Verify target file and config."
                    )
                used_addrs = set()
                used_svcs = set()
                used_intfs = set()
                for p in policies:
                    used_addrs.update(p.srcaddr or [])
                    used_addrs.update(p.dstaddr or [])
                    used_svcs.update(p.service or [])
                    used_intfs.update(p.srcintf or [])
                    used_intfs.update(p.dstintf or [])
                addresses = {k: v for k, v in addresses.items() if k in used_addrs}
                address_groups = {k: v for k, v in address_groups.items() if k in used_addrs}
                services = {k: v for k, v in services.items() if k in used_svcs}
                service_groups = {
                    k: v for k, v in service_groups.items()
                    if k in used_svcs or any(m in used_svcs for m in (v.members or []))
                }
                vips = {k: v for k, v in vips.items() if k in used_addrs}
                interfaces = [i for i in interfaces if i.name in used_intfs]
                zones = [z for z in zones if any(i in used_intfs for i in (z.interfaces or []))]
                zone_interface_map = build_zone_interface_map(interfaces, zones)
                progress.update(
                    task,
                    description=f"[green]✓ Filtered to {len(policies)} policies matching targets",
                )

            # ----------------------------------------------------------
            # PHASE 2: Analyze
            # ----------------------------------------------------------
            progress.update(task, description="[cyan]Running risk analysis...")

            from analyzer.risk_analyzer import analyze_policy_risks
            from analyzer.zone_analyzer import analyze_zone_isolation
            from analyzer.traffic_flow_analyzer import analyze_traffic_flows
            from analyzer.internet_exposure_analyzer import analyze_internet_exposure
            from analyzer.target_analyzer import load_targets, analyze_targets
            from analyzer.duplicate_analyzer import analyze_duplicates

            wan_interfaces = {i.name for i in interfaces if i.is_wan}

            risk_findings = analyze_policy_risks(
                policies=policies,
                interfaces=interfaces,
                vips=vips,
                zone_interface_map=zone_interface_map,
            )

            progress.update(task, description="[cyan]Analyzing zone isolation...")
            zone_analysis = analyze_zone_isolation(
                policies=policies,
                interfaces=interfaces,
                zones=zones,
                zone_interface_map=zone_interface_map,
            )

            progress.update(task, description="[cyan]Analyzing traffic flows...")
            traffic_result = analyze_traffic_flows(
                policies=policies,
                zone_interface_map=zone_interface_map,
            )

            progress.update(task, description="[cyan]Analyzing Internet exposure...")
            exposure_result = analyze_internet_exposure(
                policies=policies,
                interfaces=interfaces,
                vips=vips,
                zone_interface_map=zone_interface_map,
            )

            # Target analysis
            target_analyses = []
            if targets:
                progress.update(task, description="[cyan]Analyzing target IPs...")
                target_list = load_targets(targets)
                if target_list:
                    target_analyses = analyze_targets(
                        targets=target_list,
                        policies=policies,
                        addresses=addresses,
                        address_groups=address_groups,
                        vips=vips,
                        zone_interface_map=zone_interface_map,
                        wan_interfaces=wan_interfaces,
                    )

            # Duplicate / shadow / mergeable rule analysis
            progress.update(task, description="[cyan]Detecting duplicate & shadow rules...")
            duplicate_result = analyze_duplicates(policies)

            # Exceptions filter (accepted risks)
            ex_list = []
            if exceptions or Path("exceptions.yaml").exists() or Path("exceptions.local.yaml").exists():
                from utils.exceptions_loader import load_exceptions, filter_accepted_findings
                ex_list = load_exceptions(Path(exceptions) if exceptions else None)
            if ex_list:
                risk_findings, _ = filter_accepted_findings(risk_findings, ex_list)

            progress.update(task, description="[green]✓ Analysis complete")

            # ----------------------------------------------------------
            # PHASE 3: Report
            # ----------------------------------------------------------
            output_paths = []

            if remediation:
                progress.update(task, description="[cyan]Generating remediation script...")
                from analyzer.remediation_generator import generate_remediation_script
                from models.risk import RiskLevel
                rem_path = output_dir / f"{stem}_remediation_{timestamp}.conf"
                generate_remediation_script(
                    risk_findings=risk_findings,
                    output_path=rem_path,
                    vdom=vdom,
                    severity_min=RiskLevel.LOW,
                )
                output_paths.append(("Remediation Script", rem_path))

            if report_format in ("html", "both", "all"):
                progress.update(task, description="[cyan]Generating HTML report...")
                from reporter.html_reporter import generate_html_report

                html_path = output_dir / f"{stem}_report_{timestamp}.html"
                generate_html_report(
                    config_file=config,
                    policies=policies,
                    interfaces=interfaces,
                    zones=zones,
                    addresses=addresses,
                    address_groups=address_groups,
                    services=services,
                    vips=vips,
                    risk_findings=risk_findings,
                    zone_analysis=zone_analysis,
                    exposure_result=exposure_result,
                    target_analyses=target_analyses,
                    traffic_result=traffic_result,
                    duplicate_result=duplicate_result,
                    output_path=html_path,
                    vdom=vdom,
                )
                output_paths.append(("HTML Report", html_path))

            if report_format in ("pdf", "both", "all"):
                progress.update(task, description="[cyan]Generating PDF report...")
                from reporter.pdf_reporter import generate_pdf_report

                pdf_path = output_dir / f"{stem}_report_{timestamp}.pdf"
                generate_pdf_report(
                    config_file=config,
                    policies=policies,
                    risk_findings=risk_findings,
                    zone_analysis=zone_analysis,
                    exposure_result=exposure_result,
                    target_analyses=target_analyses,
                    traffic_result=traffic_result,
                    duplicate_result=duplicate_result,
                    output_path=pdf_path,
                    vdom=vdom,
                )
                output_paths.append(("PDF Report", pdf_path))

            if report_format in ("json", "all"):
                progress.update(task, description="[cyan]Generating JSON report...")
                from reporter.json_reporter import generate_json_report

                json_path = output_dir / f"{stem}_report_{timestamp}.json"
                generate_json_report(
                    config_file=config,
                    policies=policies,
                    risk_findings=risk_findings,
                    zone_analysis=zone_analysis,
                    exposure_result=exposure_result,
                    target_analyses=target_analyses,
                    traffic_result=traffic_result,
                    duplicate_result=duplicate_result,
                    output_path=json_path,
                    vdom=vdom,
                )
                output_paths.append(("JSON Report", json_path))

            progress.update(task, description="[bold green]✓ All reports generated")

        # ------------------------------------------------------------------
        # Print summary
        # ------------------------------------------------------------------
        from models.risk import RiskLevel, compute_security_score

        active_policies = [p for p in policies if p.is_enabled]
        critical_count = sum(1 for f in risk_findings if f.level == RiskLevel.CRITICAL)
        high_count = sum(1 for f in risk_findings if f.level == RiskLevel.HIGH)
        medium_count = sum(1 for f in risk_findings if f.level == RiskLevel.MEDIUM)
        low_count = sum(1 for f in risk_findings if f.level == RiskLevel.LOW)

        score = compute_security_score(
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            zone_violations=len(zone_analysis.violations),
            exposed_services=len(exposure_result.exposed_services),
        )

        _print_summary_table({
            "total_policies": len(policies),
            "active_policies": len(active_policies),
            "total_findings": len(risk_findings),
            "critical": critical_count,
            "high": high_count,
            "medium": medium_count,
            "low": low_count,
            "zone_violations": len(zone_analysis.violations),
            "exposed_services": len(exposure_result.exposed_services),
            "duplicate_groups": duplicate_result.total_groups,
            "exact_duplicates": duplicate_result.exact_count,
            "shadow_rules": duplicate_result.shadow_count,
            "mergeable_rules": duplicate_result.mergeable_count,
            "score": score,
        })

        # Duplicate analysis table
        if duplicate_result.total_groups > 0:
            console.print()
            _print_duplicate_table(duplicate_result)

        # Target IP analysis table (only when -t is provided)
        if target_analyses:
            console.print()
            _print_target_table(target_analyses)

        # Output file list
        console.print("\n[bold green]Reports generated:[/bold green]")
        for label, path in output_paths:
            size_kb = round(path.stat().st_size / 1024, 1)
            console.print(f"  [cyan]{label}:[/cyan] {path}  [dim]({size_kb} KB)[/dim]")

        elapsed = round(time.time() - start_time, 2)
        console.print(f"\n[dim]Analysis completed in {elapsed}s[/dim]\n")

    except FileNotFoundError as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}")
        sys.exit(1)
    except KeyboardInterrupt:
        console.print("\n[yellow]Analysis cancelled by user.[/yellow]")
        sys.exit(130)
    except Exception as exc:
        logger.exception("forti_rule_police.unexpected_error", extra={"error": str(exc)})
        console.print(f"\n[bold red]Unexpected error:[/bold red] {exc}")
        if verbose:
            import traceback
            console.print(traceback.format_exc(), style="dim red")
        sys.exit(1)


@cli.command("diff")
@click.option("--baseline", "-b", required=True, type=click.Path(exists=True), help="Baseline config file")
@click.option("--current", "-c", required=True, type=click.Path(exists=True), help="Current config file")
@click.option("--vdom", "-v", default="root", help="VDOM to compare")
@click.option("--output", "-o", type=click.Path(file_okay=False), help="Output directory for diff report")
def diff_cmd(baseline: str, current: str, vdom: str, output: str | None) -> None:
    """Compare two FortiGate configs and report policy changes."""
    from parser.config_parser import parse_config
    from parser.policy_parser import parse_policies
    from analyzer.diff_analyzer import diff_policies

    configure_root_logger(verbose=False)
    _print_banner()

    try:
        raw_baseline = parse_config(Path(baseline))
        raw_current = parse_config(Path(current))
        baseline_policies = parse_policies(raw_baseline, vdom=vdom)
        current_policies = parse_policies(raw_current, vdom=vdom)

        result = diff_policies(baseline_policies, current_policies)

        table = Table(title="Config Diff Summary", box=box.ROUNDED, border_style="cyan")
        table.add_column("Change Type", style="bold")
        table.add_column("Count", justify="right")
        table.add_row("Added", str(len(result.added)))
        table.add_row("Removed", str(len(result.removed)))
        table.add_row("Modified", str(len(result.modified)))
        table.add_row("Unchanged", str(result.unchanged_count))
        console.print(table)

        if result.added:
            console.print("\n[bold green]Added policies:[/bold green]")
            for p in result.added[:10]:
                console.print(f"  #{p.policy_id} {p.name}")
            if len(result.added) > 10:
                console.print(f"  ... and {len(result.added) - 10} more")
        if result.removed:
            console.print("\n[bold red]Removed policies:[/bold red]")
            for p in result.removed[:10]:
                console.print(f"  #{p.policy_id} {p.name}")
            if len(result.removed) > 10:
                console.print(f"  ... and {len(result.removed) - 10} more")
        if result.modified:
            console.print("\n[bold yellow]Modified policies:[/bold yellow]")
            for d in result.modified[:10]:
                console.print(f"  #{d.policy_id} {d.policy_name}: {', '.join(d.changed_fields)}")
            if len(result.modified) > 10:
                console.print(f"  ... and {len(result.modified) - 10} more")
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    cli()
