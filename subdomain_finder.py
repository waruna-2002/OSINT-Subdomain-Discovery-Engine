import sys
import argparse
import json
import time
from rich.console import Console
from rich.table import Table
from modules.osint import run_full_recon

console = Console()

def main():
    parser = argparse.ArgumentParser(description="OSINT Subdomain Discovery & Active DNS Resolver")
    parser.add_argument("-d", "--domain", required=True, help="Target domain (e.g., example.com)")
    parser.add_argument("-t", "--threads", type=int, default=15, help="Active resolver thread pool (Default: 15)")
    parser.add_argument("-o", "--output", help="Save JSON report file path")

    args = parser.parse_args()
    domain = args.domain.strip().lower()

    console.print(f"\n[bold cyan]🔍 Subdomain OSINT Recon Engine[/bold cyan]")
    console.print(f"[dim]Target Domain :[dim] [bold yellow]{domain}[/bold yellow]")
    console.print(f"[dim]Passive Source: [dim] CRT.sh Certificate Transparency Logs")
    console.print("-" * 65)

    start_time = time.time()
    console.print("[yellow]⏳ Querying CRT.sh logs & resolving DNS...[/yellow]")

    recon_data = run_full_recon(domain, threads=args.threads)
    elapsed = round(time.time() - start_time, 2)

    results = recon_data["results"]
    live_count = sum(1 for r in results if r["is_live"])

    # Render Table
    table = Table(title=f"Discovered Subdomains for {domain}", show_lines=True)
    table.add_column("Subdomain", style="bold white")
    table.add_column("IP Address", style="cyan")
    table.add_column("Status", style="bold")
    table.add_column("HTTP Code", style="yellow")

    for item in results:
        status_str = "[bold green]LIVE[/bold green]" if item["is_live"] else "[dim red]INACTIVE[/dim red]"
        code_str = str(item["status_code"]) if item["status_code"] != "N/A" else "-"
        table.add_row(item["subdomain"], item["ip"], status_str, code_str)

    console.print(table)
    console.print(f"\n[bold green]✅ Scan Complete in {elapsed}s! Total Passive: {recon_data['total_passive_found']} | Active Live: {live_count}[/bold green]\n")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(recon_data, f, indent=4)
        console.print(f"[bold blue]📄 Audit Report saved to '{args.output}'[/bold blue]\n")

if __name__ == "__main__":
    main()