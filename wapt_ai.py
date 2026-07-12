#!/usr/bin/env python3
"""
WAPT-AI - Web Application Penetration Testing with AI
Powered by Ollama (llama3.2:3b) | Built for ethical security testing
Press Ctrl+C at any time to stop and save partial results.
"""

import sys
import argparse
from pathlib import Path
from typing import Optional, Dict
from datetime import datetime

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
except ImportError:
    print("Missing dependency: pip install rich requests flask")
    sys.exit(1)

from core.scanner_engine import ScannerEngine
from core.report_generator import ReportGenerator
from utils.logger import setup_logger
from ai_providers.ollama_provider import OllamaProvider
from ai_providers.gemini_provider import GeminiProvider
from ai_providers.claude_provider import ClaudeProvider

console = Console()
logger  = setup_logger()

BANNER = r"""
 ██╗    ██╗ █████╗ ██████╗ ████████╗      █████╗ ██╗
 ██║    ██║██╔══██╗██╔══██╗╚══██╔══╝     ██╔══██╗██║
 ██║ █╗ ██║███████║██████╔╝   ██║   █████╗███████║██║
 ██║███╗██║██╔══██║██╔═══╝    ██║   ╚════╝██╔══██║██║
 ╚███╔███╔╝██║  ██║██║        ██║         ██║  ██║██║
  ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝        ╚═╝         ╚═╝  ╚═╝╚═╝
"""

def display_banner():
    console.print(BANNER, style="bold red")
    console.print("  Web Application Penetration Testing · AI-Powered · Ollama/llama3.2:3b", style="dim white")
    console.print("  v1.0.0  |  codename: PHANTOM", style="bold yellow")
    console.print("\n  ⚠  FOR AUTHORIZED TARGETS ONLY  ⚠\n", style="bold red on black")
    console.print("  [dim]Tip: Press Ctrl+C at any time to stop and save partial results.[/dim]\n")


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="WAPT-AI - AI-Driven Web Application Penetration Testing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Basic full scan (no AI, fastest):
    python wapt_ai.py -u https://target.com --no-ai --full

  Quick scan:
    python wapt_ai.py -u https://target.com --quick

  With recon:
    python wapt_ai.py -u https://target.com --recon --full

  Through Burp:
    python wapt_ai.py -u https://target.com --proxy http://127.0.0.1:8080

  With session cookie:
    python wapt_ai.py -u https://target.com --cookie "session=abc123"

  Save as JSON:
    python wapt_ai.py -u https://target.com --format json

  Custom Ollama model + longer timeout:
    python wapt_ai.py -u https://target.com --model llama3.2:3b --ollama-timeout 600

Press Ctrl+C during any scan to stop and save results immediately.
        """
    )

    parser.add_argument('-u', '--url',     type=str, help='Target URL (required)')
    parser.add_argument('-d', '--depth',   type=int, default=2,  help='Crawl depth (default: 2)')
    parser.add_argument('-t', '--threads', type=int, default=5,  help='Threads (default: 5)')
    parser.add_argument('--recon',  action='store_true', help='Enable recon phase (DNS + headers)')
    parser.add_argument('--full',   action='store_true', help='Run all 23 vulnerability checks')
    parser.add_argument('--quick',  action='store_true', help='Quick scan - main URL only, 9 checks')
    parser.add_argument('--proxy',  type=str, help='Proxy URL (e.g. http://127.0.0.1:8080)')
    parser.add_argument('--header', type=str, action='append', dest='headers',
                        metavar='KEY:VALUE', help='Custom header (repeatable)')
    parser.add_argument('--cookie', type=str, help='Cookies (key=val; key2=val2)')
    parser.add_argument('--format', type=str, choices=['html','json','txt'],
                        default='html', help='Report format (default: html)')
    parser.add_argument('-o', '--output', type=str, help='Output file path')
    
    parser.add_argument('--ai-provider',   type=str, choices=['ollama', 'gemini', 'claude'], default='ollama',
                        help='AI provider for payloads (default: ollama)')
    parser.add_argument('--gemini-api-key',type=str, help='Gemini API key (or GEMINI_API_KEY env var)')
    parser.add_argument('--gemini-model',  type=str, default='gemini-2.5-flash',
                        help='Gemini model (default: gemini-2.5-flash)')
    parser.add_argument('--claude-api-key',type=str, help='Claude API key (or ANTHROPIC_API_KEY env var)')
    parser.add_argument('--claude-model',  type=str, default='claude-haiku-4-5',
                        help='Claude model (default: claude-haiku-4-5)')

    parser.add_argument('--model',         type=str, default='llama3.2:3b',
                        help='Ollama model name (default: llama3.2:3b)')
    parser.add_argument('--ollama-url',    type=str, default='http://localhost:11434',
                        help='Ollama base URL (default: http://localhost:11434)')
    parser.add_argument('--ollama-timeout',type=int, default=300,
                        help='Ollama request timeout in seconds (default: 300)')
    parser.add_argument('--no-ai',   action='store_true',
                        help='Disable AI payload generation, use built-in payloads only')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--no-banner',     action='store_true', help='Suppress banner')
    parser.add_argument('--version', action='version', version='WAPT-AI v1.0.0 (PHANTOM)')
    parser.add_argument('--list-checks',   action='store_true', help='List all available checks')

    return parser.parse_args()


def list_checks():
    checks = [
        ("sql_injection",            "CRITICAL", "Error / blind / time-based / union SQLi"),
        ("xss",                      "HIGH",     "Reflected XSS"),
        ("command_injection",        "CRITICAL", "OS command injection (time-based + output)"),
        ("ssrf",                     "HIGH",     "Server-Side Request Forgery"),
        ("xxe",                      "HIGH",     "XML External Entity injection"),
        ("path_traversal",           "HIGH",     "Directory traversal"),
        ("lfi",                      "HIGH",     "Local File Inclusion + PHP wrappers"),
        ("rfi",                      "CRITICAL", "Remote File Inclusion"),
        ("ssti",                     "CRITICAL", "Server-Side Template Injection"),
        ("csrf",                     "MEDIUM",   "Cross-Site Request Forgery"),
        ("open_redirect",            "MEDIUM",   "Open redirect via URL params"),
        ("cors_misconfiguration",    "MEDIUM",   "Overly permissive CORS policy"),
        ("security_headers",         "LOW",      "Missing HTTP security headers"),
        ("crlf_injection",           "MEDIUM",   "CRLF / response splitting"),
        ("host_header_injection",    "MEDIUM",   "Host header injection"),
        ("ldap_injection",           "HIGH",     "LDAP query injection"),
        ("xml_injection",            "MEDIUM",   "XML structure injection"),
        ("insecure_deserialization", "CRITICAL", "Java / PHP / Python deserialization patterns"),
        ("authentication_bypass",    "CRITICAL", "X-Original-URL / X-Forwarded-For bypasses"),
        ("information_disclosure",   "HIGH",     "Keys / passwords / stack traces in response"),
        ("sensitive_data_exposure",  "HIGH",     "PII, card numbers, SSNs in response"),
        ("jwt_vulnerabilities",      "HIGH",     "alg:none, weak HMAC (HS256/384/512)"),
        ("broken_authentication",    "HIGH",     "Weak session IDs, missing Secure/HttpOnly flags"),
    ]
    sev_style = {"CRITICAL":"bold red","HIGH":"red","MEDIUM":"yellow","LOW":"green"}
    table = Table(title="WAPT-AI - Available Vulnerability Checks", border_style="red")
    table.add_column("Check ID",    style="cyan",  no_wrap=True)
    table.add_column("Severity",    style="white", no_wrap=True)
    table.add_column("Description", style="white")
    for name, sev, desc in checks:
        table.add_row(name, f"[{sev_style[sev]}]{sev}[/]", desc)
    console.print(table)


def build_config(args) -> Dict:
    # Custom headers
    custom_headers: Dict[str,str] = {}
    if args.headers:
        for h in args.headers:
            if ':' in h:
                k, v = h.split(':', 1)
                custom_headers[k.strip()] = v.strip()

    # Cookies
    cookies: Dict[str,str] = {}
    if args.cookie:
        for part in args.cookie.split(';'):
            if '=' in part:
                k, v = part.strip().split('=', 1)
                cookies[k.strip()] = v.strip()

    all_checks = [
        "sql_injection","xss","command_injection","ssrf","xxe",
        "path_traversal","lfi","rfi","ssti","csrf","open_redirect",
        "cors_misconfiguration","security_headers","crlf_injection",
        "host_header_injection","ldap_injection","xml_injection",
        "insecure_deserialization","authentication_bypass",
        "information_disclosure","sensitive_data_exposure",
        "jwt_vulnerabilities","broken_authentication",
    ]
    quick_checks = [
        "sql_injection","xss","command_injection","security_headers",
        "csrf","open_redirect","information_disclosure",
        "sensitive_data_exposure","cors_misconfiguration",
    ]
    enabled_checks = all_checks if args.full else quick_checks if args.quick else all_checks

    return {
        "scanner": {
            "target_url":     args.url or "",
            "depth":          args.depth,
            "threads":        args.threads,
            "proxy":          args.proxy,
            "custom_headers": custom_headers,
            "cookies":        cookies,
        },
        "vulnerability_scanner": {
            "enabled_checks":  enabled_checks,
            "use_ai_payloads": not args.no_ai,
            "payload_generation": {"use_ai": not args.no_ai},
        },
        "ollama": {
            "base_url":    args.ollama_url,
            "model":       args.model,
            "temperature": 0.3,
            "timeout":     args.ollama_timeout,
            "max_tokens":  200,
            "retries":     1,
        },
        "gemini": {
            "api_key":     args.gemini_api_key,
            "model":       args.gemini_model,
            "temperature": 0.3,
            "max_tokens":  200,
        },
        "claude": {
            "api_key":     args.claude_api_key,
            "model":       args.claude_model,
            "temperature": 0.3,
            "max_tokens":  200,
        },
        "reporting": {
            "enabled":        True,
            "default_format": args.format,
            "output_path":    args.output or "",
        },
        "verbose": args.verbose,
    }


def save_and_print_summary(results: Dict, args, config: Dict):
    """Generate report files and print summary table. Called on normal finish AND Ctrl+C."""
    report_gen  = ReportGenerator(config)
    output_path = args.output or ""

    if not output_path:
        ts     = datetime.now().strftime('%Y%m%d_%H%M%S')
        domain = (args.url or 'unknown').replace('https://','').replace('http://','') \
                                         .split('/')[0].replace(':','_')
        Path("reports").mkdir(exist_ok=True)
        output_path = f"reports/wapt_{domain}_{ts}.{args.format}"

    report_gen.generate(results, output_path, fmt=args.format)
    console.print(f"\n[green]✓[/green] Report saved → [bold]{output_path}[/bold]")

    # Also save JSON alongside for easy parsing
    if args.format != 'json':
        json_path = output_path.rsplit('.', 1)[0] + '.json'
        report_gen.generate(results, json_path, fmt='json')
        console.print(f"[green]✓[/green] JSON  saved → [bold]{json_path}[/bold]")

    sev = results.get('severity_summary', {})
    was_interrupted = results.get('interrupted', False)

    summary = Table(show_header=False, border_style="dim red", padding=(0, 1))
    summary.add_column("k", style="bold")
    summary.add_column("v")
    if was_interrupted:
        summary.add_row("[bold yellow]Status[/bold yellow]", "[yellow]PARTIAL — interrupted by user[/yellow]")
        summary.add_row("URLs scanned", str(results.get('urls_scanned_so_far', '?')))
    summary.add_row("Total Findings",              str(len(results.get('vulnerabilities', []))))
    summary.add_row("[bold red]Critical[/bold red]", str(sev.get('critical', 0)))
    summary.add_row("[red]High[/red]",               str(sev.get('high', 0)))
    summary.add_row("[yellow]Medium[/yellow]",        str(sev.get('medium', 0)))
    summary.add_row("[green]Low[/green]",             str(sev.get('low', 0)))
    summary.add_row("URLs Crawled",                 str(results.get('urls_crawled', 0)))
    summary.add_row("Duration",                     str(results.get('duration', 'N/A')))
    summary.add_row("Report",                       output_path)

    title = "[bold yellow]Partial Results — Interrupted[/bold yellow]" if was_interrupted \
            else "[bold red]Scan Complete — Summary[/bold red]"
    console.print(Panel(summary, title=title, border_style="red"))
    console.print("\n[bold red][ WAPT-AI ][/bold red] Done. Stay ethical.\n")


def main():
    args = parse_arguments()

    if not args.no_banner:
        display_banner()

    if args.list_checks:
        list_checks()
        sys.exit(0)

    if not args.url:
        console.print("[bold red]Error:[/bold red] Target URL required. Use -u https://target.com")
        sys.exit(1)

    if not args.url.startswith(('http://', 'https://')):
        console.print("[bold red]Error:[/bold red] URL must start with http:// or https://")
        sys.exit(1)

    config = build_config(args)

    # Print config table
    scan_mode = "Full" if args.full else "Quick" if args.quick else "Standard"
    info = Table(show_header=False, border_style="dim red", padding=(0, 1))
    info.add_column("k", style="bold yellow")
    info.add_column("v", style="white")
    info.add_row("Target",      args.url)
    info.add_row("Depth",       str(args.depth))
    info.add_row("Threads",     str(args.threads))
    info.add_row("Scan Mode",   scan_mode)
    info.add_row("Recon",       "Enabled" if args.recon else "Disabled")
    
    if args.no_ai:
        ai_status = "Disabled (built-in)"
    elif getattr(args, 'ai_provider', 'ollama') == 'gemini':
        ai_status = f"Gemini / {args.gemini_model}"
    elif getattr(args, 'ai_provider', 'ollama') == 'claude':
        ai_status = f"Claude / {args.claude_model}"
    else:
        ai_status = f"Ollama / {args.model}"
        
    info.add_row("AI Payloads", ai_status)
    if args.proxy:
        info.add_row("Proxy",   args.proxy)
    console.print(Panel(info, title="[bold red]WAPT-AI Scan Configuration[/bold red]", border_style="red"))
    console.print()

    # AI provider init
    ai_provider = None
    if not args.no_ai:
        provider_choice = getattr(args, 'ai_provider', 'ollama')
        if provider_choice == 'gemini':
            console.print("[dim]Connecting to Gemini API...[/dim]")
            try:
                ai_provider = GeminiProvider(config.get('gemini', {}))
                console.print(f"[green]✓[/green] Gemini connected — model: [bold]{args.gemini_model}[/bold]\n")
            except Exception as e:
                console.print(f"[yellow]⚠[/yellow] Gemini unavailable: {e}")
                console.print("[yellow]  Falling back to built-in payloads.[/yellow]\n")
                config['vulnerability_scanner']['use_ai_payloads'] = False
        elif provider_choice == 'claude':
            console.print("[dim]Connecting to Claude API...[/dim]")
            try:
                ai_provider = ClaudeProvider(config.get('claude', {}))
                console.print(f"[green]✓[/green] Claude connected — model: [bold]{args.claude_model}[/bold]\n")
            except Exception as e:
                console.print(f"[yellow]⚠[/yellow] Claude unavailable: {e}")
                console.print("[yellow]  Falling back to built-in payloads.[/yellow]\n")
                config['vulnerability_scanner']['use_ai_payloads'] = False
        else:
            console.print("[dim]Connecting to Ollama...[/dim]")
            try:
                ai_provider = OllamaProvider(config.get('ollama', {}))
                console.print(f"[green]✓[/green] Ollama connected — model: [bold]{args.model}[/bold]\n")
            except Exception as e:
                console.print(f"[yellow]⚠[/yellow] Ollama unavailable: {e}")
                console.print("[yellow]  Falling back to built-in payloads.[/yellow]\n")
                config['vulnerability_scanner']['use_ai_payloads'] = False

    # Build scanner
    scanner = ScannerEngine(
        target_url=args.url,
        config=config,
        ai_provider=ai_provider,
        verbose=args.verbose,
    )

    console.print("[bold red][ WAPT-AI ][/bold red] [bold white]Initiating scan...[/bold white]")
    console.print("[dim]Press Ctrl+C to stop and save partial results at any time.[/dim]\n")

    # Run scan — KeyboardInterrupt is caught INSIDE scanner.scan()
    # so results always come back with whatever was found so far
    results = scanner.scan(
        enable_recon=args.recon,
        full_scan=args.full,
        quick_scan=args.quick,
    )

    # Save report regardless of whether scan was interrupted
    save_and_print_summary(results, args, config)


if __name__ == "__main__":
    main()
