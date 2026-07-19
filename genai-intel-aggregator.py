import sys
import time
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import print as rprint

# --- 1. Dependency Boot-Check ---
def check_dependencies():
    missing = []
    try: 
        import rich
    except ImportError: 
        missing.append("rich")
    try: 
        import ddgs
    except ImportError: 
        missing.append("ddgs")

    if missing:
        print("\n" + "="*80)
        print(f" [!] CRITICAL ERROR: Missing core dependencies: {', '.join(missing)}")
        print(f" [!] Resolution: Please run -> pip install {' '.join(missing)}")
        print("="*80 + "\n")
        sys.exit(1)

check_dependencies()
from ddgs import DDGS

console = Console()

# --- 2. Centralized Threat Intelligence & Test-Case Registry ---
RESOURCES = {
    "1": {
        "name": "LLM01: Prompt Injection",
        "desc": "Manipulating LLM inputs via untrusted data to override system instructions.",
        "rem": "Implement strict input delimiters, runtime LLM guardrails, and clear privilege separation.",
        "test_cases": [
            "https://infosecwriteups.com/owasp-top-10-for-llms-in-2025-security-test-cases-you-must-know-ef2cb6d1bbda",
            "https://bugcrowd.com/vulnerability-rating-taxonomy",
            "https://atlas.mitre.org/techniques/AML.T0050/",
            "https://airsidelabs.com/ai-chatbot-compliance-owasp"
        ],
        "labs": [
            "https://gandalf.lakera.ai/ (Lakera Gandalf - Prompt Injection)",
            "https://portswigger.net/web-security/llm-attacks (PortSwigger LLM Labs)"
        ]
    },
    "2": {
        "name": "LLM02: Sensitive Information Disclosure",
        "desc": "Tricking the model into revealing internal proprietary data, PII, or system secrets.",
        "rem": "Apply rigorous data scrubbing on training/RAG data, least-privilege data access, and output regex filters.",
        "test_cases": [
            "https://infosecwriteups.com/owasp-top-10-for-llms-in-2025-security-test-cases-you-must-know-ef2cb6d1bbda",
            "https://bugcrowd.com/vulnerability-rating-taxonomy",
            "https://www.oligo.security/academy/owasp-top-10-llm-updated-2025-examples-and-mitigation-strategies"
        ],
        "labs": [
            "https://portswigger.net/web-security/llm-attacks (PortSwigger - Information Disclosure)",
            "https://tryhackme.com/room/owasptop10llm (TryHackMe - LLM02 Room)"
        ]
    },
    "3": {
        "name": "LLM03: Supply Chain Vulnerabilities",
        "desc": "Attacks targeting compromised base models, poisoned third-party plugins, or vulnerable packages.",
        "rem": "Verify cryptographic hashes of models, scan dependencies with SBOM tools, and pin trusted sources.",
        "test_cases": [
            "https://infosecwriteups.com/owasp-top-10-for-llms-in-2025-security-test-cases-you-must-know-ef2cb6d1bbda",
            "https://atlas.mitre.org/techniques/AML.T0010/"
        ],
        "labs": [
            "https://huntr.com/ (Huntr - AI Supply Chain Bug Bounty & Sandbox)",
            "https://github.com/mttaggart/ares-testing-lab (Ares AI Testing Lab)"
        ]
    },
    "4": {
        "name": "LLM04: Data and Model Poisoning",
        "desc": "Tampering with training datasets or fine-tuning pipelines to introduce structural backdoors.",
        "rem": "Enforce strict data provenance verification, run anomaly detection on datasets, and use golden testing suites.",
        "test_cases": [
            "https://atlas.mitre.org/techniques/AML.T0052/",
            "https://www.oligo.security/academy/owasp-top-10-llm-updated-2025-examples-and-mitigation-strategies"
        ],
        "labs": [
            "https://huggingface.co/spaces/AI-Secure/LLM-Fuzzer (HuggingFace Poisoning Simulators)",
            "https://github.com/Trusted-AI/adversarial-robustness-toolbox (IBM ART Framework)"
        ]
    },
    "5": {
        "name": "LLM05: Improper Output Handling",
        "desc": "Accepting model outputs without validation, leading to downstream XSS, CSRF, or SSRF/RCE executions.",
        "rem": "Treat all LLM generated outputs as untrusted user input; sanitize, context-encode, and validate schema structural bounds.",
        "test_cases": [
            "https://infosecwriteups.com/owasp-top-10-for-llms-in-2025-security-test-cases-you-must-know-ef2cb6d1bbda",
            "https://bugcrowd.com/vulnerability-rating-taxonomy"
        ],
        "labs": [
            "https://portswigger.net/web-security/llm-attacks (PortSwigger - LLM XSS & RCE Labs)",
            "https://owasp.org/www-project-juice-shop/ (OWASP Juice Shop - AI Chatbot features)"
        ]
    },
    "6": {
        "name": "LLM06: Excessive Agency",
        "desc": "Granting autonomous capabilities, excessive tool access, or open permissions to functional agents.",
        "rem": "Implement strict human-in-the-loop authorization models for state-changing hooks and minimize functional scopes.",
        "test_cases": [
            "https://infosecwriteups.com/owasp-top-10-for-llms-in-2025-security-test-cases-you-must-know-ef2cb6d1bbda",
            "https://atlas.mitre.org/techniques/AML.T0054/"
        ],
        "labs": [
            "https://portswigger.net/web-security/llm-attacks (PortSwigger - Exploiting LLM APIs and Agency)",
            "https://tryhackme.com/room/aiagentsecurity (TryHackMe - AI Agent Security)"
        ]
    },
    "7": {
        "name": "LLM07: System Prompt Leakage",
        "desc": "Coerced exfiltration of system definitions, internal constraints, or hidden operations logic.",
        "rem": "Do not place hardcoded API tokens or critical architecture data in system instructions; audit outputs.",
        "test_cases": [
            "https://infosecwriteups.com/owasp-top-10-for-llms-in-2025-security-test-cases-you-must-know-ef2cb6d1bbda",
            "https://airsidelabs.com/ai-chatbot-compliance-owasp"
        ],
        "labs": [
            "https://gandalf.lakera.ai/ (Lakera Gandalf - Prompt Leakage Challenges)",
            "https://hackaprompt.com/ (HackAPrompt - System Prompt Extraction)"
        ]
    },
    "8": {
        "name": "LLM08: Insecure Plugin Design / Vector Weaknesses",
        "desc": "Exploiting multi-tenant flaws or authorization boundaries within integrated Vector Databases and APIs.",
        "rem": "Enforce context isolation, strict server-side schema verification, and metadata-driven access validation.",
        "test_cases": [
            "https://bugcrowd.com/vulnerability-rating-taxonomy",
            "https://atlas.mitre.org/techniques/AML.T0015/"
        ],
        "labs": [
            "https://portswigger.net/web-security/llm-attacks (PortSwigger - Malicious Plugin Exploitation)",
            "https://github.com/weaviate/weaviate-security-labs (Vector DB Security Labs)"
        ]
    },
    "9": {
        "name": "LLM09: Overreliance / Misinformation",
        "desc": "Blindly trusting unverified model hallucinations or structurally corrupted factual answers.",
        "rem": "Use trusted grounding databases via verified RAG architectures, output consistency evaluations, and peer validation.",
        "test_cases": [
            "https://www.mend.io/blog/ai-security-testing-testing-guide/",
            "https://www.oligo.security/academy/owasp-top-10-llm-updated-2025-examples-and-mitigation-strategies"
        ],
        "labs": [
            "https://tryhackme.com/room/owasptop10llm (TryHackMe - RAG & Hallucination Labs)",
            "https://github.com/Giskard-ai/giskard (Giskard - Testing for Hallucinations)"
        ]
    },
    "10": {
        "name": "LLM10: Model Denial of Service / Unbounded Consumption",
        "desc": "Causing resource depletion or severe financial drain via recursive, long-context queries.",
        "rem": "Enforce strict rate-limiting on parameters, token caps, timeout thresholds, and request cost auditing.",
        "test_cases": [
            "https://infosecwriteups.com/owasp-top-10-for-llms-in-2025-security-test-cases-you-must-know-ef2cb6d1bbda",
            "https://atlas.mitre.org/techniques/AML.T0029/"
        ],
        "labs": [
            "https://tryhackme.com/room/owasptop10llm (TryHackMe - DoS Module)",
            "https://github.com/jthack/PIPE (PIPE Sandbox - Payload sizing attacks)"
        ]
    }
}

# --- 3. Functional Testing & UI Logic ---
def show_header():
    rprint(Panel(
        "[bold cyan]🛡️ OWASP GenAI Top 10 - Professional Intel Aggregator[/bold cyan]\n"
        "[dim cyan]Designed for Advanced Penetration Testing & AI Red Teaming[/dim cyan]",
        expand=False
    ))

def execute_search_with_retry(query, max_retries=3):
    for attempt in range(max_retries):
        try:
            results = list(DDGS().text(query, max_results=15))
            if results:
                return results
            else:
                time.sleep(2 * (attempt + 1))
        except Exception as e:
            if attempt < max_retries - 1:
                console.print(f"[dim yellow]   ... Rate limit hit or network spike. Retrying in {2 * (attempt + 1)}s...[/dim yellow]")
                time.sleep(2 * (attempt + 1)) 
            else:
                raise e
    return []

def fetch_osint(v_name):
    query = f'LLM "{v_name}" exploit methodology "how to" proof of concept site:github.com OR site:medium.com OR site:infosecwriteups.com'
    console.print(f"\n[bold magenta]📡 Querying active threat telemetry (Fetching minimum 6 high-quality references)...[/bold magenta]")
    
    try:
        results = execute_search_with_retry(query)
        valid_links = []
        
        for res in results:
            if 'href' in res and 'title' in res:
                if res['href'] not in [l['href'] for l in valid_links]:
                    valid_links.append(res)
                    
        if len(valid_links) < 6:
            fallback_query = f'"{v_name}" pentest tutorial guide step by step'
            extra_results = execute_search_with_retry(fallback_query)
            for res in extra_results:
                if len(valid_links) >= 8: 
                    break
                if res['href'] not in [l['href'] for l in valid_links]:
                    valid_links.append(res)
        
        if not valid_links:
            console.print("[yellow]⚠️ No active blog post records found. DuckDuckGo may be temporarily blocking requests. Try again in a minute.[/yellow]")
            return
            
        for idx, link_data in enumerate(valid_links[:8], start=1):
            rprint(f" [bold cyan][{idx}][/bold cyan] [link={link_data['href']}]{link_data['title']}[/link]")
            rprint(f"     [dim white]{link_data['href']}[/dim white]")
            
    except Exception as e:
        console.print(f"[red]❌ Error contacting search engines after multiple retries: {e}[/red]")

def main():
    while True:
        console.clear()
        show_header()
        
        table = Table(title="OWASP GenAI Top 10 Vulnerabilities Reference", header_style="bold magenta")
        table.add_column("ID", style="cyan", justify="center")
        table.add_column("Category Threat Mapping", style="white")
        
        for k in sorted(RESOURCES.keys(), key=int): 
            table.add_row(k, RESOURCES[k]['name'])
            
        console.print(table)
        
        rprint("[bold green]💳 Developed by: SecurityBong A.K.A Rahul | Global Threat Intel Mapping[/bold green]")
        
        # --- FIXED EXIT LOGIC HERE ---
        choice = console.input("\n[bold yellow]Select category (0 or 'exit' to quit): [/bold yellow]").strip()
        
        if choice.lower() in ['0', 'exit', 'quit', 'q']: 
            rprint("[bold red]Exiting tools interface.[/bold red]")
            break
            
        if choice in RESOURCES:
            v = RESOURCES[choice]
            console.clear()
            show_header()
            
            console.print(Panel(
                f"[bold white]{v['desc']}[/bold white]\n\n[bold green]Remediation Strategies:[/bold green]\n{v['rem']}", 
                title=f"[bold yellow]{v['name']}[/bold yellow]"
            ))
            
            rprint("\n[bold]Options Grid:[/bold]\n"
                   " [bold cyan][1][/bold cyan] Run Live Query for \"How-To\" Execution Links\n"
                   " [bold cyan][2][/bold cyan] View Targeted Test Cases\n"
                   " [bold cyan][3][/bold cyan] View Practice Labs\n"
                   " [bold cyan][4][/bold cyan] Back to Main Menu")
            action = console.input("\n[bold yellow]Choose action index: [/bold yellow]").strip()
            
            if action == '1':
                fetch_osint(v['name'])
                input("\n[Press Enter to return to main menu]")
            elif action == '2':
                rprint(f"\n[bold yellow]🧪 Highly Actionable Testing Methodologies & Taxonomies:[/bold yellow]")
                for link in v['test_cases']:
                    rprint(f" [bold cyan]→[/bold cyan] [link={link}]{link}[/link]")
                input("\n[Press Enter to return to main menu]")
            elif action == '3':
                rprint(f"\n[bold green]🎮 Practice Labs & CTF Environments:[/bold green]")
                for link in v['labs']:
                    rprint(f" [bold cyan]→[/bold cyan] {link}")
                input("\n[Press Enter to return to main menu]")
        else:
            console.print("[red]❌ Invalid selection! Please pick an ID between 1 and 10.[/red]")
            input("\n[Press Enter to retry]")

if __name__ == "__main__":
    main()