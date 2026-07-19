# GenAi-Intel-Aggregator

A professional, terminal-based utility designed for security researchers and red teamers to aggregate actionable intelligence on the **OWASP GenAI Top 10** vulnerabilities. 

This tool serves as a centralized hub for remediation strategies, targeted test cases, and high-quality lab environments, with integrated live OSINT capabilities to keep your research current.

---

## 🚀 Features

*   **Curated Intelligence**: Access structured remediation strategies and high-quality test cases for all 10 OWASP GenAI categories.
*   **Live Threat Telemetry**: Integrated real-time search engine querying to find the latest "How-To" exploit methodologies and proof-of-concept write-ups.
*   **Educational Labs**: Direct links to sandbox environments and CTFs (e.g., PortSwigger, Lakera, TryHackMe) to practice vulnerability exploitation safely.
*   **Resilient Design**: Built-in retry mechanism with exponential backoff to handle transient network issues or API blocks during OSINT searches.
*   **Interactive CLI**: Clean, human-readable interface powered by `rich` for an optimized user experience.

## 🛠️ Prerequisites

Ensure you have Python 3 installed. The script requires the following dependencies:

```bash
pip install rich duckduckgo-search
```

💻 Usage & Execution
Clone the repository and run the tool directly from your terminal:

```bash
git clone [https://github.com/yourusername/genai-intel-aggregator.git](https://github.com/yourusername/genai-intel-aggregator.git)
cd genai-intel-aggregator
python genai-intel-aggregator.py
```

<img width="941" height="548" alt="image" src="https://github.com/user-attachments/assets/16e08989-1056-4782-9dc6-0289cc0252d0" />


⚠️ Disclaimer
This tool is designed for educational purposes, authorized security assessments, and research. Use it only on systems you have explicit permission to test. The authors are not responsible for any misuse of this tool.
