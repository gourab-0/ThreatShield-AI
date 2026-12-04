# ThreatShield AI

ThreatShield AI is a web app for checking IP addresses, domains, URLs, email addresses, and uploaded files against external threat-intelligence services. It presents provider findings as a normalized 0–100 risk score, rule-based MITRE ATT&CK mappings, recommended response actions, and an AI-generated summary.

**Live demo:** https://threat-shield-ai-phi.vercel.app

## Project

Built as a 24-hour NEOFuture Hackathon project in April 2026 by a team of 3.

## How a scan works

1. An AI routing helper tries Gemini and then Groq to classify the target and suggest a provider route. If those calls are unavailable, it uses a static routing table. The runner selects providers for the detected scan path and starts eligible provider checks concurrently.
2. Provider responses are normalized into a risk score from 0 to 100 and associated tags.
3. Rules map tags to MITRE ATT&CK techniques, and the backend generates immediate, short-term, and compliance response actions.
4. The summary generator tries Gemini, then xAI Grok and Groq when configured. If AI services are unavailable, it returns an unavailable message.
5. The scan record and its results are saved to the configured PostgreSQL database.

## Providers by scan path

| Scan path | Providers used by the backend |
| --- | --- |
| IP | VirusTotal, AbuseIPDB, IPQualityScore, IPHub |
| Domain | VirusTotal, URLhaus, Google Safe Browsing, IPQualityScore; AbuseIPDB and IPHub are also queried when the domain resolves to an IP address |
| URL | VirusTotal, URLhaus, Google Safe Browsing, IPQualityScore; AbuseIPDB and IPHub are also queried when the URL resolves to an IP address |
| Email | Antideo and Hunter.io check the address; VirusTotal checks its domain |
| File upload / hash | The backend calculates a SHA-256 hash and queries VirusTotal and MalwareBazaar concurrently. Hybrid Analysis is queried when VirusTotal has no prior analysis for that hash. |

## Limitations

- MITRE ATT&CK mappings are produced by rules over provider tags; they are not a full behavioral analysis.
- This was built within hackathon scope. Provider results depend on configured API access, and IP-based checks for domains and URLs depend on successful DNS resolution.
