# ThreatShield AI 🛡️

ThreatShield AI is a web application for checking IP addresses, domains, URLs, email addresses, and uploaded files against external threat-intelligence services. It presents provider findings through a normalized **0–100 risk score**, rule-based MITRE ATT&CK mappings, recommended response actions, and an AI-generated security summary.

**Live Demo:** https://threat-shield-ai-phi.vercel.app

---

## 🚀 Project Overview

Built as a **24-hour NEOFuture Hackathon project in April 2026** by a team of 3.

ThreatShield AI combines multiple threat-intelligence providers with AI-assisted routing and analysis to deliver unified security assessments through a single interface.

## 🧠 How a Scan Works

1. **AI-Based Routing:** An AI routing helper attempts to use Gemini, followed by Groq, to classify the target and suggest an appropriate provider route. If both are unavailable, a static routing table is used.
2. **Parallel Provider Analysis:** The scan runner selects eligible providers for the detected scan path and executes their checks concurrently.
3. **Risk Scoring:** Provider responses are normalized into a unified risk score ranging from 0 to 100, alongside relevant threat tags.
4. **MITRE ATT&CK Mapping:** Rule-based mappings associate detected threat tags with relevant MITRE ATT&CK techniques.
5. **Response Recommendations:** The backend generates immediate, short-term, and compliance-related response actions.
6. **AI Security Summary:** The summary generator attempts Gemini, followed by xAI Grok and Groq when configured. If AI services are unavailable, it returns an unavailable message.
7. **Database Storage:** Scan records and their associated results are saved to the configured PostgreSQL database.

## 📡 Integrated Threat Intelligence Providers

| Scan Path | Providers Used by the Backend |
|---|---|
| IP Address | VirusTotal, AbuseIPDB, IPQualityScore, IPHub |
| Domain | VirusTotal, URLhaus, Google Safe Browsing, IPQualityScore |
| URL | VirusTotal, URLhaus, Google Safe Browsing, IPQualityScore |
| Email | Antideo, Hunter.io, VirusTotal (domain verification) |
| File Upload / Hash | VirusTotal, MalwareBazaar, Hybrid Analysis (conditional) |

**Additional Provider Checks:**
- Domain and URL scans also query AbuseIPDB and IPHub when the target successfully resolves to an IP address.
- Email scans use Antideo and Hunter.io for address checks, while VirusTotal checks the associated domain.
- File scans calculate the SHA-256 hash and query VirusTotal and MalwareBazaar concurrently. Hybrid Analysis is queried when VirusTotal has no prior analysis for that hash.

## 📊 Risk Assessment & Intelligence

- **Unified Risk Score:** Normalized threat scoring from 0–100.
- **Threat Classification:** Safe, Suspicious, and Malicious severity categories.
- **MITRE ATT&CK Mapping:** Rule-based identification of relevant attack techniques.
- **Response Recommendations:** Immediate, short-term, and compliance-related actions.
- **AI-Generated Summary:** A consolidated explanation of scan findings and potential security risks.

## 🖼️ Project Screenshots

### Authentication

| Login Page | Register Page |
|:---:|:---:|
| <img src="./loginpage.png" width="350" alt="ThreatShield AI Login Page"/> | <img src="./registerpage.png" width="350" alt="ThreatShield AI Register Page"/> |

### Dashboard

![ThreatShield AI Dashboard](./dashboard.png)

### Scan History

![ThreatShield AI Scan History](./scanhistory.png)

### Scan Results

![ThreatShield AI Scan Results](./scanresultpage.png)

---

## 🏗️ Technology Stack

**Backend**
- Python
- Flask
- Asynchronous provider execution
- AI routing and summary generation
- SQLAlchemy
- PostgreSQL (Supabase)

**Frontend**
- React
- Vite
- TypeScript
- Tailwind CSS
- Lucide Icons
- Drag-and-drop file upload interface

**AI Integration**
- Google Gemini
- Groq (Llama)
- xAI Grok (summary generation)

## 🧪 API Endpoints

### `POST /api/scan`

Performs threat-intelligence analysis for IP addresses, domains, URLs, and email addresses.

**Example Input:**

```json
{
  "target": "bad-actor@malicious.com"
}
```

### `POST /api/scan/file`

Performs file reputation analysis using calculated SHA-256 hashes and external malware intelligence providers.

**Input:** Multipart Form Data containing the file.

---

## ⚠️ Limitations

- MITRE ATT&CK mappings are generated through rules based on provider tags; they do not represent a complete behavioral analysis.
- The platform was developed within the time and scope constraints of a 24-hour hackathon.
- Provider results depend on the availability of external services and configured API access.
- IP-based checks for domains and URLs depend on successful DNS resolution.
- AI-generated summaries and routing decisions may be unavailable when the corresponding AI services are inaccessible.

## 🙌 Team & Credits

- **Gourab Ghosh** – Backend Development & Testing
- **Siddharth Pandey** – Frontend Development & Testing
- **Abhay Pandey** – Database Management & Testing

---

*ThreatShield AI was developed as a hackathon project to demonstrate the integration of AI-assisted orchestration and multi-source threat intelligence into a unified security analysis platform.*
