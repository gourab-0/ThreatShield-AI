# ThreatShield AI 🛡️

**Real-Time Threat Intelligence. Orchestrated by AI.**

ThreatShield AI is a state-of-the-art, async-first threat intelligence platform. It provides unified, multi-layered analysis for **Text IOCs (IPs, URLs, Domains, Emails)** and **File Hashes**, leveraging an AI Security Orchestrator to determine the most efficient scan path across 10+ industry-leading intelligence providers.

---

## 🚀 Key Features

### 🧠 AI Security Orchestrator
The "brain" of ThreatShield AI. Powered by **Gemini 2.0 Flash & Groq (Llama 3)**, it dynamically analyzes inputs to decide which primary API to use and whether verification (fallback) is necessary. This optimizes speed and API quota usage.

### 📧 Email Threat & Deliverability
Integration with **Antideo** and **Hunter.io** allows for instant reputation scoring, blacklist verification, and disposable email detection.

### 📁 File Reputation Engine (Hash-Only)
Rapidly analyze file threats via SHA-256/MD5 hash lookups. No slow uploads required—checks **MalwareBazaar**, **Hybrid Analysis**, and **VirusTotal** instantly.

### 📊 Tactical Multi-Layered Scoring
A sophisticated normalization engine combines data from 10+ sources to calculate a unified **Risk Score (0-100)** and assign situational severity (Safe, Suspicious, Malicious).

---

## 📡 Integrated Providers:
- **VirusTotal** (Engine Consensus & Reputation)
- **AbuseIPDB** (Community Abuse Scoring)
- **URLHaus** (Active Malware Hosting)
- **IPQualityScore** (Fraud & Bot Detection)
- **Hunter.io** (Deliverability & Disposable Checks)
- **Antideo** (Email Reputation & Blacklisting)
- **MalwareBazaar** (Malware Hash Database)
- **Hybrid Analysis** (Static/Dynamic Malware Intel)
- **Google Safe Browsing** (Phishing Domain Protection)
- **IPHub** (VPN, Proxy & Hosting Detection)

---

## 🏗️ Architecture
- **Backend:** Flask (Python), Async workers, AI Orchestrator Layer, SQLAlchemy, Supabase PostgreSQL.
- **Frontend:** React, Vite, Tailwind CSS, TypeScript, Lucide Icons, Drag-and-Drop File UI.

---

## 🖼️ Project Screenshots

<table>
  <tr>
    <th>Login Page</th>
    <th>Register Page</th>
  </tr>
  <tr>
    <td><img src="./loginpage.png" width="300"/></td>
    <td><img src="./registerpage.png" width="300"/></td>
  </tr>
</table>

### Dashboard
![Dashboard](./dashboard.png)

### Scan History
![Scan History](./scanhistory.png)

### Scan Result
![Scan Result](./scanresultpage.png)

---

## 🛠️ Setup & Run Instructions

### 1. Prerequisites
- Node.js 18+
- Python 3.11+
- PostgreSQL (Supabase recommended)

### 2. Backend Configuration
1. Navigate to the `backend` folder and install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Populate the `.env` file with your API keys.

| Variable | Source / Description |
|----------|----------------------|
| `GEMINI_API_KEY` | Google AI Studio (Primary Orchestrator) |
| `GROQ_API_KEY` | Groq Console (Fallback Orchestrator) |
| `ANTIDEO_API_KEY` | Antideo Dashboard (Email Rep) |
| `HUNTER_API_KEY` | Hunter.io (Email Verification) |
| `MALWAREBAZAAR_AUTH_KEY` | MalwareBazaar API (File Reputation) |
| `HYBRID_ANALYSIS_API_KEY` | Hybrid-Analysis (Malware Intel) |
| `VIRUSTOTAL_API_KEY` | VirusTotal Developer Portal |
| `DATABASE_URL` | Supabase Connection String |

3. Start the Backend:
   ```bash
   flask --app app.main run --host 0.0.0.0 --port 8000
   ```

### 3. Frontend Configuration
1. Navigate to the `frontend` folder and install packages:
   ```bash
   npm install
   ```
2. Start the Frontend:
   ```bash
   npm run dev
   ```

---

## 🧪 API Usage

### `POST /api/scan`
Standard IOC scan for IPs, URLs, Domains, and Emails.
- **Input:** `{"target": "bad-actor@malicious.com"}`

### `POST /api/scan/file`
Hash-based file reputation lookup.
- **Input:** Multipart Form Data (File < 25MB)

---

> [!NOTE]
> ThreatShield AI is designed for hackathons and security labs. Always verify AI-generated insights with professional security tools before taking blocking actions in production environments.

---

## 🙌 Credits
- Gourab Ghosh - backend and testing
- Siddharth Pandey - Frontend and testing
- Abhay Pandey - Database and testing
