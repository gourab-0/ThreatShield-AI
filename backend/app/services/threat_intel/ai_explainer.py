import os
import json
import asyncio
import logging
import httpx
from google import genai
import groq

logger = logging.getLogger("threatshield.ai_explainer")

def get_threat_prompt():
    return (
        "You are a senior threat intelligence analyst. "
        "Analyze the aggregated scan results and return STRICT JSON only.\n\n"
        "Required JSON schema:\n"
        "{\n"
        "  \"executive_summary\": \"2-3 sentence verdict with concrete provider evidence\",\n"
        "  \"threat_classification\": {\n"
        "    \"primary_category\": \"Phishing|Malware|C2|Spam|Clean|Suspicious\",\n"
        "    \"confidence\": 0,\n"
        "    \"reasoning\": \"cross-source reasoning\"\n"
        "  },\n"
        "  \"ioc_analysis\": {\n"
        "    \"extracted_ips\": [],\n"
        "    \"extracted_domains\": [],\n"
        "    \"extracted_hashes\": [],\n"
        "    \"notable_tags\": []\n"
        "  },\n"
        "  \"api_correlation\": [\n"
        "    {\"source\": \"virustotal\", \"verdict\": \"malicious|suspicious|clean\", \"weight\": 0, \"key_finding\": \"...\"}\n"
        "  ],\n"
        "  \"mitre_mapping\": [\n"
        "    {\"tactic\": \"...\", \"technique\": \"...\", \"technique_id\": \"Txxxx\", \"evidence\": \"...\"}\n"
        "  ],\n"
        "  \"risk_breakdown\": {\n"
        "    \"reputation_score\": 0,\n"
        "    \"behavioral_score\": 0,\n"
        "    \"network_score\": 0,\n"
        "    \"final_weighted_score\": 0\n"
        "  },\n"
        "  \"recommended_actions\": {\n"
        "    \"immediate\": \"...\",\n"
        "    \"short_term\": \"...\",\n"
        "    \"compliance\": \"...\"\n"
        "  },\n"
        "  \"analyst_notes\": \"include contradictions and caveats\"\n"
        "}\n\n"
        "Rules:\n"
        "- Explain contradictory provider results in analyst_notes.\n"
        "- Confidence below 50 must be labeled low confidence.\n"
        "- Use best-guess classification even with uncertainty."
    )


def _format_ai_json_report(report: dict) -> str:
    classification = report.get("threat_classification", {}) if isinstance(report, dict) else {}
    ioc = report.get("ioc_analysis", {}) if isinstance(report, dict) else {}
    rb = report.get("risk_breakdown", {}) if isinstance(report, dict) else {}
    rec = report.get("recommended_actions", {}) if isinstance(report, dict) else {}

    metrics = (
        f"Risk Score={rb.get('final_weighted_score', 0)} | "
        f"Reputation={rb.get('reputation_score', 0)} | "
        f"Behavioral={rb.get('behavioral_score', 0)} | "
        f"Network={rb.get('network_score', 0)} | "
        f"Confidence={classification.get('confidence', 0)}"
    )

    return "\n".join([
        f"- Executive Summary: {report.get('executive_summary', 'No summary available.')}",
        f"- Threat Classification: {classification.get('primary_category', 'Unknown')} ({classification.get('confidence', 0)} confidence). {classification.get('reasoning', '')}",
        f"- IOC Analysis: IPs={len(ioc.get('extracted_ips', []))}, Domains={len(ioc.get('extracted_domains', []))}, Hashes={len(ioc.get('extracted_hashes', []))}, Tags={len(ioc.get('notable_tags', []))}",
        f"- Metrics: {metrics}",
        f"- Recommended Response: {rec.get('immediate', '') or rec.get('short_term', '') or rec.get('compliance', 'Continue monitoring and rescan.')}",
        f"- Analyst Notes: {report.get('analyst_notes', 'No additional caveats.')}",
    ])

async def generate_ai_summary(scan_data: dict) -> str:
    prompt = get_threat_prompt()
    
    # Pre-process context to remove noise and focus on key data
    summary_context = {
        "target": scan_data.get("target"),
        "target_type": scan_data.get("target_type"),
        "risk_score": scan_data.get("risk_score"),
        "severity": scan_data.get("severity"),
        "verdicts": [{"source": v.get("source"), "verdict": v.get("verdict")} for v in scan_data.get("verdicts", [])],
        "iocs": scan_data.get("iocs", []),
        "tags": scan_data.get("tags", [])
    }
    
    context_str = json.dumps(summary_context, indent=2)
    full_prompt = f"{prompt}\n\nContext payload:\n{context_str}"

    def parse_report(text: str) -> str:
        cleaned = (text or "").strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.split("\n", 1)[-1]
            cleaned = cleaned.rsplit("```", 1)[0]
        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, dict):
                return _format_ai_json_report(parsed)
        except Exception:
            pass
        return cleaned

    gemini_key = os.getenv("GEMINI_API_KEY")
    if gemini_key:
        try:
            client = genai.Client(api_key=gemini_key)

            # Run sync SDK call in a worker thread inside async flow.
            response = await asyncio.to_thread(
                client.models.generate_content,
                model="gemini-2.0-flash",
                contents=full_prompt,
            )
            if response.text and response.text.strip():
                return parse_report(response.text)
            logger.warning("Gemini API returned an empty response. Attempting fallback.")
        except Exception as e:
            logger.warning(f"Gemini API failed: {e}. Attempting Groq fallback.")

    # Support xAI Grok directly if user provides GROK_API_KEY / XAI_API_KEY.
    grok_key = os.getenv("GROK_API_KEY") or os.getenv("XAI_API_KEY")
    if grok_key:
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(
                    "https://api.x.ai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {grok_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": "grok-2-latest",
                        "messages": [
                            {"role": "system", "content": "You are an expert cybersecurity threat intelligence analyst."},
                            {"role": "user", "content": full_prompt},
                        ],
                        "temperature": 0.2,
                    },
                )
                response.raise_for_status()
                data = response.json()
                content = (
                    data.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                )
                if content and content.strip():
                    return parse_report(content)
                logger.warning("Grok API returned an empty response. Attempting Groq fallback.")
        except Exception as e:
            logger.warning(f"Grok API failed: {e}. Attempting Groq fallback.")

    groq_key = os.getenv("GROQ_API_KEY")
    if groq_key:
        client = groq.AsyncGroq(api_key=groq_key)
        groq_models = ["llama-3.3-70b-versatile", "llama-3.1-8b-instant"]
        for model_name in groq_models:
            try:
                completion = await client.chat.completions.create(
                    model=model_name,
                    messages=[
                        {"role": "system", "content": "You are an expert cybersecurity threat intelligence analyst."},
                        {"role": "user", "content": full_prompt}
                    ]
                )
                content = completion.choices[0].message.content
                if content and content.strip():
                    return parse_report(content)
                logger.warning(f"Groq model {model_name} returned an empty response.")
            except Exception as e:
                logger.warning(f"Groq model {model_name} failed: {e}")

    return "AI analysis unavailable. Review the threat intelligence data above."
