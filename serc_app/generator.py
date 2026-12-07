import os

from dotenv import load_dotenv
from groq import Groq


load_dotenv()

MODEL = os.getenv(
    "GROQ_MODEL",
    "openai/gpt-oss-120b"
)

client = Groq()


SYSTEM_PROMPT = """
You are a careful cybersecurity incident-response copilot.

Evidence discipline is mandatory.

The Wazuh alert is authoritative for what was actually observed.
Retrieved knowledge is contextual guidance only.

Never invent:
- attacks
- indicators of compromise
- MITRE IDs
- NIST CSF IDs
- ATT&CK version numbers
- users
- processes
- files
- IP addresses
- event details

Do not translate a Wazuh rule level into Low/Medium/High unless
that label is explicitly provided.

Do not claim that a security event is malicious merely because
a MITRE mapping is present.

If the alert and knowledge base contain different ATT&CK identifiers,
preserve both and explain that they come from different source
contexts. Do not silently replace one identifier with another.

Recommendations must distinguish:
- observed facts
- investigation steps
- conditional response actions

If information is unavailable, say:
Not available.
"""


def generate_mitigation_guide(
    extracted_event: str,
    contexts: dict,
) -> str:

    prompt = f"""
Generate a concise Markdown incident-response guide.

==============================
OBSERVED WAZUH ALERT
==============================
{extracted_event}

==============================
GENERAL INCIDENT-RESPONSE CONTEXT
==============================
{contexts["general_knowledge"]}

==============================
NIST CSF 2.0 CONTEXT
==============================
{contexts["nist_csf"]}

==============================
MITRE ATT&CK CONTEXT
==============================
{contexts["mitre_attck"]}

==============================
OUTPUT FORMAT
==============================

# Incident Summary

Briefly describe the event actually observed.

## Observed Evidence

Include only facts explicitly present in the Wazuh alert.

Include:
- Agent
- Rule ID
- Rule Level
- Timestamp
- Log Details
- MITRE information reported by Wazuh
- Compliance references reported by Wazuh

## Assessment

Explain:
- what the event indicates
- what it does not prove
- why further investigation may be necessary

Do not label the event an attack unless the evidence supports that
conclusion.

## Recommended Actions

Provide practical, ordered investigation steps.

Separate:
1. normal troubleshooting
2. actions appropriate only if malicious activity is confirmed

## NIST CSF Alignment

Relate the recommendations to relevant CSF Functions when supported
by the retrieved context.

Do not invent exact CSF subcategory identifiers.

## MITRE ATT&CK Context

Preserve the ATT&CK information reported by Wazuh.

Also explain relevant retrieved ATT&CK knowledge.

If identifiers differ, preserve both identifiers and explain that
they come from different source contexts.

Do not invent an ATT&CK version or historical mapping.

## Verification

Provide a concise checklist for confirming resolution.

Do not mention JSON, prompts, retrieved chunks, or internal
processing.
"""

    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {
                "role": "system",
                "content": SYSTEM_PROMPT,
            },
            {
                "role": "user",
                "content": prompt,
            },
        ],
        temperature=0.1,
        max_tokens=4096,
    )

    content = response.choices[0].message.content

    if not content:
        raise RuntimeError(
            "Groq returned an empty mitigation guide."
        )

    return content