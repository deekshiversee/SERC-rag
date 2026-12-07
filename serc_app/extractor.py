import json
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
You are a careful cybersecurity alert analyst.

Analyze the supplied Wazuh alert JSON.

Use ONLY information explicitly present in the JSON.

Do not invent:
- MITRE techniques
- MITRE IDs
- compliance frameworks
- severity labels
- attack behavior
- indicators of compromise

If information is missing, write:
Not available

Return exactly:

Extracted Problem:

Description: <main issue>

Alert Level: <Wazuh rule level or Not available>

Rule ID: <rule ID or Not available>

MITRE Tactic: <tactic or Not available>

MITRE Technique: <name and ID or Not available>

Compliance Concerns: <frameworks/tags or Not available>

Agent: <agent name and ID or Not available>

Timestamp: <timestamp or Not available>

Log Details: <relevant log/message or Not available>
"""


def extract_event_info(alert_json: dict) -> str:
    prompt = (
        SYSTEM_PROMPT
        + "\n\nWazuh alert:\n"
        + json.dumps(
            alert_json,
            indent=2,
            ensure_ascii=False,
        )
    )

    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {
                "role": "user",
                "content": prompt,
            }
        ],
        temperature=0.1,
        max_tokens=700,
    )

    content = response.choices[0].message.content

    if not content:
        raise RuntimeError(
            "Groq returned an empty response."
        )

    return content