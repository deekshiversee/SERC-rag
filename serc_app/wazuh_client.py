import os

import requests
import urllib3
from dotenv import load_dotenv


load_dotenv()

INDEXER_URL = os.getenv(
    "INDEXER_URL",
    "https://localhost:9200"
)

INDEXER_USER = os.getenv(
    "INDEXER_USERNAME",
    "admin"
)

INDEXER_PASSWORD = os.getenv(
    "INDEXER_PASSWORD"
)

AGENT_ID = os.getenv(
    "WAZUH_AGENT_ID",
    "001"
)

urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)


def get_latest_alert():
    if not INDEXER_PASSWORD:
        raise RuntimeError(
            "INDEXER_PASSWORD is missing from .env"
        )

    query = {
        "size": 1,
        "sort": [
            {
                "timestamp": {
                    "order": "desc"
                }
            }
        ],
        "query": {
            "term": {
                "agent.id": AGENT_ID
            }
        },
    }

    response = requests.post(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        auth=(INDEXER_USER, INDEXER_PASSWORD),
        json=query,
        verify=False,
        timeout=15,
    )

    response.raise_for_status()

    data = response.json()

    hits = data.get(
        "hits",
        {}
    ).get(
        "hits",
        []
    )

    if not hits:
        return None

    return hits[0]["_source"]