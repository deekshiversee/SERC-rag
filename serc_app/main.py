from fastapi import FastAPI, HTTPException

from .extractor import extract_event_info
from .generator import generate_mitigation_guide
from .retriever import retrieve_all_context
from .wazuh_client import get_latest_alert


app = FastAPI(
    title="SERC - Security Event Response Copilot",
    version="1.0.0",
)


@app.get("/")
def root():
    return {
        "name": "SERC - Security Event Response Copilot",
        "status": "running",
    }


@app.get("/health")
def health():
    return {
        "status": "ok",
    }


@app.get("/analyze-latest-alert")
def analyze_latest_alert():
    try:
        # Step 6: Fetch the latest Wazuh alert
        alert = get_latest_alert()

        if not alert:
            raise HTTPException(
                status_code=404,
                detail="No Wazuh alerts found for the configured agent.",
            )

        # Step 7: Extract important information
        extracted = extract_event_info(alert)

        # Step 8: Retrieve relevant knowledge
        contexts = retrieve_all_context(extracted)

        # Step 9: Generate mitigation guide
        guide = generate_mitigation_guide(
            extracted,
            contexts,
        )

        return {
            "raw_alert": alert,
            "extracted_event": extracted,
            "retrieved_context": contexts,
            "mitigation_guide": guide,
        }

    except HTTPException:
        raise

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )