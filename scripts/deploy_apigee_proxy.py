"""Deploy the binary-safe Apigee X API Proxy, API Product, and Developer App."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import httpx

ORG = os.getenv("GCP_PROJECT_ID", "")
ENV = os.getenv("APIGEE_ENV", "eval")
PROXY_NAME = os.getenv("APIGEE_PROXY_NAME", "model-armor-limit-breaker-proxy")
PRODUCT_NAME = os.getenv("APIGEE_PRODUCT_NAME", "model-armor-limit-breaker-product")
APP_NAME = os.getenv("APIGEE_APP_NAME", "model-armor-limit-breaker-app")
DEVELOPER_EMAIL = os.getenv("APIGEE_DEVELOPER_EMAIL", "")
PROXY_SA = os.getenv("APIGEE_PROXY_SA", "") or (f"apigee-armor-sa@{ORG}.iam.gserviceaccount.com" if ORG else "")
PROXY_DIR = Path(__file__).resolve().parent.parent / "proxy" / PROXY_NAME


def get_gcloud_token() -> str:
    env = os.environ.copy()
    existing = env.get("CLOUDSDK_METRICS_ENVIRONMENT", "")
    env["CLOUDSDK_METRICS_ENVIRONMENT"] = f"{existing} datacloud.antigravity".strip()
    out = subprocess.check_output(["gcloud", "auth", "print-access-token"], env=env, text=True)
    return out.strip()


def build_proxy_zip(cloud_run_url: str) -> bytes:
    """Zip apiproxy/ directory with the real Cloud Run URL injected into SC-CallCloudRunGateway.xml."""
    clean_url = cloud_run_url.rstrip("/")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted((PROXY_DIR / "apiproxy").rglob("*")):
            if path.is_dir():
                continue
            rel = path.relative_to(PROXY_DIR).as_posix()
            data = path.read_bytes()
            if path.name == "SC-CallCloudRunGateway.xml":
                text = data.decode("utf-8").replace("https://CLOUD_RUN_URL_PLACEHOLDER", clean_url)
                data = text.encode("utf-8")
            zf.writestr(rel, data)
    return buf.getvalue()


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: GCP_PROJECT_ID=<org> APIGEE_DEVELOPER_EMAIL=<email> deploy_apigee_proxy.py <CLOUD_RUN_URL>", file=sys.stderr)
        return 2
    if not ORG or not DEVELOPER_EMAIL:
        print("ERROR: Set GCP_PROJECT_ID and APIGEE_DEVELOPER_EMAIL environment variables.", file=sys.stderr)
        return 2
    cloud_run_url = sys.argv[1].strip()
    token = get_gcloud_token()
    base = f"https://apigee.googleapis.com/v1/organizations/{ORG}"
    auth_headers = {"Authorization": f"Bearer {token}"}

    zip_bytes = build_proxy_zip(cloud_run_url)
    with httpx.Client(timeout=45.0) as client:
        # 1. Import proxy revision
        print(f"1. Importing Apigee proxy '{PROXY_NAME}' targeting {cloud_run_url}...")
        imp = client.post(
            f"{base}/apis?action=import&name={PROXY_NAME}",
            headers=auth_headers,
            files={"file": (f"{PROXY_NAME}.zip", zip_bytes, "application/zip")},
        )
        imp.raise_for_status()
        revision = imp.json()["revision"]
        print(f"   Imported revision: {revision}")

        # 2. Deploy revision to eval with apigee-vertex-sa (for GoogleIDToken auth to Cloud Run!)
        print(f"2. Deploying revision {revision} to environment '{ENV}' with SA {PROXY_SA}...")
        dep = client.post(
            f"{base}/environments/{ENV}/apis/{PROXY_NAME}/revisions/{revision}/deployments"
            f"?override=true&serviceAccount={PROXY_SA}",
            headers=auth_headers,
        )
        dep.raise_for_status()

        # Poll deployment status briefly until READY
        for _ in range(30):
            st = client.get(
                f"{base}/environments/{ENV}/apis/{PROXY_NAME}/revisions/{revision}/deployments",
                headers=auth_headers,
            )
            if st.status_code == 200 and st.json().get("state") == "READY":
                print("   Deployment state: READY")
                break
            time.sleep(2)

        # 3. Ensure API Product exists
        print(f"3. Ensuring API Product '{PRODUCT_NAME}' exists...")
        prod_payload = {
            "name": PRODUCT_NAME,
            "displayName": "Model Armor Limit Breaker Product",
            "approvalType": "auto",
            "environments": [ENV],
            "operationGroup": {
                "operationConfigs": [
                    {
                        "apiSource": PROXY_NAME,
                        "operations": [
                            {"resource": "/", "methods": ["GET", "POST", "OPTIONS"]},
                        ],
                        "quota": {},
                    }
                ],
                "operationConfigType": "proxy",
            },
        }
        p_get = client.get(f"{base}/apiproducts/{PRODUCT_NAME}", headers=auth_headers)
        if p_get.status_code == 404:
            p_cr = client.post(f"{base}/apiproducts", headers=auth_headers, json=prod_payload)
            p_cr.raise_for_status()
            print("   Created API Product.")
        else:
            p_up = client.put(f"{base}/apiproducts/{PRODUCT_NAME}", headers=auth_headers, json=prod_payload)
            p_up.raise_for_status()
            print("   Updated existing API Product.")

        # 4. Ensure Developer App exists & print consumerKey (do not store on disk)
        print(f"4. Ensuring Developer App '{APP_NAME}' exists for {DEVELOPER_EMAIL}...")
        app_url = f"{base}/developers/{DEVELOPER_EMAIL}/apps/{APP_NAME}"
        a_get = client.get(app_url, headers=auth_headers)
        if a_get.status_code == 404:
            a_cr = client.post(
                f"{base}/developers/{DEVELOPER_EMAIL}/apps",
                headers=auth_headers,
                json={"name": APP_NAME, "apiProducts": [PRODUCT_NAME]},
            )
            a_cr.raise_for_status()
            app_data = a_cr.json()
            print("   Created Developer App.")
        else:
            app_data = a_get.json()
            print("   Found existing Developer App.")

        creds = app_data.get("credentials") or []
        key = creds[0]["consumerKey"] if creds else ""
        print(f"APIGEE_DEPLOY_OK revision={revision} key_len={len(key)}")
        # Emit key cleanly only if caller sets PRINT_API_KEY=1 (avoids accidental logging)
        if os.getenv("PRINT_API_KEY") == "1":
            print(f"EXPORT_KEY={key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
