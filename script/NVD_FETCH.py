
import csv
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from LOADER import load_network

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
OUTPUT = ROOT / "output"
CACHE = DATA / "catalogues" / "nvd"

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_cve(cve_id):
    cache_file = CACHE / f"{cve_id}.json"

    if cache_file.exists():
        with open(cache_file, encoding="utf-8") as file:
            return json.load(file), False

    url = API_URL + "?" + urllib.parse.urlencode({"cveId": cve_id})

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "SecurityGovernance-HW3/1.0"}
    )

    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                data = json.load(response)

            with open(cache_file, "w", encoding="utf-8") as file:
                json.dump(data, file, indent=2)

            return data, True

        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == 2:
                raise RuntimeError(
                    f"Unable to retrieve {cve_id}: {error}"
                ) from error

            time.sleep(30)

    raise RuntimeError(f"Unable to retrieve {cve_id}")


def extract_record(cve_id, data):
    vulnerabilities = data.get("vulnerabilities", [])

    if not vulnerabilities:
        return {
            "cve": cve_id,
            "cwes": [],
            "status": "not_found",
            "last_modified": ""
        }

    cve = vulnerabilities[0]["cve"]

    cwes = sorted({
        description["value"]
        for weakness in cve.get("weaknesses", [])
        for description in weakness.get("description", [])
        if description.get("value", "").startswith("CWE-")
    })

    return {
        "cve": cve_id,
        "cwes": cwes,
        "status": "mapped" if cwes else "unmapped",
        "last_modified": cve.get("lastModified", "")
    }


def main():
    CACHE.mkdir(parents=True, exist_ok=True)
    OUTPUT.mkdir(parents=True, exist_ok=True)

    data, _ = load_network(DATA / "network.json")

    cve_ids = sorted({
        vulnerability["cve"]
        for host in data["network"]["hosts"]
        for vulnerability in host.get("vulnerabilities", [])
    })

    records = []

    for index, cve_id in enumerate(cve_ids, start=1):
        response, downloaded = fetch_cve(cve_id)
        record = extract_record(cve_id, response)
        records.append(record)

        print(
            f"[{index}/{len(cve_ids)}] {cve_id}: "
            f"{', '.join(record['cwes']) or record['status']}",
            flush=True
        )

        # Conservative spacing for unauthenticated NVD requests.
        if downloaded:
            time.sleep(7)

    with open(
        OUTPUT / "cve_cwe_mapping.csv",
        "w",
        newline="",
        encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["cve", "cwes", "status", "last_modified"]
        )
        writer.writeheader()

        for record in records:
            writer.writerow({
                **record,
                "cwes": ";".join(record["cwes"])
            })

    mapped = sum(r["status"] == "mapped" for r in records)

    print("\nCVE-CWE mapping completed.")
    print(f"Total CVEs: {len(records)}")
    print(f"Mapped CVEs: {mapped}")
    print(f"Unmapped CVEs: {len(records) - mapped}")
    print("Saved to: output/cve_cwe_mapping.csv")


if __name__ == "__main__":
    main()
