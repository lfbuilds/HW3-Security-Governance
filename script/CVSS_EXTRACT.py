
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NVD_DIR = ROOT / "data" / "catalogues" / "nvd"
OUTPUT = ROOT / "output" / "cvss_metrics.csv"


def select_cvss(cve):
    metrics = cve.get("metrics", {})

    for version in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(version, [])

        # Prefer the NVD assessment when available.
        preferred = [
            entry for entry in entries
            if entry.get("source") == "nvd@nist.gov"
        ]

        candidates = preferred if preferred else entries

        if candidates:
            entry = candidates[0]
            cvss = entry["cvssData"]

            return {
                "cvss_version": version,
                "source": entry.get("source", ""),
                "base_score": cvss.get("baseScore", ""),
                "exploitability": entry.get("exploitabilityScore", ""),
                "attack_vector": cvss.get("attackVector", ""),
                "privileges_required": cvss.get("privilegesRequired", "")
            }

    return {
        "cvss_version": "",
        "source": "",
        "base_score": "",
        "exploitability": "",
        "attack_vector": "",
        "privileges_required": ""
    }


def main():
    rows = []

    for path in sorted(NVD_DIR.glob("CVE-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        vulnerabilities = data.get("vulnerabilities", [])

        if not vulnerabilities:
            continue

        cve = vulnerabilities[0]["cve"]

        rows.append({
            "cve": cve["id"],
            **select_cvss(cve)
        })

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "cve",
        "cvss_version",
        "source",
        "base_score",
        "exploitability",
        "attack_vector",
        "privileges_required"
    ]

    with open(OUTPUT, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    available = sum(
        bool(row["exploitability"])
        for row in rows
    )

    print("CVSS extraction completed.")
    print(f"Total CVEs: {len(rows)}")
    print(f"CVEs with CVSS v3.x: {available}")
    print(f"CVEs without CVSS v3.x: {len(rows) - available}")

    print("\nZerologon verification:")
    for row in rows:
        if row["cve"] == "CVE-2020-1472":
            print(row)

    print(f"\nSaved to: {OUTPUT}")


if __name__ == "__main__":
    main()
