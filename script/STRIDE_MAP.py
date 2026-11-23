
import csv
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "output"

MAPPING_FILE = OUTPUT / "cve_cwe_capec_attack_mapping.csv"
STRIDE_FILE = OUTPUT / "stride_threats.csv"
RESULT_FILE = OUTPUT / "final_threat_mapping.csv"

# Analyst-assigned STRIDE categories for CVEs not classified in Task 2.
ADDITIONAL_STRIDE = {
    "CVE-2017-0144": "Tampering",
    "CVE-2017-7494": "Tampering",
    "CVE-2018-15473": "Information Disclosure",
    "CVE-2018-7600": "Tampering",
    "CVE-2019-0708": "Tampering",
    "CVE-2021-22205": "Tampering",
    "CVE-2021-26855": "Information Disclosure",
    "CVE-2021-3156": "Elevation of Privilege",
    "CVE-2021-34527": "Elevation of Privilege",
    "CVE-2022-22965": "Tampering",
    "CVE-2022-26134": "Tampering"
}


def main():
    # Build CVE -> STRIDE categories from the Task 2 results.
    cve_stride = defaultdict(set)

    with open(STRIDE_FILE, newline="", encoding="utf-8") as file:
        for row in csv.DictReader(file):
            evidence = row["evidence"]

            if evidence.startswith("CVE-"):
                cve_stride[evidence].add(row["stride_category"])

    # Extend the mapping without inventing missing categories.
    with open(MAPPING_FILE, newline="", encoding="utf-8") as file:
        mapping_rows = list(csv.DictReader(file))

    results = []

    for row in mapping_rows:
        categories = set(cve_stride.get(row["cve"], set()))

        if row["cve"] in ADDITIONAL_STRIDE:
            categories.add(ADDITIONAL_STRIDE[row["cve"]])

        categories = sorted(categories)

        results.append({
            **row,
            "stride": ";".join(categories) if categories else "Unmapped"
        })

    fields = list(results[0].keys())

    with open(RESULT_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results)

    cves = {row["cve"] for row in results}
    tagged = {
        row["cve"] for row in results
        if row["stride"] != "Unmapped"
    }

    print("STRIDE mapping completed.")
    print(f"Total CVEs: {len(cves)}")
    print(f"CVEs with STRIDE category: {len(tagged)}")
    print(f"CVEs without STRIDE category: {len(cves - tagged)}")
    print(f"Saved to: {RESULT_FILE}")

    print("\nCVEs without STRIDE category:")
    for cve in sorted(cves - tagged):
        print(cve)


if __name__ == "__main__":
    main()
