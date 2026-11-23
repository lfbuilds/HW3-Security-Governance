
import csv
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "output" / "cve_cwe_mapping.csv"
CATALOGUE = ROOT / "data" / "catalogues" / "capec-3.9.xml"
OUTPUT = ROOT / "output" / "cve_cwe_capec_mapping.csv"

NS = {"capec": "http://capec.mitre.org/capec-3"}


def load_capec_mapping():
    tree = ET.parse(CATALOGUE)
    root = tree.getroot()

    mapping = defaultdict(list)

    for pattern in root.findall(".//capec:Attack_Pattern", NS):
        capec_id = f"CAPEC-{pattern.attrib['ID']}"
        capec_name = pattern.attrib.get("Name", "")

        weaknesses = pattern.find("capec:Related_Weaknesses", NS)

        if weaknesses is None:
            continue

        for weakness in weaknesses.findall("capec:Related_Weakness", NS):
            cwe_id = weakness.attrib.get("CWE_ID")

            if cwe_id:
                mapping[f"CWE-{cwe_id}"].append(
                    (capec_id, capec_name)
                )

    return mapping


def main():
    capec_mapping = load_capec_mapping()

    with open(INPUT, newline="", encoding="utf-8") as file:
        cve_records = list(csv.DictReader(file))

    rows = []
    mapped_cves = set()
    unmapped_cves = set()

    for record in cve_records:
        cve = record["cve"]
        cwes = [c for c in record["cwes"].split(";") if c]

        if not cwes:
            rows.append({
                "cve": cve,
                "cwe": "",
                "capec": "",
                "capec_name": "",
                "status": "no_cwe"
            })
            unmapped_cves.add(cve)
            continue

        found = False

        for cwe in cwes:
            patterns = capec_mapping.get(cwe, [])

            if not patterns:
                rows.append({
                    "cve": cve,
                    "cwe": cwe,
                    "capec": "",
                    "capec_name": "",
                    "status": "no_capec"
                })
                continue

            for capec_id, capec_name in patterns:
                rows.append({
                    "cve": cve,
                    "cwe": cwe,
                    "capec": capec_id,
                    "capec_name": capec_name,
                    "status": "mapped"
                })

                found = True

        if found:
            mapped_cves.add(cve)
        else:
            unmapped_cves.add(cve)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "cve",
                "cwe",
                "capec",
                "capec_name",
                "status"
            ]
        )

        writer.writeheader()
        writer.writerows(rows)

    print("CWE-CAPEC mapping completed.")
    print(f"Total CVEs: {len(cve_records)}")
    print(f"CVEs mapped to CAPEC: {len(mapped_cves)}")
    print(f"CVEs without CAPEC: {len(unmapped_cves)}")
    print(f"Unique CAPEC patterns: {len(set(r['capec'] for r in rows if r['capec']))}")
    print(f"Total mapping rows: {len(rows)}")
    print(f"Saved to: {OUTPUT}")

    print("\nCVEs without CAPEC mapping:")
    for cve in sorted(unmapped_cves):
        print(cve)


if __name__ == "__main__":
    main()
