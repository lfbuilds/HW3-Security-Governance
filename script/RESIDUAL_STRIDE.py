
import csv
from pathlib import Path

from LOADER import load_network


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
THREATS_FILE = ROOT / "output" / "stride_threats.csv"
OUTPUT_FILE = ROOT / "output" / "residual_stride.csv"

SELECTED_MITIGATIONS = {"M06", "M07", "M15", "M17"}


RECOMMENDATIONS = {
    "TH-001": ("Mitigate", "Protect F2 using TLS."),
    "TH-002": ("Mitigate", "Protect F2 integrity using TLS."),
    "TH-003": ("Mitigate", "Replace FTP with SFTP or FTPS."),
    "TH-004": ("Mitigate", "Protect file transfers with SFTP or FTPS."),
    "TH-005": ("Mitigate", "Encrypt the metrics flow F10."),
    "TH-006": ("Mitigate", "Authenticate and protect the integrity of F10."),
    "TH-007": ("Mitigate", "Patch Apache httpd on H01 (M01)."),
    "TH-008": ("Mitigate", "Patch the VPN gateway H04 (M03)."),
    "TH-009": ("Mitigate", "Retire vulnerable FTP software (M04)."),
    "TH-010": ("Mitigate", "Patch polkit on H09 (M08)."),
    "TH-011": ("Mitigate", "Maintain the Zerologon patch (M07)."),
    "TH-012": ("Mitigate", "Maintain the Struts patch (M06)."),
    "TH-013": ("Mitigate", "Patch the vulnerable kernel on H18."),
    "TH-014": ("Mitigate", "Patch Log4j on H19."),
    "TH-015": ("Mitigate", "Upgrade MySQL on H20 (M09)."),
    "TH-016": ("Mitigate", "Patch the kernel on H20 (M09)."),
    "TH-017": ("Mitigate", "Patch polkit on H21 (M08)."),
    "TH-018": ("Mitigate", "Maintain the Grafana patch (M15)."),
    "TH-019": ("Mitigate", "Rotate default printer credentials (M16)."),
    "TH-020": ("Mitigate", "Maintain SSH authentication hardening (M17)."),
    "TH-021": ("Mitigate", "Introduce rate limiting and DoS protection.")
}


def matching_mitigations(threat, mitigations):
    evidence = threat["evidence"]
    element = threat["element"]

    matched = []

    for mitigation in mitigations:
        mitigation_type = mitigation["type"]

        if mitigation_type == "patch":
            targets = mitigation.get("targets", [])

            if any(
                host == element and cve == evidence
                for host, cve in targets
            ):
                matched.append(mitigation["id"])

        elif mitigation_type == "fix_misconfig":
            if evidence in mitigation.get("targets", []):
                matched.append(mitigation["id"])

    return matched


def main():
    data, _ = load_network(INPUT)
    mitigations = data["mitigations"]

    with THREATS_FILE.open(
        newline="", encoding="utf-8"
    ) as file:
        threats = list(csv.DictReader(file))

    results = []

    for threat in threats:
        applicable = matching_mitigations(
            threat, mitigations
        )

        selected = sorted(
            set(applicable) & SELECTED_MITIGATIONS
        )

        status = (
            "Addressed by selected control"
            if selected
            else "Residual - not directly addressed"
        )

        treatment, recommendation = RECOMMENDATIONS.get(
            threat["id"],
            ("Review", "Requires individual assessment.")
        )

        results.append({
            "threat_id": threat["id"],
            "element": threat["element"],
            "stride_category": threat["stride_category"],
            "evidence": threat["evidence"],
            "applicable_mitigations": ", ".join(applicable),
            "selected_mitigations": ", ".join(selected),
            "residual_status": status,
            "treatment": treatment,
            "recommendation": recommendation
        })

    fields = [
        "threat_id",
        "element",
        "stride_category",
        "evidence",
        "applicable_mitigations",
        "selected_mitigations",
        "residual_status",
        "treatment",
        "recommendation"
    ]

    OUTPUT_FILE.parent.mkdir(
        parents=True, exist_ok=True
    )

    with OUTPUT_FILE.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file, fieldnames=fields
        )
        writer.writeheader()
        writer.writerows(results)

    addressed = [
        result for result in results
        if result["selected_mitigations"]
    ]

    residual = [
        result for result in results
        if not result["selected_mitigations"]
    ]

    print("RESIDUAL STRIDE ANALYSIS")
    print("Portfolio: M06, M07, M15, M17")
    print(f"Total threats: {len(results)}")
    print(f"Directly addressed: {len(addressed)}")
    print(f"Not directly addressed: {len(residual)}")

    print("\nDIRECTLY ADDRESSED THREATS")
    for result in addressed:
        print(
            f"{result['threat_id']} | "
            f"{result['selected_mitigations']} | "
            f"{result['stride_category']}"
        )

    print("\nRESIDUAL THREATS")
    for result in residual:
        print(
            f"{result['threat_id']} | "
            f"{result['stride_category']} | "
            f"{result['recommendation']}"
        )

    print(f"\nSaved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
