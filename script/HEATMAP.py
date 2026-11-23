
import csv
from collections import defaultdict
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "output" / "cve_cwe_capec_attack_mapping.csv"
OUTPUT = ROOT / "output" / "attack_tactic_heatmap.png"


def main():
    associations = defaultdict(set)

    with open(INPUT, newline="", encoding="utf-8") as file:
        for row in csv.DictReader(file):
            if row["status"] != "mapped":
                continue

            for tactic in row["tactics"].split(";"):
                if tactic:
                    associations[
                        (row["cve"], tactic)
                    ].add(row["attack_id"])

    cves = sorted({cve for cve, _ in associations})
    tactics = sorted({tactic for _, tactic in associations})

    matrix = np.array([
        [
            len(associations.get((cve, tactic), set()))
            for tactic in tactics
        ]
        for cve in cves
    ])

    fig, ax = plt.subplots(
        figsize=(max(12, len(tactics) * 1.3), max(5, len(cves) * 0.8))
    )

    image = ax.imshow(matrix, cmap="Blues", aspect="auto")

    ax.set_xticks(range(len(tactics)))
    ax.set_xticklabels(
        [t.replace("-", "\n") for t in tactics],
        rotation=45,
        ha="right"
    )

    ax.set_yticks(range(len(cves)))
    ax.set_yticklabels(cves)

    for i in range(len(cves)):
        for j in range(len(tactics)):
            value = matrix[i, j]
            ax.text(
                j, i, str(value),
                ha="center",
                va="center",
                color="white" if value > matrix.max() / 2 else "black",
                fontsize=9
            )

    ax.set_title("ATT&CK Tactic Heatmap")
    ax.set_xlabel("ATT&CK Tactics")
    ax.set_ylabel("Mapped CVEs")

    fig.colorbar(
        image,
        ax=ax,
        label="Distinct ATT&CK techniques"
    )

    fig.tight_layout()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUTPUT, dpi=300, bbox_inches="tight")
    plt.close(fig)

    print("ATT&CK heatmap generated.")
    print(f"Mapped CVEs: {len(cves)}")
    print(f"Tactics: {len(tactics)}")
    print(f"Matrix dimensions: {matrix.shape}")
    print(f"Saved to: {OUTPUT}")


if __name__ == "__main__":
    main()
