
from pathlib import Path
from graphviz import Digraph

from LOADER import load_network


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
OUTPUT = ROOT / "output"

ZONE_NAMES = {
    "dmz": "DMZ",
    "corp-lan": "Corporate LAN",
    "server-lan": "Server LAN",
    "db-zone": "Database Zone",
    "dev-lan": "Development LAN",
    "mgmt": "Management Zone"
}

EXTERNAL_NAMES = {
    "ext-customer": "External Customer",
    "ext-partner": "External Partner",
    "ext-employee": "Remote Employee"
}


def generate_dfd(data):
    network = data["network"]
    hosts = {host["id"]: host for host in network["hosts"]}
    flows = network["data_flows"]

    # The DFD includes the endpoints of declared data flows.
    used_hosts = {
        endpoint
        for flow in flows
        for endpoint in (flow["src"], flow["dst"])
        if endpoint in hosts
    }

    dot = Digraph("DFD_Level1", format="png")

    dot.attr(
        rankdir="LR",
        bgcolor="white",
        compound="true",
        splines="polyline",
        nodesep="0.6",
        ranksep="1.2",
        pad="0.4",
        fontname="Helvetica"
    )

    dot.attr(
        "node",
        fontname="Helvetica",
        fontsize="11",
        color="#333333",
        penwidth="1.2",
        style="filled",
        fillcolor="white",
        margin="0.16,0.10"
    )

    dot.attr(
        "edge",
        fontname="Helvetica",
        fontsize="9",
        color="#555555",
        fontcolor="#333333",
        arrowsize="0.7"
    )

    # External entities remain outside company boundaries.
    for external_id, name in EXTERNAL_NAMES.items():
        if any(
            external_id in (flow["src"], flow["dst"])
            for flow in flows
        ):
            dot.node(
                external_id,
                name,
                shape="box",
                fillcolor="#F2F2F2"
            )

    # Company trust boundary.
    with dot.subgraph(name="cluster_company") as company:
        company.attr(
            label="ACME Retail - Internal Network",
            color="#777777",
            style="dashed",
            fontsize="13",
            fontname="Helvetica",
            margin="20"
        )

        # Internal trust boundaries: one cluster per zone.
        for zone_id, zone_name in ZONE_NAMES.items():
            zone_hosts = [
                host_id for host_id in sorted(used_hosts)
                if hosts[host_id]["zone"] == zone_id
            ]

            if not zone_hosts:
                continue

            with company.subgraph(
                name=f"cluster_{zone_id.replace('-', '_')}"
            ) as zone:
                zone.attr(
                    label=zone_name,
                    color="#888888",
                    style="dashed",
                    bgcolor="#FAFAFA",
                    fontsize="11",
                    margin="15"
                )

                for host_id in zone_hosts:
                    host = hosts[host_id]

                    # Databases are represented as data stores.
                    if zone_id == "db-zone":
                        data_label = "\\n".join(
                            host.get("data_assets", [])
                        )

                        label = (
                            f"{host_id} - {host['name']}"
                            f"\\n{data_label}"
                        )

                        zone.node(
                            host_id,
                            label,
                            shape="cylinder",
                            fillcolor="#EAEAEA"
                        )
                    else:
                        zone.node(
                            host_id,
                            f"{host_id} - {host['name']}",
                            shape="box",
                            style="rounded,filled",
                            fillcolor="#F4F4F4"
                        )

    # Draw exactly the data flows declared in network.json.
    for flow in flows:
        label = (
            f"{flow['id']}: {flow['data']}"
            f"\\n({flow['protocol']})"
        )

        dot.edge(
            flow["src"],
            flow["dst"],
            label=label
        )

    OUTPUT.mkdir(parents=True, exist_ok=True)

    output_path = dot.render(
        filename="DFD_Level1",
        directory=str(OUTPUT),
        cleanup=True
    )

    print("DFD Level-1 successfully generated.")
    print(f"Data flows represented: {len(flows)}")
    print(f"Internal hosts represented: {len(used_hosts)}")
    print(f"Output: {output_path}")


if __name__ == "__main__":
    data, _ = load_network(INPUT)
    generate_dfd(data)
