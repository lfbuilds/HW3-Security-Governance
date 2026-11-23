
from pathlib import Path
import networkx as nx

from LOADER import load_network


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
OUTPUT = ROOT / "output"


def build_graph(data):
    graph = nx.MultiDiGraph()

    network = data["network"]

    # Add network zones.
    for zone in network["zones"]:
        graph.add_node(
            f"zone:{zone['id']}",
            type="zone",
            name=zone["id"],
            trusted=zone["trusted"]
        )

    # Add hosts and services.
    for host in network["hosts"]:
        host_id = host["id"]

        graph.add_node(
            host_id,
            type="host",
            name=host["name"],
            zone=host["zone"],
            criticality=host["criticality"]
        )

        graph.add_edge(
            f"zone:{host['zone']}",
            host_id,
            relation="contains"
        )

        for index, service in enumerate(host["services"]):
            service_id = f"{host_id}:service:{index}"

            graph.add_node(
                service_id,
                type="service",
                name=service["name"],
                product=service["product"],
                port=service["port"]
            )

            graph.add_edge(
                host_id,
                service_id,
                relation="provides"
            )

    # Add external entities referenced by data flows.
    for flow in network["data_flows"]:
        for endpoint in (flow["src"], flow["dst"]):
            if endpoint.startswith("ext-"):
                graph.add_node(
                    endpoint,
                    type="external_entity",
                    name=endpoint
                )

    # Add declared data flows.
    for flow in network["data_flows"]:
        graph.add_edge(
            flow["src"],
            flow["dst"],
            relation="data_flow",
            flow_id=flow["id"],
            protocol=flow["protocol"],
            data=flow["data"]
        )

    # Add trust relationships.
    for trust in network["trust_relations"]:
        graph.add_edge(
            trust["from_host"],
            trust["to_host"],
            relation="trust",
            trust_id=trust["id"],
            trust_type=trust["type"],
            grants=trust["grants"]
        )

    return graph


def main():
    data, summary = load_network(INPUT)
    graph = build_graph(data)

    OUTPUT.mkdir(parents=True, exist_ok=True)

    nx.write_graphml(
        graph,
        OUTPUT / "network_model.graphml"
    )

    node_types = nx.get_node_attributes(graph, "type")

    print("Network graph successfully generated.")
    print(f"Total nodes: {graph.number_of_nodes()}")
    print(f"Total edges: {graph.number_of_edges()}")

    for node_type in sorted(set(node_types.values())):
        count = list(node_types.values()).count(node_type)
        print(f"{node_type}: {count}")

    print("Saved to output/network_model.graphml")


if __name__ == "__main__":
    main()
