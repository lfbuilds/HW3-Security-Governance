
from pathlib import Path

import networkx as nx
from graphviz import Digraph

from LOADER import load_network
from AG import build_attack_graph, state


ROOT = Path(__file__).resolve().parent.parent
INPUT = ROOT / "data" / "network.json"
OUTPUT = ROOT / "output" / "attack_graph.png"

MAX_PATH_LENGTH = 8
MAX_HIGHLIGHTED_PATHS = 3


def node_id(state_name):
    """
    Convert privilege-state names into safe Graphviz identifiers.

    Example:
        H10:user -> H10_user

    The original name is preserved as the visible label.
    """
    return state_name.replace(":", "_")


def main():
    data, _ = load_network(INPUT)

    graph = build_attack_graph(data)

    # Initial states of the attacker scenarios.
    sources = {
        state(
            scenario.get("entry_host", "internet"),
            scenario["initial_privilege"]
        )
        for scenario in data["attacker_scenarios"]
    }

    # States corresponding to attacker goals.
    goals = {
        state(goal["host"], goal["privilege"])
        for goal in data["goals"]
    }

    # Include states reachable from at least one attacker scenario.
    visible = set(sources)

    for source in sources:
        visible.update(nx.descendants(graph, source))

    # Also display unreachable goals for completeness.
    visible.update(goals)

    subgraph = graph.subgraph(visible)

    # Enumerate distinct sequences of privilege states.
    simple_graph = nx.DiGraph(graph)

    paths = []

    for source in sorted(sources):
        for target in sorted(goals):
            paths.extend(
                nx.all_simple_paths(
                    simple_graph,
                    source=source,
                    target=target,
                    cutoff=MAX_PATH_LENGTH
                )
            )

    # Preliminary selection based on path length.
    # Risk-based ordering will be implemented later.
    paths.sort(key=len)

    selected_paths = paths[:MAX_HIGHLIGHTED_PATHS]

    highlighted_edges = set()

    for path in selected_paths:
        highlighted_edges.update(
            zip(path[:-1], path[1:])
        )

    # --------------------------------------------------
    # Graphviz configuration
    # --------------------------------------------------

    dot = Digraph(
        name="AttackGraph",
        format="png"
    )

    dot.attr(
        rankdir="LR",
        bgcolor="white",
        pad="0.3",
        nodesep="0.45",
        ranksep="0.7"
    )

    dot.attr(
        "node",
        shape="box",
        style="rounded,filled",
        fontname="Helvetica",
        fontsize="10",
        margin="0.15,0.1"
    )

    dot.attr(
        "edge",
        fontname="Helvetica",
        fontsize="8",
        arrowsize="0.7"
    )

    # --------------------------------------------------
    # Nodes
    # --------------------------------------------------

    for node in sorted(visible):
        if node in sources:
            fill_color = "#D6EAF8"
            border_color = "#2471A3"

        elif node in goals:
            fill_color = "#FADBD8"
            border_color = "#C0392B"

        else:
            fill_color = "#F2F3F4"
            border_color = "#7F8C8D"

        dot.node(
            name=node_id(node),
            label=node,
            fillcolor=fill_color,
            color=border_color
        )

    # --------------------------------------------------
    # Edges
    # --------------------------------------------------

    # Parallel edges are grouped only in the visualization.
    # They remain distinct in the underlying attack graph.
    grouped_edges = {}

    for source, destination, attributes in subgraph.edges(
        data=True
    ):
        pair = (source, destination)

        if pair not in grouped_edges:
            grouped_edges[pair] = set()

        grouped_edges[pair].add(
            attributes.get("action", "transition")
        )

    for (source, destination), actions in sorted(
        grouped_edges.items()
    ):
        highlighted = (
            source, destination
        ) in highlighted_edges

        label = ", ".join(sorted(actions))

        dot.edge(
            tail_name=node_id(source),
            head_name=node_id(destination),
            label=label,
            color=(
                "#C0392B"
                if highlighted
                else "#AAB7B8"
            ),
            fontcolor=(
                "#922B21"
                if highlighted
                else "#566573"
            ),
            penwidth=(
                "3"
                if highlighted
                else "1"
            )
        )

    # --------------------------------------------------
    # Save visualization
    # --------------------------------------------------

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    dot.render(
        filename=OUTPUT.stem,
        directory=OUTPUT.parent,
        cleanup=True
    )

    print("Attack graph visualization generated.")
    print(f"Visible states: {len(visible)}")
    print(f"Visible transitions: {subgraph.number_of_edges()}")
    print(f"Highlighted paths: {len(selected_paths)}")
    print(f"Saved to: {OUTPUT}")

    print("\nHIGHLIGHTED ATTACK PATHS")

    if not selected_paths:
        print("No attacker goal is reachable.")

    for index, path in enumerate(
        selected_paths,
        start=1
    ):
        print(
            f"{index}. "
            + " -> ".join(path)
        )


if __name__ == "__main__":
    main()
