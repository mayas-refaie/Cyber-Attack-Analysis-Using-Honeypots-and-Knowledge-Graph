import json
import sys
import networkx as nx
import matplotlib.pyplot as plt

def build_and_draw(file_path):
    G = nx.Graph()
    print("Reading logs...")

    with open(file_path, 'r') as f:
        for line in f:
            try:
                event = json.loads(line)
            except:
                continue

            eventid = event.get("eventid")
            src_ip = event.get("src_ip")

            if not src_ip:
                continue

            attacker_node = f"Attacker\n{src_ip}"
            G.add_node(attacker_node, color='red', node_type='attacker')

            if eventid == "cowrie.command.input":
                cmd = event.get("input", "")
                if cmd:
                    cmd_node = f"Cmd: {cmd}"
                    G.add_node(cmd_node, color='blue', node_type='command')
                    G.add_edge(attacker_node, cmd_node)
                    
                    
                    mitre_map = {
                        "whoami": "T1033 (System Owner Discovery)",
                        "ip a": "T1016 (Network Config Discovery)",
                        "ifconfig": "T1016 (Network Config Discovery)",
                        "nmap -sV localhost": "T1046 (Network Service Discovery)",
                        "cat /etc/passwd": "T1003 (Credential Dumping)"
                    }
                    if cmd in mitre_map:
                        technique = mitre_map[cmd]
                        G.add_node(technique, color='orange', node_type='technique')
                        G.add_edge(cmd_node, technique)
                    

            elif eventid == "cowrie.login.success":
                user = event.get("username", "")
                pwd = event.get("password", "")
                cred_node = f"Cred: {user}/{pwd}"
                G.add_node(cred_node, color='green', node_type='credential')
                G.add_edge(attacker_node, cred_node)

    if len(G.nodes) == 0:
        print("No events found to draw. Check your log file.")
        return

    print(f"Graph built with {len(G.nodes)} nodes. Drawing...")
    
    
    plt.figure(figsize=(12, 12))
    pos = nx.spring_layout(G, k=0.5, iterations=50)
    
    colors = [G.nodes[n].get('color', 'gray') for n in G.nodes]
    nx.draw(G, pos, with_labels=True, node_color=colors, node_size=2000, font_size=12)
    
    plt.title("Cowrie Honeypot Knowledge Graph")
    plt.savefig("knowledge_graph.png", format="PNG", dpi=300, bbox_inches="tight")
    print("✅ Done! Open 'knowledge_graph.png' to see your Knowledge Graph.")

if __name__ == "__main__":
    build_and_draw(sys.argv[1])
