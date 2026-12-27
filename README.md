<div align="center">

```mermaid
flowchart TD
    A["Types of Datasets"]

    A --> B["By Structure"]
    A --> C["By Data Modality"]
    A --> D["By Temporal Organization"]
    A --> E["By Label Availability"]

    B --> B1["Structured"]
    B --> B2["Semi-Structured"]
    B --> B3["Unstructured"]

    B1 --> B11["Tabular Data"]
    B1 --> B12["Relational Data"]

    B2 --> B21["JSON"]
    B2 --> B22["XML"]
    B2 --> B23["Log Records"]

    B3 --> B31["Documents"]
    B3 --> B32["Images"]
    B3 --> B33["Audio / Video"]

    C --> C1["Tabular"]
    C --> C2["Text"]
    C --> C3["Image"]
    C --> C4["Audio"]
    C --> C5["Video"]
    C --> C6["Graph"]
    C --> C7["Multimodal"]

    C1 --> C11["CSV / Parquet"]
    C2 --> C21["Documents / Logs"]
    C3 --> C31["Image Collections"]
    C4 --> C41["Speech / Sound"]
    C5 --> C51["Video Clips"]
    C6 --> C61["Nodes and Edges"]
    C7 --> C71["Text + Image + Audio"]

    D --> D1["Static / Snapshot"]
    D --> D2["Time-Series"]
    D --> D3["Sequential"]
    D --> D4["Streaming"]

    D1 --> D11["Fixed Observations"]
    D2 --> D21["Timestamped Measurements"]
    D3 --> D31["Ordered Events"]
    D4 --> D41["Continuous Data Arrival"]

    E --> E1["Labeled"]
    E --> E2["Unlabeled"]
    E --> E3["Partially Labeled"]
    E --> E4["Weakly Labeled"]

    E1 --> E11["Supervised Learning"]
    E2 --> E21["Unsupervised Learning"]
    E3 --> E31["Semi-Supervised Learning"]
    E4 --> E41["Noisy / Heuristic Labels"]

    classDef root fill:#263238,color:#fff,stroke:#455A64,stroke-width:3px
    classDef category fill:#1565C0,color:#fff,stroke:#0D47A1,stroke-width:2px
    classDef subtype fill:#E3F2FD,color:#0D47A1,stroke:#1976D2,stroke-width:2px
    classDef example fill:#E8F5E9,color:#1B5E20,stroke:#43A047,stroke-width:1px

    class A root
    class B,C,D,E category
    class B1,B2,B3,C1,C2,C3,C4,C5,C6,C7,D1,D2,D3,D4,E1,E2,E3,E4 subtype
    class B11,B12,B21,B22,B23,B31,B32,B33,C11,C21,C31,C41,C51,C61,C71,D11,D21,D31,D41,E11,E21,E31,E41 example
```

# **`Dataset Construction`** Toolkit
</div>

[![YouTube](https://img.shields.io/badge/YouTube-%23FF0000.svg?style=for-the-badge&logo=YouTube&logoColor=white)]()
[![Reddit](https://img.shields.io/badge/Reddit-FF4500?style=for-the-badge&logo=reddit&logoColor=white)]()

<p align="center">
    <a href="https://github.com/cybersecurity-dev/"><img height="25" src="https://github.com/cybersecurity-dev/cybersecurity-dev/blob/main/assets/github.svg" alt="GitHub"></a>
    &nbsp;
    <a href="https://www.youtube.com/@CyberThreatDefence"><img height="25" src="https://github.com/cybersecurity-dev/cybersecurity-dev/blob/main/assets/youtube.svg" alt="YouTube"></a>
    &nbsp;
    <a href="https://cyberthreatdefence.com/my_awesome_lists"><img height="20" src="https://github.com/cybersecurity-dev/cybersecurity-dev/blob/main/assets/blog.svg" alt="My Awesome Lists"></a>
    <img src="https://github.com/cybersecurity-dev/cybersecurity-dev/blob/main/assets/bar.gif">
</p></div>


## 📖 Contents
- [My Awesome Lists](#my-awesome-lists)
- [Contributing](#contributing)
- [Contributors](#contributors)

## Types of Datasets

```mermaid
flowchart TD
    A["Cybersecurity Datasets"]

    A --> B["Tabular"]
    A --> C["Time-Series"]
    A --> D["Graph"]
    A --> E["Sequential"]
    A --> F["Raw / Binary"]
    A --> G["Text / Logs"]
    A --> H["Multimodal"]

    B --> B1["Network Flow Features"]
    B --> B2["Static Malware Features"]
    B --> B3["System Metrics"]

    C --> C1["Traffic Volume Over Time"]
    C --> C2["CPU / Memory Usage"]
    C --> C3["Temporal Behavior Features"]

    D --> D1["Host Communication Graph"]
    D --> D2["Call Graph"]
    D --> D3["Control Flow Graph"]
    D --> D4["Program Dependence Graph"]

    E --> E1["API Call Sequence"]
    E --> E2["System Call Sequence"]
    E --> E3["Packet Sequence"]

    F --> F1["PCAP Files"]
    F --> F2["Executable Files"]
    F --> F3["Memory Dumps"]

    G --> G1["System Logs"]
    G --> G2["Application Logs"]
    G --> G3["Security Event Logs"]

    H --> H1["Network + Host Data"]
    H --> H2["Static + Dynamic Malware Features"]
    H --> H3["Graph + Time-Series"]

    classDef root fill:#263238,color:#fff,stroke:#455A64,stroke-width:3px
    classDef category fill:#1565C0,color:#fff,stroke:#0D47A1,stroke-width:2px
    classDef example fill:#E8F5E9,color:#1B5E20,stroke:#43A047,stroke-width:1px

    class A root
    class B,C,D,E,F,G,H category
    class B1,B2,B3,C1,C2,C3,D1,D2,D3,D4,E1,E2,E3,F1,F2,F3,G1,G2,G3,H1,H2,H3 example
```

## Types of Tabular Data

```mermaid
flowchart TD
    A["Types of Tabular Data"]

    A --> B["Numerical"]
    A --> C["Categorical"]
    A --> D["Boolean"]
    A --> E["Temporal"]
    A --> F["Text"]

    B --> B1["Discrete"]
    B --> B2["Continuous"]

    B1 --> B3["Packet Count<br/>Connection Count"]
    B2 --> B4["Flow Duration<br/>Packet Interarrival Time"]

    C --> C1["Nominal"]
    C --> C2["Ordinal"]

    C1 --> C3["Protocol: TCP, UDP, ICMP<br/>Application Type"]
    C2 --> C4["Risk Level: Low, Medium, High<br/>Severity Level"]

    D --> D1["Binary Values"]
    D1 --> D2["True / False<br/>0 / 1"]
    D2 --> D3["Is Encrypted?<br/>Is Malicious?"]

    E --> E1["Timestamp"]
    E --> E2["Date"]
    E --> E3["Duration"]

    E1 --> E4["Connection Start Time"]
    E2 --> E5["Capture Date"]
    E3 --> E6["Session Duration"]

    F --> F1["Structured Text"]
    F --> F2["Unstructured Text"]

    F1 --> F3["IP Address<br/>Domain Name<br/>URL"]
    F2 --> F4["Log Message<br/>User-Agent String"]

    classDef root fill:#263238,color:#fff,stroke:#455A64,stroke-width:3px
    classDef category fill:#1565C0,color:#fff,stroke:#0D47A1,stroke-width:2px
    classDef subtype fill:#E3F2FD,color:#0D47A1,stroke:#1976D2,stroke-width:2px
    classDef example fill:#E8F5E9,color:#1B5E20,stroke:#43A047,stroke-width:1px

    class A root
    class B,C,D,E,F category
    class B1,B2,C1,C2,D1,D2,E1,E2,E3,F1,F2 subtype
    class B3,B4,C3,C4,D3,E4,E5,E6,F3,F4 example
```


## Types of Graph Data

```mermaid
flowchart TD
    A["Types of<br/>Graph Data"]

    A --> B["By Edge<br/>Direction"]
    A --> C["By Edge<br/>Weight"]
    A --> D["By Node<br/>and<br/>Edge Types"]
    A --> E["By Temporal<br/>Behavior"]
    A --> F["By Graph<br/>Structure"]
    A --> G["By Attribute<br/>Information"]

    B --> B1["Directed<br/>Graph"]
    B --> B2["Undirected<br/>Graph"]
    B1 --> B3["One-way<br/>Relationships"]
    B2 --> B4["Bidirectional<br/>Relationships"]

    C --> C1["Weighted<br/>Graph"]
    C --> C2["Unweighted<br/>Graph"]
    C1 --> C3["Edges Have<br/>Numerical Weights"]
    C2 --> C4["Edges<br/>Represent<br/>Connections"]

    D --> D1["Homogeneous<br/>Graph"]
    D --> D2["Heterogeneous<br/>Graph"]
    D --> D3["Bipartite<br/>Graph"]
    D1 --> D4["Single Node<br/>and<br/>Edge Type"]
    D2 --> D5["Multiple<br/>Node or<br/>Edge Types"]
    D3 --> D6["Two Disjoint Node Sets"]

    E --> E1["Static<br/>Graph"]
    E --> E2["Dynamic<br/>/<br/>Temporal Graph"]
    E2 --> E3["Snapshot-Based"]
    E2 --> E4["Event-Based"]

    F --> F1["Simple<br/>Graph"]
    F --> F2["Multigraph"]
    F --> F3["Hypergraph"]
    F --> F4["Tree"]
    F1 --> F5["No Parallel<br/>Edges or Self-Loops"]
    F2 --> F6["Multiple Edges<br/>Between Nodes"]
    F3 --> F7["Hyperedges<br/>Connect<br/>Multiple Nodes"]
    F4 --> F8["Connected<br/>and<br/>Acyclic"]

    G --> G1["Attributed<br/>Graph"]
    G --> G2["Unattributed<br/>Graph"]
    G1 --> G3["Node<br/>and<br/>Edge<br/>Features"]
    G2 --> G4["Connectivity<br/>Information<br/>Only"]

    classDef root fill:#263238,color:#fff,stroke:#455A64,stroke-width:3px
    classDef category fill:#1565C0,color:#fff,stroke:#0D47A1,stroke-width:2px
    classDef subtype fill:#E3F2FD,color:#0D47A1,stroke:#1976D2,stroke-width:2px
    classDef example fill:#E8F5E9,color:#1B5E20,stroke:#43A047,stroke-width:1px

    class A root
    class B,C,D,E,F,G category
    class B1,B2,C1,C2,D1,D2,D3,E1,E2,F1,F2,F3,F4,G1,G2 subtype
    class B3,B4,C3,C4,D4,D5,D6,E3,E4,F5,F6,F7,F8,G3,G4 example
```

##

### My Awesome Lists
You can access the my awesome lists [here](https://cyberthreatdefence.com/my_awesome_lists)

### Contributing

[Contributions of any kind welcome, just follow the guidelines](contributing.md)!

### Contributors

[Thanks goes to these contributors](https://github.com/cybersecurity-dev/Dataset-Construction-Toolkit/graphs/contributors)!

[🔼 Back to top](#dataset-construction-toolkit)
