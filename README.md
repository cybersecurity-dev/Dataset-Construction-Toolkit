<div align="center">
    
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
- [My Awesome Lists](#my-other-awesome-lists)
- [Contributing](#contributing)
- [Contributors](#contributors)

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


##

### My Other Awesome Lists
You can access the my awesome lists [here](https://cyberthreatdefence.com/my_awesome_lists)

### Contributing

[Contributions of any kind welcome, just follow the guidelines](contributing.md)!

### Contributors

[Thanks goes to these contributors](https://github.com/cybersecurity-dev/Dataset-Construction-Toolkit/graphs/contributors)!

[🔼 Back to top](#dataset-construction-toolkit)
