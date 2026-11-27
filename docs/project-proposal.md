# scanX — Project Proposal

**Course Project Submission**  
**Submitted by:** Sourav Adhikary ([Your-ID-Here]) and team  
**Date:** November 2026

---

## 1. Project Title

**scanX** — Authorized Attack-Surface Reconnaissance with AI Analysis

---

## 2. Problem Statement

Security researchers and bug bounty hunters often spend significant time performing repetitive and time-consuming tasks during black-box penetration testing. These tasks include subdomain enumeration, JavaScript file analysis, and the identification of hidden paths, endpoints, and parameters. Researchers often need to use multiple tools to perform these activities, resulting in increased manual effort and reduced efficiency. Therefore, there is a need for an integrated reconnaissance tool that automates repetitive processes and helps researchers conduct security assessments more efficiently.

---

## 3. Objectives

| Objective | Description |
|-----------|-------------|
| **Web-based scan initiation** | Provide a dashboard with domain input, validation, and scan start action. |
| **Background execution** | Run the Bash scanner in a separate worker process; never block Django HTTP requests. |
| **Live monitoring** | Stream scanner output in real time; track scan status (pending, running, completed, failed). |
| **Result access** | Display scan history, filter results (status, technology, IP, CNAME), and download output files individually or as a ZIP. |
| **AI-powered analysis** | Generate attack-vector reports using built-in AI (NVIDIA Nemotron, Claude, or OpenAI) or external agents via MCP/REST API. |
| **Authorization & scope** | Require explicit authorization confirmation; enforce per-organization scope include/exclude rules before active testing. |
| **Security findings triage** | Detect CVEs, email/TLS issues, subdomain takeover, open ports, and JS secrets; allow triage status and retesting. |
| **Portability** | Provide install and start scripts; use project-relative paths and environment-variable configuration. |

---

## 4. Methodology

To achieve our objectives, the proposed tool will take the target's root domain as input from the researcher. It will then use OSINT (Open-Source Intelligence) techniques to discover subdomains by querying multiple search engines and public information sources, such as Certificate Transparency (CT) logs, search engines, and passive DNS datasets. This approach allows the tool to discover hostnames without directly querying the target's DNS infrastructure.

After gathering the subdomains, the tool will send ping requests to each domain to identify which domains are live. It will also determine the HTTP status codes returned by each domain and capture screenshots of their homepages, allowing researchers to gain an overview of the applications without manually visiting each one. Next, the tool will crawl JavaScript files and analyze them to identify web technologies, potential hidden parameters and paths. Finally, it will use an AI model to analyze the collected results and generate hypotheses about potential attack vectors. This will also help researchers reduce the time and effort required for attack vector mapping.

---

## 5. System Architecture / Flowchart

```mermaid
flowchart TD
    %% User Layer
    U["User / Researcher"]:::user

    %% Input
    U -->|Root domain| INPUT[Domain Input]:::input

    %% OSINT / Subdomain Discovery
    INPUT --> OSINT[OSINT Subdomain Discovery]:::osint
    OSINT -->|CT logs, search engines, passive DNS| SUB[Subdomains]:::data

    %% Live Host Detection
    SUB --> PING[Ping / HTTP Status Check]:::check
    PING --> LIVE[Live Hosts]:::data
    PING --> SCREEN[Homepage Screenshots]:::screenshot

    %% JS Analysis
    LIVE --> CRAWL[JavaScript Crawl & Analysis]:::js
    CRAWL --> TECH[Web Technologies / Hidden Paths / Parameters]:::data

    %% AI Attack-Vector Hypothesis
    TECH --> AI[AI Model Analysis]:::ai
    AI --> HYP[Attack-Vector Hypotheses]:::output

    %% Styling
    classDef user fill:#101113,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef input fill:#181a1d,stroke:#35b779,stroke-width:2px,color:#fff;
    classDef osint fill:#181a1d,stroke:#e6a23c,stroke-width:2px,color:#fff;
    classDef data fill:#181a1d,stroke:#9ba1a9,stroke-width:2px,color:#fff;
    classDef check fill:#181a1d,stroke:#35b779,stroke-width:2px,color:#fff;
    classDef screenshot fill:#181a1d,stroke:#e6a23c,stroke-width:2px,color:#fff;
    classDef js fill:#181a1d,stroke:#9ba1a9,stroke-width:2px,color:#fff;
    classDef ai fill:#181a1d,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef output fill:#181a1d,stroke:#e35d6a,stroke-width:2px,color:#fff;

    linkStyle default stroke:#2b2e33,stroke-width:1px;
```

---

## 6. Team Members & Contributions

| Name | Student ID | Role | Contribution |
|------|------------|------|--------------|
| Sourav Adhikary | [Your-ID-Here] | Team Lead / Backend | Django views, services, worker, MCP/REST API, architecture |
| [Team Member 2] | [Your-ID-Here] | Frontend / UI | Templates, CSS, JavaScript, live log streaming, theme toggle |
| [Team Member 3] | [Your-ID-Here] | Testing / Documentation | Test suite, README, proposal document, deployment guides |
| [Team Member 4] | [Your-ID-Here] | DevOps / Deployment | Install/start scripts, systemd services, CI/CD, environment config |

> All team members are collaborators on the GitHub repository. Individual contributions are verifiable through the Git commit history.

---

## 7. Expected Outcomes

- A fully functional, deployable Django web application for authorized reconnaissance.
- Background scan execution with live logging and status tracking.
- AI-generated attack-vector reports with MITRE ATT&CK mapping.
- MCP and REST API for integrating external AI agents.
- Security findings triage with retest capability.
- Comprehensive documentation (README, proposal, deployment guide).
- Public GitHub repository with complete commit history reflecting team contributions.

---

## 8. Conclusion

The proposed Advanced Reconnaissance Tool for Black-Box Penetration Testing aims to simplify and streamline the reconnaissance process for security researchers and bug bounty hunters. By integrating subdomain enumeration to AI-based attack-vector hypothesis generation into a single workflow, the tool will help reduce repetitive manual tasks and improve reconnaissance efficiency. The AI-generated hypothesis will serve as suggestions for further investigation, with researchers responsible for validating the findings.