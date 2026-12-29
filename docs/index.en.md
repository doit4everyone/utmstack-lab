---
title: "UTMStack Lab: overview in English | DoIt4Everyone"
description: "English overview of the UTMStack Lab documentation: a UTMStack v11 Community Edition SOC lab for Swiss SMEs, with OPNsense, Suricata, CrowdSec and automated response."
lang: en
---
<style>
  header, footer { display: none !important; }
  .wrapper {
    max-width: 900px !important;
    margin: 0 auto !important;
    float: none !important;
    position: relative !important;
    padding: 40px 20px !important;
    font-family: "Helvetica Neue", Helvetica, Arial, sans-serif !important;
    font-size: 1.1em !important;
  }
  section {
    width: 100% !important;
    float: none !important;
    margin: 0 !important;
  }
  h1, h2 { text-align: center; }
  table { width: 100%; display: table; margin: 20px 0; }
</style>

# UTMStack Lab 🛡️

A documented SOC lab built on **UTMStack v11.4.11 Community Edition**, with OPNsense, Suricata, CrowdSec, automated response (SOAR), Windows and Microsoft 365 log sources, and a local LLM pipeline.

> ⚠️ **The chapters are written in French.** This page is an overview; a full English version is not available yet. Scripts, rules and configuration files are in the [GitHub repository](https://github.com/doit4everyone/utmstack-lab).

> 🇫🇷 [Page d'accueil en français](../)

| Chapter (in French) | Topic |
|---|---|
| [00](00-public.md) | Who this lab is for |
| [01](01-installation.md) | Installation and architecture, manual updates |
| [02](02-suricata.md) | Suricata integration (OPNsense → UTMStack) |
| [03](03-crowdsec.md) | CrowdSec integration |
| [04](04-dashboards.md) | Dashboards |
| [05](05-soar.md) | SOAR: automatic bans through CrowdSec |
| [06](06-soc-ai.md) | Built-in SOC AI module |
| [07](07-custom-rules.md) | Advanced Suricata rules, nightly restart and watchdog |
| [08](08-ntlm-audit.md) | NTLM audit and Kerberos migration |
| [09](09-pipeline-llm.md) | SOC pipeline with a local LLM (Ollama and n8n) |
| [10](10-integrations-agents.md) | Agents and log sources |
| [10](10-sysmon.md) | Sysmon deployment |
| [11](11-correlations-yaml.md) | YAML correlation rules (56 rules, 39 MITRE ATT&CK techniques) |
| [12](12-scanners-internet.md) | Internet scanners: coverage and local rules |
| [13](13-pme-petit-budget.md) | What a small business on a tight budget can learn from this lab |
| [14](14-qfeeds.md) | Q-Feeds: detecting an internal host that contacts a known malicious IP |

## Lab environment

| Component | Details |
|---|---|
| SIEM | UTMStack v11.4.11 Community Edition, Ubuntu 24.04 |
| Host | HP Elite Tower 800 G9, i7-14700, 64 GB RAM, VMware Workstation |
| Firewall / IDS | OPNsense 26.7.11, Suricata 8.0.9 |
| Active Directory | Windows Server 2025, two sites |

---

ℹ️ *Writing assisted by AI, with final human validation.*
