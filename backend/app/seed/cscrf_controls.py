"""Seed data for SEBI CSCRF (Cyber Security and Cyber Resilience Framework).

Based on SEBI Circular SEBI/HO/ITD-1/ITD_CSC_EXT/P/CIR/2024/113 dated August 20, 2024
and the Consolidated CSCRF v1.0 (Annexure-1).

Controls are structured using the official NIST-aligned taxonomy:
  - Function: Identify, Protect, Detect, Respond, Recover
  - Category: ID.AM, ID.GV, PR.AC, etc. (18 categories)
  - Each control maps to a specific Standard from the framework.
"""

import logging

from sqlalchemy.orm import Session

from app.models.framework import Control, Framework

logger = logging.getLogger(__name__)

CIRCULAR_REF = "SEBI/HO/ITD-1/ITD_CSC_EXT/P/CIR/2024/113"
FRAMEWORK_VERSION = "2024-v2"  # bumped from "2024" to trigger re-seed

# Applicability tiers
ALL_RES = ["MII", "Qualified RE", "Mid-size RE", "Small-size RE", "Self-certification RE"]
SPECIFIED_AND_MII = ["MII", "Qualified RE"]
MII_ONLY = ["MII"]

CONTROLS: list[dict] = [
    # ═══════════════════════════════════════════════════════════════════
    # 1. IDENTIFY
    # ═══════════════════════════════════════════════════════════════════

    # ── ID.AM: Asset Management (Section D.1.1) ─────────────────────
    {
        "control_id": "ID.AM-01",
        "category": "ID.AM",
        "domain": "Identify",
        "title": "Asset Inventory",
        "description": (
            "Maintain an up-to-date inventory covering all hardware, software, "
            "cloud assets, API endpoints and information assets. Changes shall "
            "be reflected within 24 hours."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syscollector"],
        "applicability": ALL_RES,
        "section_ref": "D.1.1.2.a",
    },
    {
        "control_id": "ID.AM-02",
        "category": "ID.AM",
        "domain": "Identify",
        "title": "Vulnerability Identification",
        "description": (
            "Identification of vulnerabilities, cyber threats with their "
            "likelihood shall be identified."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["vulnerability-detector"],
        "applicability": ALL_RES,
        "section_ref": "D.1.1.2.b",
    },
    {
        "control_id": "ID.AM-03",
        "category": "ID.AM",
        "domain": "Identify",
        "title": "Critical Systems Approval",
        "description": (
            "Board / Partner / Proprietor shall approve the list of critical systems."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.1.2.c",
    },
    {
        "control_id": "ID.AM-04",
        "category": "ID.AM",
        "domain": "Identify",
        "title": "Third-Party Security Standards",
        "description": (
            "Third-party service providers and outsourcing staff shall follow "
            "similar standards of information security."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.1.2.d",
    },
    {
        "control_id": "ID.AM-05",
        "category": "ID.AM",
        "domain": "Identify",
        "title": "Software Inventory & Unauthorized Software Detection",
        "description": (
            "Maintain inventory of authorized software and detect unauthorized "
            "software installations on endpoints."
        ),
        "severity": "medium",
        "automated": True,
        "wazuh_rule_groups": ["syscollector", "vulnerability-detector"],
        "applicability": ALL_RES,
        "section_ref": "D.1.1.3.a.ii",
    },
    {
        "control_id": "ID.AM-06",
        "category": "ID.AM",
        "domain": "Identify",
        "title": "Network Architecture Documentation",
        "description": (
            "Prepare and maintain an up-to-date network architecture diagram "
            "at the organisational level including wired/wireless networks."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.1.3.a.v",
    },

    # ── ID.GV: Governance (Section D.1.2) ───────────────────────────
    {
        "control_id": "ID.GV-01",
        "category": "ID.GV",
        "domain": "Identify",
        "title": "Cybersecurity Policy",
        "description": (
            "A comprehensive cybersecurity and cyber resilience policy shall be "
            "documented and implemented with approval from Board / Partners / "
            "Proprietors."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.2.2.a",
    },
    {
        "control_id": "ID.GV-02",
        "category": "ID.GV",
        "domain": "Identify",
        "title": "Asset Ownership & Command Chain",
        "description": (
            "Clear definition of ownership, custodian of every asset and a "
            "proper approval command chain process shall be established."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.2.2.b",
    },
    {
        "control_id": "ID.GV-03",
        "category": "ID.GV",
        "domain": "Identify",
        "title": "Periodic Policy Review",
        "description": (
            "The cybersecurity and cyber resilience policy shall be reviewed periodically."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.2.2.c",
    },
    {
        "control_id": "ID.GV-04",
        "category": "ID.GV",
        "domain": "Identify",
        "title": "Cyber Capability Index (CCI)",
        "description": (
            "MIIs shall self-assess their cyber resilience using CCI on a periodic basis."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": SPECIFIED_AND_MII,
        "section_ref": "D.1.2.2.d",
    },
    {
        "control_id": "ID.GV-05",
        "category": "ID.GV",
        "domain": "Identify",
        "title": "Designated Officer (CISO)",
        "description": (
            "REs shall designate a senior official or management personnel as "
            "Designated Officer to assess, identify, and reduce cybersecurity risks."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.2.3.a.iv",
    },
    {
        "control_id": "ID.GV-06",
        "category": "ID.GV",
        "domain": "Identify",
        "title": "Technology Committee",
        "description": (
            "Board shall constitute an internal Technology Committee to periodically "
            "review cybersecurity policy implementation."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.2.3.a.ix",
    },

    # ── ID.RARM: Risk Assessment & Risk Management (Section D.1.3) ──
    {
        "control_id": "ID.RARM-01",
        "category": "ID.RARM",
        "domain": "Identify",
        "title": "IT Risk Assessment",
        "description": (
            "Risk factor shall be assessed and managed for all IT assets of the "
            "organization. Risk assessment shall be done on a half-yearly basis."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["vulnerability-detector"],
        "applicability": ALL_RES,
        "section_ref": "D.1.3.2.a",
    },
    {
        "control_id": "ID.RARM-02",
        "category": "ID.RARM",
        "domain": "Identify",
        "title": "Scenario-Based Testing",
        "description": (
            "Different scenarios and their respective responses shall be documented "
            "and tested periodically to check the risk management plan."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.3.2.b",
    },
    {
        "control_id": "ID.RARM-03",
        "category": "ID.RARM",
        "domain": "Identify",
        "title": "Security Metrics (MTTD, MTTR, MTTC)",
        "description": (
            "REs shall use metrics like MTTD, MTTR, MTTC, number of incidents "
            "detected/resolved, false positives, phishing test success rate, "
            "EOL software count, and patching cadence."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syslog", "vulnerability-detector"],
        "applicability": ALL_RES,
        "section_ref": "D.1.3.3.a.i.3",
    },
    {
        "control_id": "ID.RARM-04",
        "category": "ID.RARM",
        "domain": "Identify",
        "title": "Cyber Threat Intelligence (CTI)",
        "description": (
            "REs shall harness CTI provided by CISO forum or CERT-In to transform "
            "security decision-making when addressing attacks by threat actors."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.3.3.a.iv",
    },

    # ── ID.SC: Supply Chain Risk Management (Section D.1.4) ─────────
    {
        "control_id": "ID.SC-01",
        "category": "ID.SC",
        "domain": "Identify",
        "title": "Concentration Risk Assessment",
        "description": (
            "Concentration risk on outsourced agencies shall be assessed and "
            "reviewed. REs shall prescribe specific cybersecurity controls for "
            "third-party service providers."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.4.2.a",
    },
    {
        "control_id": "ID.SC-02",
        "category": "ID.SC",
        "domain": "Identify",
        "title": "Software Bill of Materials (SBOM)",
        "description": (
            "REs shall obtain SBOMs for any new products, including license info, "
            "all primary and transitive dependencies, cryptographic hash, "
            "frequency of updates and known unknowns."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.1.4.3.a.ii",
    },

    # ═══════════════════════════════════════════════════════════════════
    # 2. PROTECT
    # ═══════════════════════════════════════════════════════════════════

    # ── PR.AC: Identity Management, Auth & Access Control (D.2.1) ───
    {
        "control_id": "PR.AC-01",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Least Privilege & Zero Trust",
        "description": (
            "While giving access to both on-premise and cloud resources, "
            "'Principle of Least Privilege' and 'Zero Trust Model' shall be followed. "
            "PIM solutions shall be mandated for keeping track of privileged access."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["authentication_success", "authentication_failed", "pam"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.2.a",
    },
    {
        "control_id": "PR.AC-02",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Multi-Factor Authentication",
        "description": (
            "Critical systems shall have MFA implemented for all users."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["authentication_success", "authentication_failed"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.2.b",
    },
    {
        "control_id": "PR.AC-03",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Access Rights Review",
        "description": (
            "Access rights shall be reviewed on a periodic basis."
        ),
        "severity": "medium",
        "automated": True,
        "wazuh_rule_groups": ["authentication_success"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.2.c",
    },
    {
        "control_id": "PR.AC-04",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "User Log Retention (2 Years)",
        "description": (
            "User logs shall be uniquely identified and stored for at least 2 years."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syslog"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.2.d",
    },
    {
        "control_id": "PR.AC-05",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Password Policy",
        "description": (
            "A comprehensive password policy shall be documented and implemented "
            "including complexity, rotation, history, and account lockout."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["authentication_failed", "sca"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.2.e",
    },
    {
        "control_id": "PR.AC-06",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Physical Access Monitoring",
        "description": (
            "Physical access to critical systems shall be monitored and recorded daily."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.1.2.f",
    },
    {
        "control_id": "PR.AC-07",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "API Authentication & Authorization",
        "description": (
            "Strong authentication and authorization mechanisms shall be enforced "
            "for API security."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["web", "attack"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.2.h",
    },
    {
        "control_id": "PR.AC-08",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Log Management (Centralized Collection)",
        "description": (
            "Collect System logs, Application logs, Network logs, Security logs, "
            "and PowerShell logs. Monitor all logs for unusual patterns."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syslog", "eventchannel"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.3.a.ii",
    },
    {
        "control_id": "PR.AC-09",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Network Segmentation",
        "description": (
            "REs shall apply appropriate network segmentation techniques to "
            "restrict access to sensitive information, hosts and services."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["firewall"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.3.a.v.1",
    },
    {
        "control_id": "PR.AC-10",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "WAF / IDS / Proxy Deployment",
        "description": (
            "Install network security devices such as WAF, proxy servers, IDS to "
            "protect IT infrastructure exposed to the internet."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["ids", "suricata", "web"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.3.a.v.2",
    },
    {
        "control_id": "PR.AC-11",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Anti-Malware & Anti-Virus",
        "description": (
            "Deploy adequate controls to address virus / malware / ransomware "
            "attacks. Anti-virus definition files shall be updated regularly."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["rootcheck"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.3.a.v.3",
    },
    {
        "control_id": "PR.AC-12",
        "category": "PR.AC",
        "domain": "Protect",
        "title": "Security Baseline Standards",
        "description": (
            "Establish baseline standards for consistent application of security "
            "configurations to operating systems, databases, network devices."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["sca"],
        "applicability": ALL_RES,
        "section_ref": "D.2.1.3.a.v.4",
    },

    # ── PR.AT: Awareness and Training (Section D.2.2) ───────────────
    {
        "control_id": "PR.AT-01",
        "category": "PR.AT",
        "domain": "Protect",
        "title": "Cybersecurity Awareness Program",
        "description": (
            "A program for building cybersecurity and system hygiene awareness "
            "of staff shall be established. Mandatory training on a periodic basis."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.2.2.a",
    },
    {
        "control_id": "PR.AT-02",
        "category": "PR.AT",
        "domain": "Protect",
        "title": "Senior Management Security Training",
        "description": (
            "A program on cybersecurity and system hygiene shall be made "
            "for senior management."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.2.2.b",
    },

    # ── PR.DS: Data Security (Section D.2.3) ────────────────────────
    {
        "control_id": "PR.DS-01",
        "category": "PR.DS",
        "domain": "Protect",
        "title": "Encryption at Rest and in Transit",
        "description": (
            "Strong data protection measures with industry standard encryption "
            "algorithms (FDE + FBE, RSA, AES). TLS 1.2+ for data in transit."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["sca"],
        "applicability": ALL_RES,
        "section_ref": "D.2.3.2.a",
    },
    {
        "control_id": "PR.DS-02",
        "category": "PR.DS",
        "domain": "Protect",
        "title": "Backup & Recovery Plan",
        "description": (
            "Backup and recovery plan of data shall be documented to ensure "
            "that there is no data loss."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.3.2.b",
    },
    {
        "control_id": "PR.DS-03",
        "category": "PR.DS",
        "domain": "Protect",
        "title": "Data Loss Prevention (DLP)",
        "description": (
            "Appropriate tools shall be put in place to prevent any data leakage. "
            "Deploy DLP solutions/processes."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syscheck"],
        "applicability": ALL_RES,
        "section_ref": "D.2.3.2.c",
    },
    {
        "control_id": "PR.DS-04",
        "category": "PR.DS",
        "domain": "Protect",
        "title": "Data Disposal & Retention Policy",
        "description": (
            "REs shall formulate a data-disposal and data-retention policy. "
            "Critical data on devices shall be removed using crypto shredding / "
            "wiping / cleaning / overwrite / degauss methods."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.1.3.a.vi",
    },

    # ── PR.IP: Information Protection Processes (Section D.2.4) ─────
    {
        "control_id": "PR.IP-01",
        "category": "PR.IP",
        "domain": "Protect",
        "title": "Secure Software Development Life Cycle (SSDLC)",
        "description": (
            "Separate DEV, SIT, UAT, and QA environments. OWASP and top 25 "
            "software security vulnerabilities shall be addressed."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.4.3.a.i",
    },
    {
        "control_id": "PR.IP-02",
        "category": "PR.IP",
        "domain": "Protect",
        "title": "Anti-Phishing Measures",
        "description": (
            "Proactively monitor cyberspace for phishing websites. Establish "
            "security awareness campaigns to prevent clicking on malicious links."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.4.3.a.ii",
    },
    {
        "control_id": "PR.IP-03",
        "category": "PR.IP",
        "domain": "Protect",
        "title": "Cloud Security",
        "description": (
            "Check public accessibility of all cloud instances. Ensure no "
            "server/bucket is leaking data due to inappropriate configurations. "
            "Proper security of cloud access tokens."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["sca"],
        "applicability": ALL_RES,
        "section_ref": "D.2.4.3.a.iii",
    },
    {
        "control_id": "PR.IP-04",
        "category": "PR.IP",
        "domain": "Protect",
        "title": "Recovery Time & Point Objectives (RTO/RPO)",
        "description": (
            "RTO shall be 2 hours (as per IOSCO). RPO shall be 15 minutes. "
            "Recovery plan shall be scenario-based per Annexure-D."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.4.2.d",
    },
    {
        "control_id": "PR.IP-05",
        "category": "PR.IP",
        "domain": "Protect",
        "title": "Periodic Audit (CERT-In Empanelled)",
        "description": (
            "Only CERT-In empanelled auditors shall be onboarded for external "
            "audit. Auditor valid for max 3 consecutive years, then 2 year "
            "cooling-off period."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.4.3.a.vi",
    },
    {
        "control_id": "PR.IP-06",
        "category": "PR.IP",
        "domain": "Protect",
        "title": "ISO 27001 Certification",
        "description": (
            "MIIs and Specified REs shall obtain ISO 27001 certification "
            "covering PDC site, DR site, NDR site, SOC."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": SPECIFIED_AND_MII,
        "section_ref": "D.2.4.3.b.i",
    },
    {
        "control_id": "PR.IP-07",
        "category": "PR.IP",
        "domain": "Protect",
        "title": "CIS Critical Security Controls",
        "description": (
            "MIIs shall follow latest version of CIS Controls for prioritized "
            "safeguards and actions for cyber defence."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["sca"],
        "applicability": MII_ONLY,
        "section_ref": "D.2.4.3.b.ii",
    },
    {
        "control_id": "PR.IP-08",
        "category": "PR.IP",
        "domain": "Protect",
        "title": "Change Management & File Integrity",
        "description": (
            "Monitor critical system files and configurations for unauthorized changes. "
            "Proper scans of critical software to ensure no malicious code is present."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syscheck", "config_changed", "dpkg"],
        "applicability": ALL_RES,
        "section_ref": "D.2.4.2.a",
    },

    # ── PR.MA: Maintenance — Hardening & Patching (Section D.2.5) ───
    {
        "control_id": "PR.MA-01",
        "category": "PR.MA",
        "domain": "Protect",
        "title": "System Hardening",
        "description": (
            "Deploy only hardened hardware/software. Replace default credentials, "
            "remove unnecessary services, use non-default ports, block open ports, "
            "restrict PowerShell/wscript execution."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["sca", "rootcheck"],
        "applicability": ALL_RES,
        "section_ref": "D.2.5.3.a.i",
    },
    {
        "control_id": "PR.MA-02",
        "category": "PR.MA",
        "domain": "Protect",
        "title": "Patch Management",
        "description": (
            "Patches shall be identified and categorized based on severity. "
            "Critical patches closed earliest. All OS and applications updated "
            "with latest patches on a regular basis."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["vulnerability-detector"],
        "applicability": ALL_RES,
        "section_ref": "D.2.5.2.a",
    },

    # ── PR.PT: Protective Technology & Resilience (Section D.2.6) ───
    {
        "control_id": "PR.PT-01",
        "category": "PR.PT",
        "domain": "Protect",
        "title": "Endpoint Protection (EPP/EDR)",
        "description": (
            "EPP and EDR solutions shall be implemented to provide active threat "
            "detection, detect attacks on endpoint devices, and enable immediate "
            "response to incidents. IPS for continuous network monitoring."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["rootcheck", "ids"],
        "applicability": ALL_RES,
        "section_ref": "D.2.6.3.a.ii",
    },
    {
        "control_id": "PR.PT-02",
        "category": "PR.PT",
        "domain": "Protect",
        "title": "API Security (OWASP Top 10)",
        "description": (
            "API security with rate limiting, throttling, proper access management, "
            "authentication and authorization. Follow OWASP API security guidelines."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["web", "attack"],
        "applicability": ALL_RES,
        "section_ref": "D.2.6.3.a.i",
    },
    {
        "control_id": "PR.PT-03",
        "category": "PR.PT",
        "domain": "Protect",
        "title": "Active Directory Security",
        "description": (
            "Regularly review Active Directory to locate and close existing "
            "backdoors such as compromised service accounts with admin privileges."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["authentication_success", "authentication_failed"],
        "applicability": ALL_RES,
        "section_ref": "D.2.6.3.a.iii",
    },
    {
        "control_id": "PR.PT-04",
        "category": "PR.PT",
        "domain": "Protect",
        "title": "Removable Media & BYOD Restriction",
        "description": (
            "Define and implement policy for restriction and secure use of "
            "removable media / BYOD including laptops, mobile devices, servers."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.2.6.3.a.iv",
    },
    {
        "control_id": "PR.PT-05",
        "category": "PR.PT",
        "domain": "Protect",
        "title": "Generative AI & Open Source SOPs",
        "description": (
            "Specified REs and MIIs shall prepare SOPs for open source application "
            "security and emerging technologies like Generative AI security concerns."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": SPECIFIED_AND_MII,
        "section_ref": "D.2.6.3.b.ii",
    },

    # ═══════════════════════════════════════════════════════════════════
    # 3. DETECT
    # ═══════════════════════════════════════════════════════════════════

    # ── DA.CM: Security Continuous Monitoring (Section D.3.1) ───────
    {
        "control_id": "DA.CM-01",
        "category": "DA.CM",
        "domain": "Detect",
        "title": "Security Operations Centre (SOC)",
        "description": (
            "SOC shall be up and running 24x7x365 to monitor, prevent, detect, "
            "investigate, and respond to cyber threats. SOC can be RE's own, "
            "group SOC, Market SOC by MIIs, or third-party managed."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syslog"],
        "applicability": ALL_RES,
        "section_ref": "D.3.1.2.a",
    },
    {
        "control_id": "DA.CM-02",
        "category": "DA.CM",
        "domain": "Detect",
        "title": "Continuous Security Monitoring",
        "description": (
            "Appropriate continuous security monitoring shall be established for "
            "timely detection of anomalous or malicious activities, unauthorized "
            "changes, and unauthorized data transmission."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syslog", "syscheck", "ids"],
        "applicability": ALL_RES,
        "section_ref": "D.3.1.2.b",
    },
    {
        "control_id": "DA.CM-03",
        "category": "DA.CM",
        "domain": "Detect",
        "title": "VAPT (Vulnerability Assessment & Penetration Testing)",
        "description": (
            "Security audit, VAPT shall be conducted to detect open security "
            "vulnerabilities in IT environment. Assets include all critical assets, "
            "infrastructure, servers, databases, applications. "
            "CII/NCIIPC entities: at least twice per year. Others: at least once."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["vulnerability-detector"],
        "applicability": ALL_RES,
        "section_ref": "D.3.1.2.c",
    },
    {
        "control_id": "DA.CM-04",
        "category": "DA.CM",
        "domain": "Detect",
        "title": "Capacity Monitoring",
        "description": (
            "Capacity utilization shall be monitored for all critical assets in "
            "the organization."
        ),
        "severity": "medium",
        "automated": True,
        "wazuh_rule_groups": ["syscollector"],
        "applicability": ALL_RES,
        "section_ref": "D.3.1.2.d",
    },
    {
        "control_id": "DA.CM-05",
        "category": "DA.CM",
        "domain": "Detect",
        "title": "Intrusion Detection System",
        "description": (
            "Deploy network and host-based IDS at all perimeter and critical "
            "points for detecting suspicious patterns and malicious activity."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["ids", "suricata"],
        "applicability": ALL_RES,
        "section_ref": "D.3.1.3.a.i.1",
    },
    {
        "control_id": "DA.CM-06",
        "category": "DA.CM",
        "domain": "Detect",
        "title": "Cyber-SOC for MIIs (24x7x365)",
        "description": (
            "MIIs shall have a cybersecurity Operation Centre (C-SOC) that is "
            "24x7x365 manned by dedicated security analysts."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": MII_ONLY,
        "section_ref": "D.3.1.3.d.i",
    },

    # ── DA.DP: Detection Process (Section D.3.2) ───────────────────
    {
        "control_id": "DA.DP-01",
        "category": "DA.DP",
        "domain": "Detect",
        "title": "SOC Functional Efficacy",
        "description": (
            "Functional efficacy of SOC shall be measured on a half-yearly basis. "
            "Parameters categorized as mandatory, desirable, good to have "
            "(Annexure-M)."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.3.2.3.a.i",
    },
    {
        "control_id": "DA.DP-02",
        "category": "DA.DP",
        "domain": "Detect",
        "title": "Red Teaming Exercises",
        "description": (
            "MIIs and Specified REs shall conduct red teaming exercises as part "
            "of their cybersecurity framework on a half-yearly basis. CART solution "
            "shall be deployed for continuous automated testing."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": SPECIFIED_AND_MII,
        "section_ref": "D.3.2.3.b.ii",
    },
    {
        "control_id": "DA.DP-03",
        "category": "DA.DP",
        "domain": "Detect",
        "title": "BAS & Decoy / Vulnerability Management",
        "description": (
            "MIIs and Specified REs shall deploy Breach & Attack Simulation (BAS), "
            "decoy and vulnerability management solutions."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": SPECIFIED_AND_MII,
        "section_ref": "D.3.2.3.b.i",
    },

    # ═══════════════════════════════════════════════════════════════════
    # 4. RESPOND
    # ═══════════════════════════════════════════════════════════════════

    # ── RS.RP: Response Planning (Section D.4.1) ───────────────────
    {
        "control_id": "RS.RP-01",
        "category": "RS.RP",
        "domain": "Respond",
        "title": "Cyber Crisis Management Plan (CCMP)",
        "description": (
            "All REs shall formulate an up-to-date CCMP approved by Board."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.1.3.a.i",
    },
    {
        "control_id": "RS.RP-02",
        "category": "RS.RP",
        "domain": "Respond",
        "title": "Incident Response Management Plan & SOPs",
        "description": (
            "Comprehensive response plan documented with scenarios-based SOPs. "
            "Execution of specific SOP triggered as soon as incident occurs."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.1.2.a",
    },

    # ── RS.CO: Communication (Section D.4.2) ───────────────────────
    {
        "control_id": "RS.CO-01",
        "category": "RS.CO",
        "domain": "Respond",
        "title": "SEBI Incident Reporting (6 Hours)",
        "description": (
            "All cyber-attacks, threats, incidents and breaches shall be reported "
            "to SEBI within 6 hours of noticing/detecting. Stock Brokers/DPs also "
            "report to Stock Exchanges/Depositories."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.2.3.a.ii",
    },
    {
        "control_id": "RS.CO-02",
        "category": "RS.CO",
        "domain": "Respond",
        "title": "CERT-In Incident Reporting",
        "description": (
            "Incidents shall be reported to CERT-In as per their guidelines. "
            "REs identified as CII by NCIIPC shall also report to NCIIPC."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.2.3.a.iii",
    },
    {
        "control_id": "RS.CO-03",
        "category": "RS.CO",
        "domain": "Respond",
        "title": "Quarterly Threat Intelligence Reports",
        "description": (
            "Quarterly reports on cyber-attacks, threats, breaches experienced "
            "and measures taken shall be submitted to SEBI within 15 days of "
            "quarter end (June, September, December, March)."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.2.3.a.iii",
    },
    {
        "control_id": "RS.CO-04",
        "category": "RS.CO",
        "domain": "Respond",
        "title": "Cyber Threat Intelligence Sharing",
        "description": (
            "REs shall share Threat Intelligence data in SEBI CISO forum. "
            "Use Traffic Light Protocol (TLP) with four sensitivity levels: "
            "white, green, amber, red."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.2.3.a.i",
    },

    # ── RS.AN: Analysis (Section D.4.3) ────────────────────────────
    {
        "control_id": "RS.AN-01",
        "category": "RS.AN",
        "domain": "Respond",
        "title": "Alert Investigation & Forensics",
        "description": (
            "Detailed forensics and investigation of alerts and incidents shall "
            "be done. Collect and preserve system logs, network traffic, forensic "
            "images of affected systems."
        ),
        "severity": "high",
        "automated": True,
        "wazuh_rule_groups": ["syslog", "syscheck"],
        "applicability": ALL_RES,
        "section_ref": "D.4.3.2.a",
    },
    {
        "control_id": "RS.AN-02",
        "category": "RS.AN",
        "domain": "Respond",
        "title": "Root Cause Analysis (RCA)",
        "description": (
            "RCA shall be done to determine the root cause of attacks/incidents "
            "and identify the specific control that failed."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.3.2.b",
    },

    # ── RS.IM: Improvements (Section D.4.4) ────────────────────────
    {
        "control_id": "RS.IM-01",
        "category": "RS.IM",
        "domain": "Respond",
        "title": "Response Plan Improvement (Lessons Learned)",
        "description": (
            "Incorporate lessons learned from incident handling into response "
            "procedures, training, and testing. Review bi-annually."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.4.2.a",
    },
    {
        "control_id": "RS.IM-02",
        "category": "RS.IM",
        "domain": "Respond",
        "title": "Response Plan Communication",
        "description": (
            "Communicate response plan changes to organization designated key personnel."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.4.4.2.b",
    },

    # ═══════════════════════════════════════════════════════════════════
    # 5. RECOVER
    # ═══════════════════════════════════════════════════════════════════

    # ── RC.PL: Recovery Planning (Section D.5.1) ───────────────────
    {
        "control_id": "RC.PL-01",
        "category": "RC.PL",
        "domain": "Recover",
        "title": "Recovery Plan (Scenario-Based)",
        "description": (
            "Recovery plan shall have different scenarios based classifications. "
            "Plans for timely restoration of systems affected by incidents."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.5.1.2.a",
    },
    {
        "control_id": "RC.PL-02",
        "category": "RC.PL",
        "domain": "Recover",
        "title": "RTO/RPO Compliance",
        "description": (
            "RTO (2 hours) and RPO (15 minutes) as mandated by SEBI/IOSCO. "
            "Disaster declared within 30 minutes of critical system disruption."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.5.1.2.b",
    },
    {
        "control_id": "RC.PL-03",
        "category": "RC.PL",
        "domain": "Recover",
        "title": "Periodic DR Drills",
        "description": (
            "Drills for testing different recovery scenarios shall be conducted "
            "periodically to test adequacy and effectiveness of response and "
            "recovery plans."
        ),
        "severity": "high",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.5.1.2.c",
    },

    # ── RC.CO: Recovery Communications (Section D.5.2) ─────────────
    {
        "control_id": "RC.CO-01",
        "category": "RC.CO",
        "domain": "Recover",
        "title": "Recovery Stakeholder Communication",
        "description": (
            "Restoration activities coordinated with internal and external parties "
            "including ISPs, coordinating centres, victims, CSIRTs, and "
            "third-party service providers."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.5.2.2.a",
    },
    {
        "control_id": "RC.CO-02",
        "category": "RC.CO",
        "domain": "Recover",
        "title": "Public Relations & Breach Disclosure",
        "description": (
            "High-impact/broad-breach: RE must issue press release. "
            "Low-impact/narrow-breach: inform all affected customers/stakeholders."
        ),
        "severity": "medium",
        "automated": False,
        "wazuh_rule_groups": None,
        "applicability": ALL_RES,
        "section_ref": "D.5.2.3",
    },
]


def seed_cscrf(db: Session) -> None:
    """Seed the SEBI CSCRF framework and its controls into the database.

    If the framework version has changed, delete old controls and re-seed.
    """
    existing = db.query(Framework).filter(Framework.name == "SEBI CSCRF").first()

    if existing and existing.version == FRAMEWORK_VERSION:
        logger.info(
            "CSCRF framework already at version %s (id=%s), skipping seed.",
            FRAMEWORK_VERSION,
            existing.id,
        )
        return

    # Version changed or first seed — rebuild
    if existing:
        logger.info(
            "CSCRF framework version changed (%s -> %s), re-seeding.",
            existing.version,
            FRAMEWORK_VERSION,
        )
        db.query(Control).filter(Control.framework_id == existing.id).delete()
        existing.version = FRAMEWORK_VERSION
        existing.description = (
            "SEBI Cyber Security and Cyber Resilience Framework for "
            "Regulated Entities. Circular: " + CIRCULAR_REF
        )
        db.flush()
        framework = existing
    else:
        framework = Framework(
            name="SEBI CSCRF",
            version=FRAMEWORK_VERSION,
            description=(
                "SEBI Cyber Security and Cyber Resilience Framework for "
                "Regulated Entities. Circular: " + CIRCULAR_REF
            ),
        )
        db.add(framework)
        db.flush()

    for ctrl_data in CONTROLS:
        control = Control(
            framework_id=framework.id,
            control_id=ctrl_data["control_id"],
            domain=ctrl_data["domain"],
            category=ctrl_data.get("category"),
            title=ctrl_data["title"],
            description=ctrl_data["description"],
            severity=ctrl_data["severity"],
            automated=ctrl_data["automated"],
            wazuh_rule_groups=ctrl_data["wazuh_rule_groups"],
            applicability=ctrl_data["applicability"],
            circular_ref=CIRCULAR_REF,
            section_ref=ctrl_data.get("section_ref"),
        )
        db.add(control)

    db.commit()
    logger.info("Seeded CSCRF framework with %d controls.", len(CONTROLS))
