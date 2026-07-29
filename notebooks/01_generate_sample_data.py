# Databricks notebook source
# MAGIC %md
# MAGIC # Generate Sample Security Data - Direct to UC Volumes
# MAGIC
# MAGIC This notebook generates realistic sample security data directly to UC Volumes.
# MAGIC Run this once to populate the landing zones for pipeline ingestion.
# MAGIC
# MAGIC **Formats Generated:**
# MAGIC - STIX 2.1 - Threat Intelligence (IOCs, Threat Actors, Malware, Attack Patterns)
# MAGIC - OCSF 1.x - Security Events (Authentication, Network, DNS, File, Process)
# MAGIC - CEF - Security Logs (Firewall, IDS/IPS, WAF)
# MAGIC - Syslog - System Logs (Linux auth, Network devices)
# MAGIC
# MAGIC **Output:** Files written to `/Volumes/ice_cyber/cyberanalytics/standards_*/`

# COMMAND ----------

# MAGIC %md
# MAGIC ## Configuration

# COMMAND ----------

# Configuration
CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"
VOLUME_BASE = f"/Volumes/{CATALOG}/{SCHEMA}"

# Number of records to generate per format - 100K+ per format
# STIX: 500 bundles × ~20 objects = ~10,000 STIX objects (indicators, threat actors, malware, etc.)
# OCSF: 1000 files × 100 events = 100,000 OCSF events
# CEF:  500 files × 200 events = 100,000 CEF events
# Syslog: 500 files × 200 lines = 100,000 Syslog lines
# Total: ~310,000 records

NUM_STIX_BUNDLES = 500      # STIX bundles (each with ~20 objects = ~10K objects)
NUM_OCSF_FILES = 1000       # OCSF event files (100 events per file = 100K events)
NUM_CEF_FILES = 500         # CEF log files (200 events per file = 100K events)
NUM_SYSLOG_FILES = 500      # Syslog files (200 lines per file = 100K lines)

# Events per file
OCSF_EVENTS_PER_FILE = 100
CEF_EVENTS_PER_FILE = 200
SYSLOG_LINES_PER_FILE = 200

print(f"Target Volume: {VOLUME_BASE}")
print(f"\nTarget Records:")
print(f"  STIX:   ~{NUM_STIX_BUNDLES * 20:,} objects ({NUM_STIX_BUNDLES} bundles)")
print(f"  OCSF:   {NUM_OCSF_FILES * OCSF_EVENTS_PER_FILE:,} events")
print(f"  CEF:    {NUM_CEF_FILES * CEF_EVENTS_PER_FILE:,} events")
print(f"  Syslog: {NUM_SYSLOG_FILES * SYSLOG_LINES_PER_FILE:,} lines")
print(f"  TOTAL:  ~{NUM_STIX_BUNDLES * 20 + NUM_OCSF_FILES * OCSF_EVENTS_PER_FILE + NUM_CEF_FILES * CEF_EVENTS_PER_FILE + NUM_SYSLOG_FILES * SYSLOG_LINES_PER_FILE:,} records")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Setup - Create Volumes if they don't exist

# COMMAND ----------

# Create volumes if they don't exist
spark.sql(f"CREATE SCHEMA IF NOT EXISTS {CATALOG}.{SCHEMA}")

volumes = ["standards_stix", "standards_ocsf", "standards_cef", "standards_syslog"]
for vol in volumes:
    spark.sql(f"CREATE VOLUME IF NOT EXISTS {CATALOG}.{SCHEMA}.{vol}")
    print(f"Created/verified volume: {vol}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Helper Functions

# COMMAND ----------

import json
import random
import uuid
from datetime import datetime, timedelta
from typing import List, Dict, Any

# Threat Intelligence Data
THREAT_ACTORS = [
    {"name": "APT29", "aliases": ["Cozy Bear", "The Dukes", "YTTRIUM"], "origin": "Russia", "motivation": "espionage"},
    {"name": "APT28", "aliases": ["Fancy Bear", "Sofacy", "Pawn Storm"], "origin": "Russia", "motivation": "espionage"},
    {"name": "APT41", "aliases": ["Double Dragon", "Barium", "Winnti"], "origin": "China", "motivation": "financial"},
    {"name": "Lazarus Group", "aliases": ["Hidden Cobra", "Guardians of Peace"], "origin": "North Korea", "motivation": "financial"},
    {"name": "FIN7", "aliases": ["Carbanak", "Navigator Group"], "origin": "Russia", "motivation": "financial"},
    {"name": "APT32", "aliases": ["OceanLotus", "SeaLotus"], "origin": "Vietnam", "motivation": "espionage"},
    {"name": "APT33", "aliases": ["Elfin", "Magnallium"], "origin": "Iran", "motivation": "espionage"},
    {"name": "Turla", "aliases": ["Venomous Bear", "Waterbug", "Snake"], "origin": "Russia", "motivation": "espionage"},
]

MALWARE_FAMILIES = [
    {"name": "Emotet", "types": ["trojan", "downloader"], "capabilities": ["credential-theft", "spam-distribution"]},
    {"name": "TrickBot", "types": ["trojan", "banking-trojan"], "capabilities": ["credential-theft", "lateral-movement"]},
    {"name": "Cobalt Strike", "types": ["backdoor", "c2"], "capabilities": ["lateral-movement", "data-exfiltration"]},
    {"name": "Ryuk", "types": ["ransomware"], "capabilities": ["data-encryption", "persistence"]},
    {"name": "QakBot", "types": ["trojan", "downloader"], "capabilities": ["credential-theft", "lateral-movement"]},
    {"name": "IcedID", "types": ["banking-trojan"], "capabilities": ["credential-theft", "web-injection"]},
    {"name": "Conti", "types": ["ransomware"], "capabilities": ["data-encryption", "data-exfiltration"]},
    {"name": "Agent Tesla", "types": ["infostealer"], "capabilities": ["credential-theft", "keylogging"]},
]

MITRE_TECHNIQUES = [
    {"id": "T1566", "name": "Phishing", "tactic": "initial-access"},
    {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "execution"},
    {"id": "T1055", "name": "Process Injection", "tactic": "defense-evasion"},
    {"id": "T1003", "name": "OS Credential Dumping", "tactic": "credential-access"},
    {"id": "T1071", "name": "Application Layer Protocol", "tactic": "command-and-control"},
    {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "impact"},
    {"id": "T1021", "name": "Remote Services", "tactic": "lateral-movement"},
    {"id": "T1082", "name": "System Information Discovery", "tactic": "discovery"},
    {"id": "T1047", "name": "Windows Management Instrumentation", "tactic": "execution"},
    {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "command-and-control"},
]

# Network data
INTERNAL_SUBNETS = ["10.0.0", "10.1.0", "10.2.0", "192.168.1", "192.168.2", "172.16.0"]
MALICIOUS_IPS = [f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(100)]
MALICIOUS_DOMAINS = [f"malware-{i}.evil.com" for i in range(50)] + [f"c2-server-{i}.bad.net" for i in range(50)]

def random_ip(internal=False):
    if internal:
        subnet = random.choice(INTERNAL_SUBNETS)
        return f"{subnet}.{random.randint(1, 254)}"
    return f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"

def random_timestamp(days_back=30):
    delta = timedelta(days=random.randint(0, days_back),
                      hours=random.randint(0, 23),
                      minutes=random.randint(0, 59),
                      seconds=random.randint(0, 59))
    return datetime.now() - delta

def random_recent_timestamp(hours_back=24):
    """Generate a timestamp within the last N hours - for events that should feel 'live'."""
    delta = timedelta(hours=random.randint(0, max(0, hours_back - 1)),
                      minutes=random.randint(0, 59),
                      seconds=random.randint(0, 59))
    return datetime.now() - delta

def random_hash(hash_type="sha256"):
    if hash_type == "md5":
        return ''.join(random.choices('0123456789abcdef', k=32))
    elif hash_type == "sha1":
        return ''.join(random.choices('0123456789abcdef', k=40))
    return ''.join(random.choices('0123456789abcdef', k=64))

# COMMAND ----------

# MAGIC %md
# MAGIC ## STIX 2.1 Data Generation

# COMMAND ----------

def generate_stix_indicator():
    """Generate a STIX 2.1 Indicator object."""
    ioc_types = ["ipv4-addr", "domain-name", "file:hashes", "url"]
    ioc_type = random.choice(ioc_types)

    if ioc_type == "ipv4-addr":
        value = random.choice(MALICIOUS_IPS)
        pattern = f"[ipv4-addr:value = '{value}']"
    elif ioc_type == "domain-name":
        value = random.choice(MALICIOUS_DOMAINS)
        pattern = f"[domain-name:value = '{value}']"
    elif ioc_type == "file:hashes":
        hash_val = random_hash("sha256")
        pattern = f"[file:hashes.'SHA-256' = '{hash_val}']"
    else:
        domain = random.choice(MALICIOUS_DOMAINS)
        pattern = f"[url:value = 'https://{domain}/malware.exe']"

    created = random_timestamp(90)
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid4()}",
        "created": created.isoformat() + "Z",
        "modified": created.isoformat() + "Z",
        "name": f"Malicious {ioc_type} - {random.choice(['C2', 'Phishing', 'Malware', 'Botnet'])}",
        "description": f"Indicator associated with {random.choice([ta['name'] for ta in THREAT_ACTORS])} activity",
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": created.isoformat() + "Z",
        "confidence": random.randint(50, 99),
        "labels": random.sample(["malicious-activity", "c2", "phishing", "malware", "botnet", "apt"], k=random.randint(1, 3)),
        "kill_chain_phases": [
            {
                "kill_chain_name": "mitre-attack",
                "phase_name": random.choice(["reconnaissance", "initial-access", "execution", "command-and-control"])
            }
        ]
    }

def generate_stix_threat_actor():
    """Generate a STIX 2.1 Threat Actor object."""
    ta = random.choice(THREAT_ACTORS)
    created = random_timestamp(365)
    return {
        "type": "threat-actor",
        "spec_version": "2.1",
        "id": f"threat-actor--{uuid.uuid4()}",
        "created": created.isoformat() + "Z",
        "modified": random_timestamp(30).isoformat() + "Z",
        "name": ta["name"],
        "description": f"{ta['name']} is a threat actor group originating from {ta['origin']} with {ta['motivation']} motivations.",
        "aliases": ta["aliases"],
        "threat_actor_types": ["nation-state" if ta["motivation"] == "espionage" else "crime-syndicate"],
        "roles": ["agent", "infrastructure-operator"],
        "goals": [ta["motivation"], "data-theft"],
        "sophistication": random.choice(["expert", "advanced", "intermediate"]),
        "resource_level": random.choice(["government", "organization", "team"]),
        "primary_motivation": ta["motivation"]
    }

def generate_stix_malware():
    """Generate a STIX 2.1 Malware object."""
    mal = random.choice(MALWARE_FAMILIES)
    created = random_timestamp(180)
    return {
        "type": "malware",
        "spec_version": "2.1",
        "id": f"malware--{uuid.uuid4()}",
        "created": created.isoformat() + "Z",
        "modified": random_timestamp(30).isoformat() + "Z",
        "name": mal["name"],
        "description": f"{mal['name']} is a {', '.join(mal['types'])} with capabilities including {', '.join(mal['capabilities'])}.",
        "is_family": True,
        "malware_types": mal["types"],
        "capabilities": mal["capabilities"],
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": random.choice(["delivery", "exploitation", "installation"])}
        ]
    }

def generate_stix_attack_pattern():
    """Generate a STIX 2.1 Attack Pattern (MITRE ATT&CK technique)."""
    tech = random.choice(MITRE_TECHNIQUES)
    created = random_timestamp(365)
    return {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": f"attack-pattern--{uuid.uuid4()}",
        "created": created.isoformat() + "Z",
        "modified": created.isoformat() + "Z",
        "name": tech["name"],
        "description": f"MITRE ATT&CK technique {tech['id']}: {tech['name']}",
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": tech["tactic"]}
        ],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": tech["id"], "url": f"https://attack.mitre.org/techniques/{tech['id']}"}
        ]
    }

def generate_stix_bundle():
    """Generate a complete STIX 2.1 bundle."""
    objects = []

    # Add indicators (5-15 per bundle)
    for _ in range(random.randint(5, 15)):
        objects.append(generate_stix_indicator())

    # Add threat actors (1-3 per bundle)
    for _ in range(random.randint(1, 3)):
        objects.append(generate_stix_threat_actor())

    # Add malware (1-3 per bundle)
    for _ in range(random.randint(1, 3)):
        objects.append(generate_stix_malware())

    # Add attack patterns (2-5 per bundle)
    for _ in range(random.randint(2, 5)):
        objects.append(generate_stix_attack_pattern())

    # Add relationships
    indicators = [o for o in objects if o["type"] == "indicator"]
    malwares = [o for o in objects if o["type"] == "malware"]
    threat_actors = [o for o in objects if o["type"] == "threat-actor"]

    for ind in indicators[:5]:  # Limit relationships
        if malwares:
            mal = random.choice(malwares)
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": ind["created"],
                "modified": ind["modified"],
                "relationship_type": "indicates",
                "source_ref": ind["id"],
                "target_ref": mal["id"]
            })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects
    }

# COMMAND ----------

# MAGIC %md
# MAGIC ## OCSF Data Generation

# COMMAND ----------

def generate_ocsf_authentication():
    """Generate OCSF Authentication event (class_uid: 3002)."""
    ts = random_recent_timestamp(24)
    success = random.random() > 0.15  # 85% success rate

    return {
        "activity_id": 1 if success else 2,
        "activity_name": "Logon" if success else "Logon Failure",
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "class_uid": 3002,
        "class_name": "Authentication",
        "severity_id": 1 if success else 3,
        "severity": "Informational" if success else "Medium",
        "status_id": 1 if success else 2,
        "status": "Success" if success else "Failure",
        "time": int(ts.timestamp() * 1000),
        "metadata": {
            "version": "1.0.0",
            "product": {"name": random.choice(["AWS CloudTrail", "Azure AD", "Okta", "CrowdStrike"]), "vendor_name": "Security Vendor"}
        },
        "actor": {
            "user": {
                "name": f"{random.choice(['john', 'jane', 'bob', 'alice', 'admin'])}.{random.choice(['smith', 'doe', 'jones', 'wilson'])}@company.com",
                "uid": f"AIDA{random_hash('md5')[:16].upper()}"
            }
        },
        "src_endpoint": {
            "ip": random_ip(internal=random.random() > 0.3),
            "hostname": f"workstation-{random.randint(100, 999)}",
            "location": {
                "country": random.choice(["United States", "United Kingdom", "Germany", "Russia", "China"]),
                "city": random.choice(["New York", "London", "Berlin", "Moscow", "Beijing"]),
                "coordinates": [random.uniform(-90, 90), random.uniform(-180, 180)]
            }
        },
        "dst_endpoint": {
            "ip": random_ip(internal=True),
            "hostname": random.choice(["auth-server-01", "dc-prod-01", "okta-gateway", "azure-ad-connector"])
        },
        "auth_protocol": random.choice(["SAML", "OAuth2", "Kerberos", "LDAP", "NTLM"]),
        "is_mfa": random.random() > 0.3
    }

def generate_ocsf_network_activity():
    """Generate OCSF Network Activity event (class_uid: 4001)."""
    ts = random_recent_timestamp(24)

    return {
        "activity_id": random.choice([1, 2, 3]),  # Connect, Disconnect, Traffic
        "activity_name": random.choice(["Connect", "Disconnect", "Traffic"]),
        "category_uid": 4,
        "category_name": "Network Activity",
        "class_uid": 4001,
        "class_name": "Network Activity",
        "severity_id": random.randint(1, 4),
        "severity": random.choice(["Informational", "Low", "Medium", "High"]),
        "status_id": 1,
        "status": "Success",
        "time": int(ts.timestamp() * 1000),
        "metadata": {
            "version": "1.0.0",
            "product": {"name": random.choice(["Palo Alto", "Cisco ASA", "Fortinet"]), "vendor_name": "Network Security"}
        },
        "src_endpoint": {
            "ip": random_ip(internal=random.random() > 0.5),
            "port": random.randint(1024, 65535)
        },
        "dst_endpoint": {
            "ip": random_ip(internal=random.random() > 0.3),
            "port": random.choice([80, 443, 22, 3389, 8080, 8443, 53, 445])
        },
        "connection_info": {
            "protocol_name": random.choice(["TCP", "UDP", "ICMP"]),
            "direction": random.choice(["Inbound", "Outbound"])
        },
        "traffic": {
            "bytes_in": random.randint(100, 1000000),
            "bytes_out": random.randint(100, 1000000),
            "packets_in": random.randint(1, 10000),
            "packets_out": random.randint(1, 10000)
        }
    }

def generate_ocsf_dns_activity():
    """Generate OCSF DNS Activity event (class_uid: 4003)."""
    ts = random_recent_timestamp(24)
    is_malicious = random.random() > 0.95

    if is_malicious:
        query = random.choice(MALICIOUS_DOMAINS)
    else:
        query = random.choice(["google.com", "microsoft.com", "github.com", "aws.amazon.com", "internal.company.com"])

    return {
        "activity_id": 1,
        "activity_name": "Query",
        "category_uid": 4,
        "category_name": "Network Activity",
        "class_uid": 4003,
        "class_name": "DNS Activity",
        "severity_id": 4 if is_malicious else 1,
        "severity": "High" if is_malicious else "Informational",
        "time": int(ts.timestamp() * 1000),
        "metadata": {
            "version": "1.0.0",
            "product": {"name": "DNS Server", "vendor_name": "Internal"}
        },
        "src_endpoint": {
            "ip": random_ip(internal=True),
            "hostname": f"workstation-{random.randint(100, 999)}"
        },
        "query": {
            "hostname": query,
            "type": random.choice(["A", "AAAA", "CNAME", "MX", "TXT"])
        },
        "answers": [
            {"rdata": random_ip(), "ttl": random.randint(60, 86400)}
        ],
        "rcode": "NOERROR"
    }

def generate_ocsf_security_finding():
    """Generate OCSF Security Finding event (class_uid: 2001)."""
    ts = random_recent_timestamp(24)

    finding_types = [
        ("Malware Detected", "High", "Malicious file detected on endpoint"),
        ("Suspicious Process", "Medium", "Process behavior anomaly detected"),
        ("Policy Violation", "Low", "Security policy violation detected"),
        ("Vulnerability", "High", "Critical vulnerability found"),
        ("Brute Force", "High", "Multiple failed authentication attempts"),
    ]
    finding = random.choice(finding_types)

    return {
        "activity_id": 1,
        "activity_name": "Create",
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2001,
        "class_name": "Security Finding",
        "severity_id": {"Low": 2, "Medium": 3, "High": 4, "Critical": 5}.get(finding[1], 3),
        "severity": finding[1],
        "confidence_id": random.randint(1, 3),
        "confidence": random.choice(["Low", "Medium", "High"]),
        "time": int(ts.timestamp() * 1000),
        "metadata": {
            "version": "1.0.0",
            "product": {"name": random.choice(["CrowdStrike Falcon", "Microsoft Defender", "Splunk"]), "vendor_name": "Security"}
        },
        "finding": {
            "title": finding[0],
            "desc": finding[2],
            "types": [random.choice(["Malware", "Anomaly", "Policy", "Vulnerability"])],
            "uid": str(uuid.uuid4())
        },
        "resources": [
            {"type": "endpoint", "uid": f"host-{random.randint(100, 999)}"}
        ],
        "evidences": [
            {"desc": f"Evidence collected at {ts.isoformat()}"}
        ]
    }

# COMMAND ----------

# MAGIC %md
# MAGIC ## CEF Data Generation

# COMMAND ----------

def generate_cef_firewall_event():
    """Generate CEF firewall event."""
    ts = random_recent_timestamp(24)
    action = random.choice(["allow", "deny", "drop"])
    severity = random.randint(1, 10)

    return (
        f"CEF:0|Palo Alto Networks|PAN-OS|10.0|TRAFFIC|{action}|{severity}|"
        f"rt={ts.strftime('%b %d %Y %H:%M:%S GMT')} "
        f"src={random_ip(internal=random.random() > 0.5)} "
        f"dst={random_ip(internal=random.random() > 0.3)} "
        f"spt={random.randint(1024, 65535)} "
        f"dpt={random.choice([80, 443, 22, 3389, 8080])} "
        f"proto={random.choice(['TCP', 'UDP'])} "
        f"act={action} "
        f"app={random.choice(['web-browsing', 'ssl', 'ssh', 'dns', 'smtp'])} "
        f"cs1={random.choice(['Production', 'DMZ', 'Guest'])} cs1Label=Zone "
        f"cn1={random.randint(100, 100000)} cn1Label=BytesIn "
        f"cn2={random.randint(100, 100000)} cn2Label=BytesOut"
    )

def generate_cef_ids_event():
    """Generate CEF IDS/IPS alert."""
    ts = random_recent_timestamp(24)
    severity = random.randint(5, 10)

    alerts = [
        ("MALWARE-CNC", "Malware Command and Control Traffic Detected"),
        ("SQL-INJECTION", "SQL Injection Attempt Detected"),
        ("XSS-ATTACK", "Cross-Site Scripting Attack Detected"),
        ("BRUTE-FORCE", "Brute Force Authentication Attempt"),
        ("PORT-SCAN", "Port Scanning Activity Detected"),
        ("DOS-ATTACK", "Denial of Service Attack Detected"),
    ]
    alert = random.choice(alerts)

    return (
        f"CEF:0|Suricata|IDS|6.0|{alert[0]}|{alert[1]}|{severity}|"
        f"rt={ts.strftime('%b %d %Y %H:%M:%S GMT')} "
        f"src={random_ip()} "
        f"dst={random_ip(internal=True)} "
        f"spt={random.randint(1024, 65535)} "
        f"dpt={random.choice([80, 443, 22, 3389, 8080])} "
        f"proto=TCP "
        f"act=alert "
        f"cs1={random.choice(['ET', 'GPL', 'CUSTOM'])} cs1Label=RuleSet "
        f"cs2={random.randint(1000000, 9999999)} cs2Label=SignatureID "
        f"msg={alert[1]}"
    )

def generate_cef_waf_event():
    """Generate CEF WAF event."""
    ts = random_recent_timestamp(24)
    severity = random.randint(4, 9)

    attacks = [
        ("SQLi", "SQL Injection blocked"),
        ("XSS", "Cross-site scripting blocked"),
        ("RCE", "Remote code execution attempt blocked"),
        ("LFI", "Local file inclusion blocked"),
        ("CSRF", "Cross-site request forgery blocked"),
    ]
    attack = random.choice(attacks)

    return (
        f"CEF:0|Cloudflare|WAF|1.0|{attack[0]}|{attack[1]}|{severity}|"
        f"rt={ts.strftime('%b %d %Y %H:%M:%S GMT')} "
        f"src={random_ip()} "
        f"dst={random_ip(internal=True)} "
        f"spt={random.randint(1024, 65535)} "
        f"dpt=443 "
        f"proto=TCP "
        f"act=blocked "
        f"request=/api/{random.choice(['users', 'orders', 'admin', 'login'])} "
        f"cs1={random.choice(['OWASP', 'Cloudflare', 'Custom'])} cs1Label=RuleSet "
        f"msg={attack[1]}"
    )

# COMMAND ----------

# MAGIC %md
# MAGIC ## Syslog Data Generation

# COMMAND ----------

def generate_syslog_auth_event():
    """Generate RFC 5424 syslog authentication event."""
    ts = random_recent_timestamp(24)
    facility = random.choice([4, 10])  # auth, authpriv
    severity = random.randint(4, 7)  # warning to debug
    pri = facility * 8 + severity

    user = f"{random.choice(['root', 'admin', 'john', 'jane', 'svc_account'])}"
    action = random.choice([
        f"Accepted publickey for {user} from {random_ip()} port {random.randint(1024, 65535)} ssh2",
        f"Failed password for {user} from {random_ip()} port {random.randint(1024, 65535)} ssh2",
        f"session opened for user {user} by (uid=0)",
        f"session closed for user {user}",
        f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={random_ip()} user={user}",
        f"sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/systemctl restart nginx",
    ])

    hostname = f"server-{random.randint(1, 100)}.internal.company.com"

    return f"<{pri}>{ts.strftime('%b %d %H:%M:%S')} {hostname} sshd[{random.randint(1000, 99999)}]: {action}"

def generate_syslog_network_event():
    """Generate RFC 5424 syslog network device event."""
    ts = random_recent_timestamp(24)
    facility = 23  # local7 (commonly used for network devices)
    severity = random.randint(4, 6)
    pri = facility * 8 + severity

    device = f"switch-{random.randint(1, 50)}.network.company.com"

    events = [
        f"%LINK-3-UPDOWN: Interface GigabitEthernet0/{random.randint(1, 48)}, changed state to up",
        f"%LINK-3-UPDOWN: Interface GigabitEthernet0/{random.randint(1, 48)}, changed state to down",
        f"%SYS-5-CONFIG_I: Configured from console by admin on vty0 ({random_ip(internal=True)})",
        f"%SEC-6-IPACCESSLOGP: list ACL-OUTSIDE denied tcp {random_ip()} -> {random_ip(internal=True)}(443)",
        f"%LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan{random.randint(1, 100)}, changed state to up",
        f"%SNMP-3-AUTHFAIL: Authentication failure for SNMP request from host {random_ip(internal=True)}",
    ]

    return f"<{pri}>{ts.strftime('%b %d %H:%M:%S')} {device}: {random.choice(events)}"

# COMMAND ----------

# MAGIC %md
# MAGIC ## Write Data to UC Volumes

# COMMAND ----------

import os

def write_json_file(volume_path: str, filename: str, data: dict):
    """Write JSON data to UC Volume."""
    full_path = f"{volume_path}/{filename}"

    # Ensure directory exists
    dir_path = os.path.dirname(full_path)
    dbutils.fs.mkdirs(dir_path.replace("/Volumes/", "dbfs:/Volumes/"))

    # Write file
    with open(full_path, 'w') as f:
        json.dump(data, f, indent=2)

def write_text_file(volume_path: str, filename: str, lines: list):
    """Write text lines to UC Volume."""
    full_path = f"{volume_path}/{filename}"

    # Ensure directory exists
    dir_path = os.path.dirname(full_path)
    dbutils.fs.mkdirs(dir_path.replace("/Volumes/", "dbfs:/Volumes/"))

    # Write file
    with open(full_path, 'w') as f:
        f.write('\n'.join(lines))

# COMMAND ----------

# MAGIC %md
# MAGIC ### Generate STIX Data

# COMMAND ----------

print(f"Generating {NUM_STIX_BUNDLES} STIX bundles...")

stix_path = f"{VOLUME_BASE}/standards_stix/taxii_feeds"
for i in range(NUM_STIX_BUNDLES):
    bundle = generate_stix_bundle()
    ts = random_timestamp(7)
    date_path = ts.strftime("%Y/%m/%d")
    filename = f"stix_bundle_{ts.strftime('%Y%m%d_%H%M%S')}_{i:06d}.json"

    write_json_file(f"{stix_path}/{date_path}", filename, bundle)

    if (i + 1) % 20 == 0:
        print(f"  Generated {i + 1}/{NUM_STIX_BUNDLES} STIX bundles")

print(f"STIX generation complete: {NUM_STIX_BUNDLES} bundles")

# COMMAND ----------

# MAGIC %md
# MAGIC ### Generate OCSF Data

# COMMAND ----------

print(f"Generating {NUM_OCSF_FILES} OCSF event files...")

ocsf_path = f"{VOLUME_BASE}/standards_ocsf/normalized"
generators = [
    generate_ocsf_authentication,
    generate_ocsf_network_activity,
    generate_ocsf_dns_activity,
    generate_ocsf_security_finding,
]

for i in range(NUM_OCSF_FILES):
    # Generate events per file
    events = []
    for _ in range(OCSF_EVENTS_PER_FILE):
        gen = random.choice(generators)
        events.append(gen())

    ts = random_timestamp(7)
    date_path = ts.strftime("%Y/%m/%d")
    filename = f"ocsf_events_{ts.strftime('%Y%m%d_%H%M%S')}_{i:06d}.json"

    # Write as JSON lines
    full_path = f"{ocsf_path}/{date_path}/{filename}"
    dir_path = os.path.dirname(full_path)
    dbutils.fs.mkdirs(dir_path.replace("/Volumes/", "dbfs:/Volumes/"))

    with open(full_path, 'w') as f:
        for event in events:
            f.write(json.dumps(event) + '\n')

    if (i + 1) % 100 == 0:
        print(f"  Generated {i + 1}/{NUM_OCSF_FILES} OCSF files ({(i+1)*OCSF_EVENTS_PER_FILE:,} events)")

print(f"OCSF generation complete: {NUM_OCSF_FILES} files ({NUM_OCSF_FILES * OCSF_EVENTS_PER_FILE:,} events)")

# COMMAND ----------

# MAGIC %md
# MAGIC ### Generate CEF Data

# COMMAND ----------

print(f"Generating {NUM_CEF_FILES} CEF log files...")

cef_path = f"{VOLUME_BASE}/standards_cef"
generators = [generate_cef_firewall_event, generate_cef_ids_event, generate_cef_waf_event]
subdirs = ["palo_alto", "suricata", "waf"]

for i in range(NUM_CEF_FILES):
    # Generate events per file
    gen_idx = i % 3
    gen = generators[gen_idx]
    subdir = subdirs[gen_idx]

    events = [gen() for _ in range(CEF_EVENTS_PER_FILE)]

    ts = random_timestamp(7)
    date_path = ts.strftime("%Y/%m/%d")
    filename = f"cef_{subdir}_{ts.strftime('%Y%m%d_%H%M%S')}_{i:06d}.log"

    write_text_file(f"{cef_path}/{subdir}/{date_path}", filename, events)

    if (i + 1) % 50 == 0:
        print(f"  Generated {i + 1}/{NUM_CEF_FILES} CEF files ({(i+1)*CEF_EVENTS_PER_FILE:,} events)")

print(f"CEF generation complete: {NUM_CEF_FILES} files ({NUM_CEF_FILES * CEF_EVENTS_PER_FILE:,} events)")

# COMMAND ----------

# MAGIC %md
# MAGIC ### Generate Syslog Data

# COMMAND ----------

print(f"Generating {NUM_SYSLOG_FILES} Syslog files...")

syslog_path = f"{VOLUME_BASE}/standards_syslog"

for i in range(NUM_SYSLOG_FILES):
    # Generate events per file
    if i % 2 == 0:
        events = [generate_syslog_auth_event() for _ in range(SYSLOG_LINES_PER_FILE)]
        subdir = "linux_auth"
    else:
        events = [generate_syslog_network_event() for _ in range(SYSLOG_LINES_PER_FILE)]
        subdir = "network_devices"

    ts = random_timestamp(7)
    date_path = ts.strftime("%Y/%m/%d")
    filename = f"syslog_{ts.strftime('%Y%m%d_%H%M%S')}_{i:06d}.log"

    write_text_file(f"{syslog_path}/{subdir}/{date_path}", filename, events)

    if (i + 1) % 50 == 0:
        print(f"  Generated {i + 1}/{NUM_SYSLOG_FILES} Syslog files ({(i+1)*SYSLOG_LINES_PER_FILE:,} events)")

print(f"Syslog generation complete: {NUM_SYSLOG_FILES} files ({NUM_SYSLOG_FILES * SYSLOG_LINES_PER_FILE:,} events)")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Summary

# COMMAND ----------

# Summary
total_records = (NUM_STIX_BUNDLES * 20 +
                 NUM_OCSF_FILES * OCSF_EVENTS_PER_FILE +
                 NUM_CEF_FILES * CEF_EVENTS_PER_FILE +
                 NUM_SYSLOG_FILES * SYSLOG_LINES_PER_FILE)

print("=" * 70)
print("SAMPLE DATA GENERATION COMPLETE")
print("=" * 70)
print(f"\nVolume Base: {VOLUME_BASE}")
print(f"\nData Generated:")
print(f"  STIX 2.1:  {NUM_STIX_BUNDLES} bundles (~{NUM_STIX_BUNDLES * 20:,} objects)")
print(f"  OCSF:      {NUM_OCSF_FILES} files ({NUM_OCSF_FILES * OCSF_EVENTS_PER_FILE:,} events)")
print(f"  CEF:       {NUM_CEF_FILES} files ({NUM_CEF_FILES * CEF_EVENTS_PER_FILE:,} events)")
print(f"  Syslog:    {NUM_SYSLOG_FILES} files ({NUM_SYSLOG_FILES * SYSLOG_LINES_PER_FILE:,} events)")
print(f"\nTotal Records: ~{total_records:,}")
print("\nNext Steps:")
print("  1. Run the Lakeflow Declarative Pipeline to ingest this data")
print("  2. Sync Gold tables to Lakebase")
print("  3. Data will appear in the UI")

# COMMAND ----------

# Verify files were created
print("\nVerifying files...")
for vol in ["standards_stix", "standards_ocsf", "standards_cef", "standards_syslog"]:
    try:
        files = dbutils.fs.ls(f"dbfs:{VOLUME_BASE}/{vol}")
        print(f"  {vol}: {len(files)} items")
    except Exception as e:
        print(f"  {vol}: Error - {e}")
