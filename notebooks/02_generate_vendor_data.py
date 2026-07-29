# Databricks notebook source
# MAGIC %md
# MAGIC # Generate Vendor Security Data - Direct to UC Volumes
# MAGIC
# MAGIC This notebook generates realistic vendor-specific security data directly to UC Volumes.
# MAGIC Run this to populate the landing zones for Vendor LDP ingestion.
# MAGIC
# MAGIC **Sources Generated (22 total):**
# MAGIC - **Cloud (6):** AWS CloudTrail, Azure Activity, O365 Audit, GCP Audit, GuardDuty, Azure Sentinel
# MAGIC - **Endpoint (5):** CrowdStrike EDR, Windows Security, Sysmon, Carbon Black, SentinelOne
# MAGIC - **Identity (5):** Active Directory, Okta, Azure AD, Ping Identity, CyberArk
# MAGIC - **Network (6):** Palo Alto, DNS Logs, Zeek, Cisco ASA, Suricata, NetFlow
# MAGIC
# MAGIC **Output:** Files written to `/Volumes/ice_cyber/cyberanalytics/{cloud,endpoint,identity,network}_raw/`

# COMMAND ----------

# MAGIC %md
# MAGIC ## Configuration

# COMMAND ----------

import json
import os
import random
import uuid
import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Any

# Configuration
CATALOG = "ice_cyber"
SCHEMA = "cyberanalytics"
VOLUME_BASE = f"/Volumes/{CATALOG}/{SCHEMA}"

# Volume paths
CLOUD_VOLUME = f"{VOLUME_BASE}/cloud_raw"
ENDPOINT_VOLUME = f"{VOLUME_BASE}/endpoint_raw"
IDENTITY_VOLUME = f"{VOLUME_BASE}/identity_raw"
NETWORK_VOLUME = f"{VOLUME_BASE}/network_raw"

# Number of events to generate per source
EVENTS_PER_SOURCE = 500

print(f"Target Volumes:")
print(f"  Cloud:    {CLOUD_VOLUME}")
print(f"  Endpoint: {ENDPOINT_VOLUME}")
print(f"  Identity: {IDENTITY_VOLUME}")
print(f"  Network:  {NETWORK_VOLUME}")
print(f"\nEvents per source: {EVENTS_PER_SOURCE}")
print(f"Total: ~{EVENTS_PER_SOURCE * 22:,} events across 22 sources")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Setup - Create Volumes

# COMMAND ----------

# Create volumes if they don't exist
volumes = ["cloud_raw", "endpoint_raw", "identity_raw", "network_raw"]
for vol in volumes:
    spark.sql(f"CREATE VOLUME IF NOT EXISTS {CATALOG}.{SCHEMA}.{vol}")
    print(f"Volume {vol} ready")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Data Pools for Realistic Generation

# COMMAND ----------

# IP addresses pools
INTERNAL_IPS = ["10.0.0." + str(i) for i in range(1, 255)] + \
               ["192.168.1." + str(i) for i in range(1, 255)] + \
               ["172.16.0." + str(i) for i in range(1, 255)]
EXTERNAL_IPS = ["185.220.101.45", "91.121.234.56", "45.33.32.156", "198.51.100.1",
                "203.0.113.50", "94.102.49.190", "5.188.206.123", "192.0.2.100"]
MALICIOUS_IPS = ["185.220.101.45", "45.33.32.156", "94.102.49.190", "5.188.206.123"]

# Domain pools
INTERNAL_DOMAINS = ["corp.company.com", "mail.company.com", "vpn.company.com",
                   "auth.company.com", "dc01.corp.company.com", "sharepoint.company.com"]
MALICIOUS_DOMAINS = ["malware-delivery.xyz", "evil-phishing.net", "crypto-stealer.ru",
                    "fake-microsoft-update.net", "data-exfil.com", "c2-server.io"]
BENIGN_DOMAINS = ["google.com", "microsoft.com", "github.com", "aws.amazon.com",
                 "office365.com", "salesforce.com", "zoom.us", "slack.com"]

# User pools
USERS = ["john.smith", "jane.doe", "mike.johnson", "sarah.williams", "tom.brown",
         "admin", "svc_backup", "svc_monitor", "guest", "contractor1"]
PRIVILEGED_USERS = ["admin", "domain_admin", "root", "svc_backup"]

# Hostname pools
WORKSTATIONS = [f"WS-{dept}-{i:03d}" for dept in ["PROD", "DEV", "FIN", "HR", "IT"] for i in range(1, 20)]
SERVERS = [f"SRV-{role}-{i:02d}" for role in ["WEB", "DB", "APP", "DC", "FILE"] for i in range(1, 5)]

# AWS resources
AWS_SERVICES = ["ec2.amazonaws.com", "s3.amazonaws.com", "iam.amazonaws.com",
                "lambda.amazonaws.com", "rds.amazonaws.com", "cloudtrail.amazonaws.com"]
AWS_ACTIONS = ["DescribeInstances", "CreateUser", "PutObject", "DeleteObject",
               "RunInstances", "StopInstances", "CreateSecurityGroup", "AuthorizeSecurityGroupIngress"]
AWS_REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "ap-northeast-1"]

# Process names
BENIGN_PROCESSES = ["chrome.exe", "outlook.exe", "teams.exe", "code.exe", "explorer.exe",
                   "notepad.exe", "svchost.exe", "services.exe", "lsass.exe"]
SUSPICIOUS_PROCESSES = ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                       "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe"]
MALWARE_INDICATORS = ["mimikatz.exe", "procdump.exe", "psexec.exe", "nc.exe",
                     "whoami.exe", "net.exe", "tasklist.exe", "systeminfo.exe"]

# MITRE ATT&CK
MITRE_TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation",
                "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
                "Collection", "Exfiltration", "Command and Control"]

# COMMAND ----------

# MAGIC %md
# MAGIC ## Helper Functions

# COMMAND ----------

def generate_timestamp(max_age_minutes: int = 60) -> str:
    """Generate a recent timestamp."""
    ts = datetime.now() - timedelta(minutes=random.randint(0, max_age_minutes))
    return ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def write_json_file(volume_path: str, source: str, data: List[Dict]) -> str:
    """Write data to a JSON Lines file in the volume."""
    today = datetime.now()
    date_path = today.strftime("%Y/%m/%d")
    full_dir = f"{volume_path}/{source}/{date_path}"

    os.makedirs(full_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{source}_{timestamp}.json"
    full_path = f"{full_dir}/{filename}"

    content = '\n'.join(json.dumps(record) for record in data) + '\n'
    with open(full_path, 'w') as f:
        f.write(content)

    return full_path

# COMMAND ----------

# MAGIC %md
# MAGIC ## Cloud Data Generators (6 sources)

# COMMAND ----------

def generate_aws_cloudtrail(count: int) -> List[Dict]:
    """Generate AWS CloudTrail events."""
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.15
        event = {
            "eventID": str(uuid.uuid4()),
            "eventTime": generate_timestamp(),
            "eventSource": random.choice(AWS_SERVICES),
            "eventName": random.choice(AWS_ACTIONS),
            "eventType": "AwsApiCall",
            "awsRegion": random.choice(AWS_REGIONS),
            "sourceIPAddress": random.choice(MALICIOUS_IPS if is_suspicious else INTERNAL_IPS + EXTERNAL_IPS[:3]),
            "userAgent": f"aws-sdk-python/{random.randint(1,3)}.{random.randint(0,9)}.{random.randint(0,99)}",
            "userIdentity": {
                "type": "IAMUser" if random.random() > 0.3 else "AssumedRole",
                "principalId": f"AIDA{uuid.uuid4().hex[:16].upper()}",
                "arn": f"arn:aws:iam::123456789012:user/{random.choice(USERS)}",
                "accountId": "123456789012",
                "userName": random.choice(PRIVILEGED_USERS if is_suspicious else USERS)
            },
            "requestParameters": json.dumps({"key": "value"}),
            "responseElements": json.dumps({"status": "success"}),
            "errorCode": "AccessDenied" if is_suspicious and random.random() < 0.3 else None,
        }
        events.append(event)
    return events

def generate_azure_activity(count: int) -> List[Dict]:
    """Generate Azure Activity Log events."""
    operations = ["Microsoft.Compute/virtualMachines/write", "Microsoft.Storage/storageAccounts/write",
                 "Microsoft.Network/networkSecurityGroups/securityRules/write"]
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.12
        event = {
            "correlationId": str(uuid.uuid4()),
            "time": generate_timestamp(),
            "category": random.choice(["Administrative", "Security", "ServiceHealth"]),
            "operationName": random.choice(operations),
            "status": random.choice(["Succeeded", "Failed"]) if is_suspicious else "Succeeded",
            "level": random.choice(["Informational", "Warning", "Error"]),
            "resourceId": f"/subscriptions/{uuid.uuid4()}/resourceGroups/prod-rg/providers/Microsoft.Compute/virtualMachines/vm-01",
            "caller": f"{random.choice(USERS)}@company.com",
            "callerIpAddress": random.choice(MALICIOUS_IPS if is_suspicious else INTERNAL_IPS),
        }
        events.append(event)
    return events

def generate_o365_audit(count: int) -> List[Dict]:
    """Generate Office 365 audit log events."""
    operations = ["UserLoggedIn", "FileAccessed", "FileDownloaded", "FileUploaded", "MailItemsAccessed"]
    workloads = ["AzureActiveDirectory", "SharePoint", "Exchange", "OneDrive"]
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.1
        event = {
            "Id": str(uuid.uuid4()),
            "CreationTime": generate_timestamp(),
            "Workload": random.choice(workloads),
            "Operation": random.choice(operations),
            "ResultStatus": "Failed" if is_suspicious and random.random() < 0.4 else "Succeeded",
            "UserId": f"{random.choice(USERS)}@company.com",
            "ClientIP": random.choice(MALICIOUS_IPS if is_suspicious else INTERNAL_IPS + EXTERNAL_IPS[:2]),
        }
        events.append(event)
    return events

def generate_gcp_audit(count: int) -> List[Dict]:
    """Generate GCP Cloud Audit logs."""
    services = ["compute.googleapis.com", "storage.googleapis.com", "iam.googleapis.com"]
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.1
        event = {
            "insertId": str(uuid.uuid4()),
            "logName": f"projects/security-project/logs/cloudaudit.googleapis.com%2Factivity",
            "protoPayload": {
                "serviceName": random.choice(services),
                "authenticationInfo": {"principalEmail": f"{random.choice(USERS)}@company.com"},
                "requestMetadata": {"callerIp": random.choice(MALICIOUS_IPS if is_suspicious else EXTERNAL_IPS)},
            },
            "receiveTimestamp": generate_timestamp(),
            "severity": "WARNING" if is_suspicious else "INFO"
        }
        events.append(event)
    return events

def generate_aws_guardduty(count: int) -> List[Dict]:
    """Generate AWS GuardDuty findings."""
    finding_types = ["Recon:EC2/PortProbeUnprotectedPort", "UnauthorizedAccess:EC2/SSHBruteForce",
                    "Trojan:EC2/DNSDataExfiltration", "CryptoCurrency:EC2/BitcoinTool.B!DNS"]
    events = []
    for _ in range(count):
        severity = random.choice([2, 5, 8])
        event = {
            "id": str(uuid.uuid4()),
            "schemaVersion": "2.0",
            "accountId": "123456789012",
            "region": random.choice(AWS_REGIONS),
            "type": random.choice(finding_types),
            "severity": severity,
            "title": f"GuardDuty Finding - Severity {severity}",
            "createdAt": generate_timestamp(),
            "resource": {"resourceType": "Instance", "instanceDetails": {"instanceId": f"i-{uuid.uuid4().hex[:17]}"}},
        }
        events.append(event)
    return events

def generate_azure_sentinel(count: int) -> List[Dict]:
    """Generate Azure Sentinel incidents."""
    incident_types = ["Malware", "Suspicious Activity", "Failed Login Attempts", "Data Exfiltration"]
    events = []
    for _ in range(count):
        event = {
            "incidentId": str(uuid.uuid4()),
            "incidentNumber": random.randint(10000, 99999),
            "title": f"{random.choice(incident_types)} detected",
            "severity": random.choice(["Low", "Medium", "High", "Critical"]),
            "status": random.choice(["New", "Active", "Closed"]),
            "createdTimeUtc": generate_timestamp(),
            "alertsCount": random.randint(1, 10),
            "tactics": [random.choice(MITRE_TACTICS)],
        }
        events.append(event)
    return events

# COMMAND ----------

# MAGIC %md
# MAGIC ## Endpoint Data Generators (5 sources)

# COMMAND ----------

def generate_crowdstrike_edr(count: int) -> List[Dict]:
    """Generate CrowdStrike EDR events."""
    event_types = ["ProcessRollup2", "NetworkConnectIP", "DnsRequest", "FileWritten", "Detection"]
    events = []
    for _ in range(count):
        is_detection = random.random() < 0.08
        is_suspicious = random.random() < 0.2
        process = random.choice(SUSPICIOUS_PROCESSES if is_suspicious else BENIGN_PROCESSES)
        tactic = random.choice(MITRE_TACTICS) if is_detection else None
        technique = f"T1{random.randint(1000, 1600)}" if is_detection else None
        parent_process = random.choice(BENIGN_PROCESSES) if is_suspicious else None
        event = {
            "metadata": {"eventType": "Detection" if is_detection else random.choice(event_types[:-1])},
            "event": {
                "eventId": str(uuid.uuid4()),
                "Timestamp": generate_timestamp(),
                "ComputerName": random.choice(WORKSTATIONS),
                "UserName": random.choice(USERS),
                "FileName": process,
                "ParentBaseFileName": parent_process,
                "CommandLine": f"{process} /c whoami" if is_suspicious else process,
                "SHA256HashData": hashlib.sha256(str(random.random()).encode()).hexdigest(),
                "Severity": random.choice(["Critical", "High", "Medium"]) if is_detection else "Informational",
                "Tactic": tactic,
                "Technique": technique,
            }
        }
        events.append(event)
    return events

def generate_windows_security(count: int) -> List[Dict]:
    """Generate Windows Security events."""
    event_ids = {4624: "Successful Logon", 4625: "Failed Logon", 4634: "Logoff", 4672: "Special Privileges"}
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.15
        event_id = random.choice([4625, 4672] if is_suspicious else list(event_ids.keys()))
        event = {
            "EventID": event_id,
            "TimeCreated": generate_timestamp(),
            "Computer": random.choice(WORKSTATIONS + SERVERS),
            "Channel": "Security",
            "EventData": {
                "SubjectUserName": random.choice(USERS),
                "TargetUserName": random.choice(PRIVILEGED_USERS if is_suspicious else USERS),
                "IpAddress": random.choice(MALICIOUS_IPS if is_suspicious else INTERNAL_IPS),
                "LogonType": random.choice([2, 3, 10]) if event_id in [4624, 4625] else None,
                "ProcessName": random.choice(SUSPICIOUS_PROCESSES if is_suspicious else BENIGN_PROCESSES) if event_id in [4672, 4688] else None,
            }
        }
        events.append(event)
    return events

def generate_sysmon(count: int) -> List[Dict]:
    """Generate Sysmon events."""
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.18
        event_id = random.choice([1, 3, 11, 22])
        process = random.choice(SUSPICIOUS_PROCESSES if is_suspicious else BENIGN_PROCESSES)
        event = {
            "EventID": event_id,
            "UtcTime": generate_timestamp(),
            "Computer": random.choice(WORKSTATIONS),
            "ProcessGuid": "{" + str(uuid.uuid4()).upper() + "}",
            "Image": f"C:\\Windows\\System32\\{process}",
            "CommandLine": f"{process} -encodedCommand {hashlib.md5(str(random.random()).encode()).hexdigest()}" if is_suspicious else process,
            "User": f"CORP\\{random.choice(USERS)}",
            "Hashes": f"SHA256={hashlib.sha256(str(random.random()).encode()).hexdigest()}",
            "DestinationIp": random.choice(MALICIOUS_IPS if is_suspicious else EXTERNAL_IPS) if event_id == 3 else None,
        }
        events.append(event)
    return events

def generate_carbon_black(count: int) -> List[Dict]:
    """Generate VMware Carbon Black EDR alerts."""
    alert_types = ["CB_ANALYTICS", "WATCHLIST", "DEVICE_CONTROL", "INTRUSION_DETECTION"]
    events = []
    for _ in range(count):
        is_threat = random.random() < 0.15
        process = random.choice(SUSPICIOUS_PROCESSES if is_threat else BENIGN_PROCESSES)
        event = {
            "alert_id": str(uuid.uuid4()),
            "type": random.choice(alert_types),
            "severity": random.randint(1, 10),
            "device_name": random.choice(WORKSTATIONS),
            "device_username": f"CORP\\{random.choice(USERS)}",
            "process_name": process,
            "process_sha256": hashlib.sha256(str(random.random()).encode()).hexdigest(),
            "create_time": generate_timestamp(),
        }
        events.append(event)
    return events

def generate_sentinelone(count: int) -> List[Dict]:
    """Generate SentinelOne threat events."""
    threat_types = ["Malware", "Exploit", "Ransomware", "PUP", "Suspicious"]
    events = []
    for _ in range(count):
        is_threat = random.random() < 0.12
        event = {
            "id": str(uuid.uuid4()),
            "threatId": str(uuid.uuid4()),
            "agentComputerName": random.choice(WORKSTATIONS),
            "threatName": f"Trojan.Generic" if is_threat else None,
            "classification": random.choice(threat_types) if is_threat else "Benign",
            "mitigationStatus": random.choice(["mitigated", "not_mitigated"]),
            "fileHash": hashlib.sha256(str(random.random()).encode()).hexdigest(),
            "createdAt": generate_timestamp(),
        }
        events.append(event)
    return events

# COMMAND ----------

# MAGIC %md
# MAGIC ## Identity Data Generators (5 sources)

# COMMAND ----------

def generate_active_directory(count: int) -> List[Dict]:
    """Generate Active Directory security events."""
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.12
        event_type = random.choice(["Logon", "LogonFailure", "PasswordChange", "GroupMembership"])
        event = {
            "EventID": {"Logon": 4624, "LogonFailure": 4625, "PasswordChange": 4723, "GroupMembership": 4728}.get(event_type, 4624),
            "TimeGenerated": generate_timestamp(),
            "DomainController": random.choice(["DC-PROD-01", "DC-PROD-02"]),
            "EventType": event_type,
            "AccountName": random.choice(PRIVILEGED_USERS if is_suspicious else USERS),
            "SourceIP": random.choice(MALICIOUS_IPS if is_suspicious else INTERNAL_IPS),
            "Status": "Failure" if "Failure" in event_type else "Success",
        }
        events.append(event)
    return events

def generate_okta(count: int) -> List[Dict]:
    """Generate Okta System Log events."""
    event_types = ["user.session.start", "user.session.end", "user.authentication.auth_via_mfa", "user.account.lock"]
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.1
        outcome = "FAILURE" if is_suspicious and random.random() < 0.4 else "SUCCESS"
        event = {
            "uuid": str(uuid.uuid4()),
            "published": generate_timestamp(),
            "eventType": random.choice(event_types),
            "severity": "WARN" if is_suspicious else "INFO",
            "outcome": {"result": outcome},
            "actor": {"displayName": random.choice(USERS), "alternateId": f"{random.choice(USERS)}@company.com"},
            "client": {
                "ipAddress": random.choice(MALICIOUS_IPS if is_suspicious else INTERNAL_IPS),
                "geographicalContext": {"country": random.choice(["Russia", "China"]) if is_suspicious else "United States"}
            },
        }
        events.append(event)
    return events

def generate_azure_ad(count: int) -> List[Dict]:
    """Generate Azure AD sign-in logs."""
    events = []
    for _ in range(count):
        is_risky = random.random() < 0.1
        event = {
            "id": str(uuid.uuid4()),
            "createdDateTime": generate_timestamp(),
            "userPrincipalName": f"{random.choice(USERS)}@company.onmicrosoft.com",
            "appDisplayName": random.choice(["Microsoft Office 365", "Azure Portal", "Microsoft Teams"]),
            "ipAddress": random.choice(MALICIOUS_IPS if is_risky else EXTERNAL_IPS),
            "riskLevelAggregated": "high" if is_risky else "none",
            "status": {"errorCode": 50126 if is_risky else 0},
            "location": {"countryOrRegion": "RU" if is_risky else "US"}
        }
        events.append(event)
    return events

def generate_ping_identity(count: int) -> List[Dict]:
    """Generate Ping Identity/PingFederate audit logs."""
    events = []
    for _ in range(count):
        is_failed = random.random() < 0.08
        event = {
            "id": str(uuid.uuid4()),
            "recorded": generate_timestamp(),
            "type": "AUTHENTICATION",
            "actors": [{"id": f"{random.choice(USERS)}@company.com", "type": "USER"}],
            "action": {"type": "SSO", "status": "FAILURE" if is_failed else "SUCCESS"},
            "targets": [{"id": random.choice(["Salesforce", "ServiceNow", "Workday"]), "type": "APPLICATION"}],
            "client": {"ipAddress": random.choice(EXTERNAL_IPS)},
        }
        events.append(event)
    return events

def generate_cyberark(count: int) -> List[Dict]:
    """Generate CyberArk Privileged Access Security logs."""
    operations = ["Logon", "Connect", "PSMConnect", "Retrieve Password", "Update Password"]
    events = []
    for _ in range(count):
        is_sensitive = random.random() < 0.2
        event = {
            "id": str(uuid.uuid4()),
            "timestamp": generate_timestamp(),
            "username": random.choice(PRIVILEGED_USERS if is_sensitive else USERS),
            "sourceAddress": random.choice(INTERNAL_IPS),
            "operation": random.choice(operations),
            "safeName": random.choice(["IT-Admins", "DB-Admins", "Root-Accounts"]),
            "targetAddress": random.choice(SERVERS),
            "status": "Success",
        }
        events.append(event)
    return events

# COMMAND ----------

# MAGIC %md
# MAGIC ## Network Data Generators (6 sources)

# COMMAND ----------

def generate_palo_alto(count: int) -> List[Dict]:
    """Generate Palo Alto firewall logs."""
    applications = ["web-browsing", "ssl", "dns", "smtp", "ssh", "unknown-tcp"]
    events = []
    for _ in range(count):
        is_threat = random.random() < 0.08
        is_blocked = is_threat or random.random() < 0.05
        event = {
            "log_id": str(uuid.uuid4()),
            "receive_time": generate_timestamp(),
            "type": "THREAT" if is_threat else "TRAFFIC",
            "src": random.choice(INTERNAL_IPS),
            "dst": random.choice(MALICIOUS_IPS if is_threat else EXTERNAL_IPS + INTERNAL_IPS[:5]),
            "sport": random.randint(1024, 65535),
            "dport": random.choice([80, 443, 53, 22, 8080, 4444, 3389]),
            "app": random.choice(applications),
            "action": "deny" if is_blocked else "allow",
            "bytes_sent": random.randint(100, 1000000),
            "severity": random.choice(["critical", "high", "medium"]) if is_threat else "informational",
            "threat_name": random.choice(["Suspicious-Outbound", "C2-Beacon", "Malware-Callback", "Exploit-Kit", "Brute-Force"]) if is_threat else None
        }
        events.append(event)
    return events

def generate_dns_logs(count: int) -> List[Dict]:
    """Generate DNS query logs."""
    query_types = ["A", "AAAA", "CNAME", "MX", "TXT"]
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.1
        domain = random.choice(MALICIOUS_DOMAINS if is_suspicious else BENIGN_DOMAINS + INTERNAL_DOMAINS)
        event = {
            "query_id": str(uuid.uuid4()),
            "timestamp": generate_timestamp(),
            "client_ip": random.choice(INTERNAL_IPS),
            "query_name": domain,
            "query_type": random.choice(query_types),
            "response_code": "NXDOMAIN" if is_suspicious and random.random() < 0.3 else "NOERROR",
            "server_ip": random.choice(EXTERNAL_IPS),
        }
        events.append(event)
    return events

def generate_zeek_conn(count: int) -> List[Dict]:
    """Generate Zeek/Bro connection logs."""
    protocols = ["tcp", "udp", "icmp"]
    services = ["http", "ssl", "dns", "ssh", "smtp", "-"]
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.12
        event = {
            "uid": f"C{uuid.uuid4().hex[:16]}",
            "ts": generate_timestamp(),
            "id.orig_h": random.choice(INTERNAL_IPS),
            "id.orig_p": random.randint(1024, 65535),
            "id.resp_h": random.choice(MALICIOUS_IPS if is_suspicious else EXTERNAL_IPS),
            "id.resp_p": random.choice([80, 443, 53, 22, 4444, 8080]),
            "proto": random.choice(protocols),
            "service": random.choice(services),
            "orig_bytes": random.randint(0, 1000000),
            "resp_bytes": random.randint(0, 1000000),
        }
        events.append(event)
    return events

def generate_cisco_asa(count: int) -> List[Dict]:
    """Generate Cisco ASA firewall logs."""
    events = []
    for _ in range(count):
        is_denied = random.random() < 0.15
        event = {
            "timestamp": generate_timestamp(),
            "device_id": f"ASA-{random.choice(['EDGE', 'DMZ', 'CORE'])}-01",
            "message_id": random.choice(["106015", "106023", "302013"]),
            "action": "Deny" if is_denied else "Built",
            "protocol": random.choice(["TCP", "UDP", "ICMP"]),
            "src_ip": random.choice(EXTERNAL_IPS if is_denied else INTERNAL_IPS),
            "dst_ip": random.choice(INTERNAL_IPS if is_denied else EXTERNAL_IPS),
            "dst_port": random.choice([22, 80, 443, 3389, 445]),
        }
        events.append(event)
    return events

def generate_suricata(count: int) -> List[Dict]:
    """Generate Suricata IDS/IPS alerts."""
    categories = ["Attempted Administrator Privilege Gain", "Web Application Attack", "Potentially Bad Traffic"]
    events = []
    for _ in range(count):
        severity = random.randint(1, 3)
        event = {
            "timestamp": generate_timestamp(),
            "flow_id": random.randint(1000000000, 9999999999),
            "event_type": "alert",
            "src_ip": random.choice(EXTERNAL_IPS),
            "dest_ip": random.choice(INTERNAL_IPS),
            "dest_port": random.choice([80, 443, 22, 3389]),
            "proto": random.choice(["TCP", "UDP"]),
            "alert": {
                "action": random.choice(["allowed", "blocked"]),
                "signature_id": random.randint(2000000, 2999999),
                "signature": f"ET MALWARE Generic Activity",
                "category": random.choice(categories),
                "severity": severity
            },
        }
        events.append(event)
    return events

def generate_netflow(count: int) -> List[Dict]:
    """Generate NetFlow/IPFIX records."""
    events = []
    for _ in range(count):
        is_suspicious = random.random() < 0.08
        event = {
            "timestamp": generate_timestamp(),
            "version": 9,
            "src_addr": random.choice(INTERNAL_IPS),
            "dst_addr": random.choice(MALICIOUS_IPS if is_suspicious else EXTERNAL_IPS),
            "src_port": random.randint(1024, 65535),
            "dst_port": random.choice([80, 443, 53, 22, 4444] if is_suspicious else [80, 443, 53]),
            "protocol": random.choice([6, 17]),
            "bytes": random.randint(100, 10000000),
            "packets": random.randint(1, 10000),
        }
        events.append(event)
    return events

# COMMAND ----------

# MAGIC %md
# MAGIC ## Generate All Vendor Data

# COMMAND ----------

# Source generators mapping
SOURCE_GENERATORS = {
    # Cloud (6 sources)
    "aws_cloudtrail": (CLOUD_VOLUME, generate_aws_cloudtrail),
    "azure_activity": (CLOUD_VOLUME, generate_azure_activity),
    "o365_audit": (CLOUD_VOLUME, generate_o365_audit),
    "gcp_audit": (CLOUD_VOLUME, generate_gcp_audit),
    "aws_guardduty": (CLOUD_VOLUME, generate_aws_guardduty),
    "azure_sentinel": (CLOUD_VOLUME, generate_azure_sentinel),
    # Endpoint (5 sources)
    "crowdstrike_edr": (ENDPOINT_VOLUME, generate_crowdstrike_edr),
    "windows_security": (ENDPOINT_VOLUME, generate_windows_security),
    "sysmon": (ENDPOINT_VOLUME, generate_sysmon),
    "carbon_black": (ENDPOINT_VOLUME, generate_carbon_black),
    "sentinelone": (ENDPOINT_VOLUME, generate_sentinelone),
    # Identity (5 sources)
    "active_directory": (IDENTITY_VOLUME, generate_active_directory),
    "okta": (IDENTITY_VOLUME, generate_okta),
    "azure_ad": (IDENTITY_VOLUME, generate_azure_ad),
    "ping_identity": (IDENTITY_VOLUME, generate_ping_identity),
    "cyberark": (IDENTITY_VOLUME, generate_cyberark),
    # Network (6 sources)
    "palo_alto": (NETWORK_VOLUME, generate_palo_alto),
    "dns_logs": (NETWORK_VOLUME, generate_dns_logs),
    "zeek_conn": (NETWORK_VOLUME, generate_zeek_conn),
    "cisco_asa": (NETWORK_VOLUME, generate_cisco_asa),
    "suricata": (NETWORK_VOLUME, generate_suricata),
    "netflow": (NETWORK_VOLUME, generate_netflow),
}

print(f"Generating {EVENTS_PER_SOURCE} events for each of {len(SOURCE_GENERATORS)} sources...")
print("=" * 60)

generated_files = {}
total_events = 0

for source, (volume, generator) in SOURCE_GENERATORS.items():
    data = generator(EVENTS_PER_SOURCE)
    file_path = write_json_file(volume, source, data)
    generated_files[source] = file_path
    total_events += len(data)
    print(f"  {source}: {len(data)} events -> {file_path}")

print("=" * 60)
print(f"Total: {total_events:,} events across {len(generated_files)} sources")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Summary

# COMMAND ----------

print("\n" + "=" * 70)
print("VENDOR DATA GENERATION COMPLETE")
print("=" * 70)
print(f"\nGenerated {total_events:,} events across {len(SOURCE_GENERATORS)} sources")
print(f"\nBreakdown by category:")
print(f"  Cloud:    6 sources ({EVENTS_PER_SOURCE * 6:,} events)")
print(f"  Endpoint: 5 sources ({EVENTS_PER_SOURCE * 5:,} events)")
print(f"  Identity: 5 sources ({EVENTS_PER_SOURCE * 5:,} events)")
print(f"  Network:  6 sources ({EVENTS_PER_SOURCE * 6:,} events)")
print(f"\nVolume locations:")
print(f"  {CLOUD_VOLUME}")
print(f"  {ENDPOINT_VOLUME}")
print(f"  {IDENTITY_VOLUME}")
print(f"  {NETWORK_VOLUME}")
print("\nData is ready for Vendor LDP ingestion!")
