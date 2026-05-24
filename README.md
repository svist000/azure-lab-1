# Azure Security Lab – DVWA + Wazuh SIEM

> **Goal:** Build an Azure security lab with DVWA and Wazuh SIEM, simulate real attacks, and capture alerts with MITRE ATT&CK mapping.

> **Cost:** ~€1 | **Time:** 2–3 hours | **Level:** Junior / beginner in cybersecurity

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Architecture](#2-architecture)
3. [Azure Infrastructure](#3-azure-infrastructure)
4. [Installing DVWA](#4-installing-dvwa)
5. [Installing Wazuh SIEM](#5-installing-wazuh-siem)
6. [Connecting the Wazuh Agent](#6-connecting-the-wazuh-agent)
7. [Simulating Attacks](#7-simulating-attacks)
8. [Analyzing Alerts in Wazuh](#8-analyzing-alerts-in-wazuh)
9. [What I Learned](#9-what-i-learned)
10. [Production Recommendations](#10-production-recommendations)

---

## 1. Prerequisites

- **Azure account** – register at portal.azure.com (a card is required for verification; €1 is charged and returned). You get $200 credit for 30 days.
- **Azure CLI** – install on your local machine
- **macOS/Linux** – this guide is written for macOS; works the same on Linux

### Install Azure CLI (macOS)

```bash
brew install azure-cli
az login
az account show
```

A browser opens – sign in with your Microsoft account.

---

## 2. Architecture

```
[Attacker – local Mac, IP: <YOUR_IP>]
         |
         | (internet)
         ↓
[Azure VNet – lab-vnet 10.0.0.0/16]
[subnet – lab-subnet 10.0.1.0/24]
         |                              |
         ↓                              ↓
[vm-dvwaVMNic]                   [vm-wazuhVMNic]
  ↕ lab-nsg (attached to NIC)      ↕ lab-nsg (attached to NIC)
  inbound rules:                    inbound rules:
  - port 22  → your IP only         - port 22  → your IP only
  - port 80  → your IP only         - port 443 → your IP only
  - internal → 10.0.1.0/24          - internal → 10.0.1.0/24
         |                              |
         ↓                              ↓
[vm-dvwa  10.0.1.4]             [vm-wazuh 10.0.1.5]
Standard_B2as_v2                 Standard_B2as_v2
Ubuntu 22.04                     Ubuntu 22.04
Docker + DVWA                    Wazuh Manager
                                 + Indexer
                                 + Dashboard
         |
         | Wazuh agent → port 1514 (internal VNet)
         ↓
[vm-wazuh – Wazuh Manager]
```

**Why this setup:**
- NSG is attached directly to each VM's **NIC (network interface card)**, not to the subnet – rules apply per-VM, giving more granular control
- Both VMs share the same VNet subnet and communicate over private IPs (10.0.1.x)
- Wazuh agent on vm-dvwa collects Apache logs and forwards them to the manager over the internal network

**NSG on NIC vs NSG on subnet – what's the difference?**

| | NSG on NIC (this lab) | NSG on subnet |
|---|---|---|
| Scope | Applied per VM | Applied to all VMs in the subnet |
| Granularity | Different rules per VM | Same rules for all VMs |
| Use case | Small lab, per-VM control | Larger environments, consistent baseline |
| How to attach | Auto-attached when VM is created with `--nsg` flag | `az network vnet subnet update --network-security-group` |

In this lab, the NSG was automatically attached to each NIC when the VMs were created using the `--nsg` flag in `az vm create`. Azure did not associate it with the subnet – you can verify this in the Azure Portal under **lab-nsg → Subnets** (empty) vs **lab-nsg → Network interfaces** (both VMs listed).

If you wanted to attach the NSG to the subnet instead:
```bash
az network vnet subnet update \
  --resource-group $RG \
  --vnet-name $VNET \
  --name lab-subnet \
  --network-security-group $NSG
```

---

## 3. Azure Infrastructure

### Step 3.1 – Variables

```bash
RG="azure-lab"
LOCATION="polandcentral"
VNET="lab-vnet"
NSG="lab-nsg"
MY_IP=$(curl -s ifconfig.me)
echo "Your IP: $MY_IP"
```

> **Why polandcentral?** Choose the region closest to you to minimize latency. For a lab this size it doesn't matter much – pick the cheapest available region if cost is a priority.

### Step 3.2 – Resource Group and VNet

```bash
az group create --name $RG --location $LOCATION

az network vnet create \
  --resource-group $RG \
  --name $VNET \
  --address-prefix 10.0.0.0/16 \
  --subnet-name lab-subnet \
  --subnet-prefix 10.0.1.0/24

az network nsg create \
  --resource-group $RG \
  --name $NSG
```

### Step 3.3 – NSG Rules (Firewall)

```bash
# SSH – your IP only
az network nsg rule create \
  --resource-group $RG \
  --nsg-name $NSG \
  --name allow-ssh-myip \
  --priority 100 \
  --source-address-prefixes $MY_IP \
  --destination-port-ranges 22 \
  --protocol Tcp \
  --access Allow

# HTTP (DVWA) – your IP only
az network nsg rule create \
  --resource-group $RG \
  --nsg-name $NSG \
  --name allow-http-myip \
  --priority 110 \
  --source-address-prefixes $MY_IP \
  --destination-port-ranges 80 \
  --protocol Tcp \
  --access Allow

# Wazuh dashboard (port 443) – your IP only
az network nsg rule create \
  --resource-group $RG \
  --nsg-name $NSG \
  --name allow-wazuh-myip \
  --priority 120 \
  --source-address-prefixes $MY_IP \
  --destination-port-ranges 443 \
  --protocol Tcp \
  --access Allow

# Internal VM-to-VM communication (Wazuh agent → manager on port 1514)
az network nsg rule create \
  --resource-group $RG \
  --nsg-name lab-nsg \
  --name allow-internal \
  --priority 130 \
  --source-address-prefixes 10.0.1.0/24 \
  --destination-address-prefixes 10.0.1.0/24 \
  --destination-port-ranges "*" \
  --protocol "*" \
  --access Allow
```

### Step 3.4 – VM1 (DVWA)

```bash
az vm create \
  --resource-group $RG \
  --name vm-dvwa \
  --image Ubuntu2204 \
  --size Standard_B2as_v2 \
  --admin-username azureuser \
  --generate-ssh-keys \
  --nsg $NSG \
  --vnet-name $VNET \
  --subnet lab-subnet \
  --public-ip-sku Standard

DVWA_IP=$(az vm show -d -g $RG -n vm-dvwa --query publicIps -o tsv)
echo "DVWA IP: $DVWA_IP"
```

### Step 3.5 – VM2 (Wazuh)

```bash
az vm create \
  --resource-group $RG \
  --name vm-wazuh \
  --image Ubuntu2204 \
  --size Standard_B2as_v2 \
  --admin-username azureuser \
  --generate-ssh-keys \
  --nsg $NSG \
  --vnet-name $VNET \
  --subnet lab-subnet \
  --public-ip-sku Standard

WAZUH_IP=$(az vm show -d -g $RG -n vm-wazuh --query publicIps -o tsv)
echo "Wazuh IP: $WAZUH_IP"
```

> **Why Standard_B2as_v2?** Wazuh manager + OpenSearch indexer requires at least 4 GB RAM. On B1s (1 GB) the indexer fails to start.

### Save money – deallocate VMs when not in use

```bash
# Stop (no CPU/RAM billing)
az vm deallocate --resource-group $RG --name vm-dvwa
az vm deallocate --resource-group $RG --name vm-wazuh

# Start again
az vm start --resource-group $RG --name vm-dvwa
az vm start --resource-group $RG --name vm-wazuh
```

---

## 4. Installing DVWA

### Step 4.1 – Docker on vm-dvwa

```bash
ssh azureuser@$DVWA_IP

sudo apt update && sudo apt install -y docker.io
sudo systemctl enable --now docker
```

### Step 4.2 – Run DVWA with log volume mapping

```bash
sudo docker run -d \
  -p 80:80 \
  --name dvwa \
  -v /var/log/dvwa-apache:/var/log/apache2 \
  vulnerables/web-dvwa

sudo docker ps
exit
```

> **Why `-v /var/log/dvwa-apache:/var/log/apache2`?**  
> The Wazuh agent runs directly on the Ubuntu host OS, not inside the Docker container. Without this volume mount, the agent cannot see Apache logs at all – they are isolated inside the container. The `-v` flag maps the log directory from the container onto the host filesystem so the agent can read them.

> **Forgot the volume on first run?** Remove the container and re-run:
> ```bash
> sudo docker rm dvwa
> # then re-run the docker run command above with the -v flag
> ```

### Step 4.3 – Configure DVWA

1. Open `http://<DVWA_IP>` in your browser
2. Click **Create / Reset Database**
3. Log in: `admin` / `password`
4. Go to **DVWA Security → Security Level → Low → Submit**

![DVWA Security Level set to Low](screenshots/dvwa-security-low.png)

---

## 5. Installing Wazuh SIEM

### Step 5.1 – All-in-one installer

```bash
ssh azureuser@$WAZUH_IP

curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
sudo bash wazuh-install.sh -a
```

> Installation takes 10–15 minutes. At the end it prints credentials – **save them immediately!**
> ```
> User: admin
> Password: <generated password>
> ```

### Step 5.2 – Verify services are running

```bash
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-dashboard
sudo ss -tlnp | grep 443
# Expected: LISTEN 0 511 0.0.0.0:443 ... node
```

### Step 5.3 – Open the dashboard

Navigate to `https://<WAZUH_IP>` in your browser.

> **SSL warning is expected** – Wazuh uses a self-signed certificate generated during installation. Click **Advanced → Proceed**. This is normal in a lab environment.

> **Dashboard not loading immediately?** Wait 1–2 minutes. The Wazuh dashboard is a Node.js app that needs time to fully start after the VM boots.

Log in with `admin` and the password from the installer.

![Wazuh Modules dashboard showing 1 active agent](screenshots/wazuh-modules.png)

---

## 6. Connecting the Wazuh Agent

### Step 6.1 – Install agent on vm-dvwa

```bash
ssh azureuser@$DVWA_IP

# Add GPG key
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | \
  gpg --dearmor | \
  sudo tee /usr/share/keyrings/wazuh.gpg > /dev/null

sudo chmod 644 /usr/share/keyrings/wazuh.gpg

# Add repository
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | \
  sudo tee /etc/apt/sources.list.d/wazuh.list

sudo apt update && sudo apt install -y wazuh-agent
```

> **Important – agent version must match the manager.**  
> If you see `Agent version must be lower or equal to manager version`, your agent is newer than the manager. Check versions:
> ```bash
> /var/ossec/bin/wazuh-agentd --version    # on vm-dvwa
> /var/ossec/bin/wazuh-manager --version   # on vm-wazuh
> ```
> Then install the correct agent version:
> ```bash
> sudo apt remove wazuh-agent -y
> sudo apt install wazuh-agent=4.7.5-1 -y
> ```

### Step 6.2 – Configure the agent

```bash
sudo nano /var/ossec/etc/ossec.conf
```

Find the `<server>` block and set the private IP of vm-wazuh:

```xml
<server>
  <address>10.0.1.5</address>
  <port>1514</port>
</server>
```

### Step 6.3 – Add Apache log monitoring

In the same file, add this block before `</ossec_config>`:

```xml
<localfile>
  <log_format>apache</log_format>
  <location>/var/log/dvwa-apache/access.log</location>
</localfile>
```

### Step 6.4 – Start the agent

```bash
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl restart wazuh-agent
sudo systemctl status wazuh-agent

# Verify connection to manager
sudo tail -f /var/ossec/logs/ossec.log
```

Expected output:
```
wazuh-agentd: INFO: Using agent name as: vm-dvwa
wazuh-agentd: INFO: Connected to the server
```

After 1–2 minutes, `vm-dvwa` appears in the Wazuh dashboard under **Agents** with status **Active**.

---

## 7. Simulating Attacks

For this lab I used **Nikto** – an open-source web vulnerability scanner that runs 8000+ tests against the target.

### Attack – Web Vulnerability Scan (Nikto)

```bash
# Install on local Mac
brew install nikto

# Run the scan
nikto -h http://<DVWA_IP>
```

The scan takes ~10 minutes (8069 requests, 571 seconds). Nikto automatically sends a Shellshock payload in HTTP headers – this triggers a **Level 15 critical alert** in Wazuh.

![Nikto scan finished – 8069 requests in 571 seconds](screenshots/nikto-output.png)

**Nikto findings summary:**
- Apache/2.4.25 – outdated (current: 2.4.66)
- Cookie `PHPSESSID` created without the `httponly` flag – XSS session theft risk
- Missing HTTP security headers: `Content-Security-Policy`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Referrer-Policy`, `Permissions-Policy`
- Directory indexing enabled on `/config/` and `/docs/` – sensitive files publicly accessible
- Exposed `.gitignore` – reveals project directory structure
- Admin login page found at `/login.php`

---

## 8. Analyzing Alerts in Wazuh

### Where to look

```
Wazuh Dashboard → Modules → vm-dvwa → Security Events
→ Time range: May 21, 2026 @ 22:30 → 23:00
```

![Wazuh Security Events – 7768 total alerts, spike during Nikto scan](screenshots/wazuh-security-events.png)

![Top 5 alerts – Shellshock, XSS, Common web attacks, Reconnaissance](screenshots/wazuh-top5-alerts.png)

### Alert 1 – Shellshock CVE-2014-6271 | Rule 31168 | Level 15 (Critical)

![Shellshock Level 15 alerts in Wazuh](screenshots/wazuh-shellshock-alerts.png)

| Field | Value |
|-------|-------|
| Rule ID | 31168 |
| Level | 15 – critical (highest severity, triggers email notification) |
| Description | Shellshock attack detected |
| MITRE ATT&CK | T1068, T1190 |
| Tactic | Privilege Escalation, Initial Access |
| Technique | Exploitation for Privilege Escalation, Exploit Public-Facing Application |
| CVE | CVE-2014-6271 |
| Timestamp | 2026-05-21T20:30:56Z |
| Source IP | `<YOUR_IP>` |

**What happened:**  
Nikto sent a Shellshock payload in the HTTP `Referer` header:
```
() { :; }; echo 93e4r0-cve-2014-6271: true
```
Shellshock (2014) is a critical Bash vulnerability that allows an attacker to execute arbitrary code via specially crafted environment variables. If the server invokes Bash through CGI scripts, the payload executes as a shell command. Nikto still tests for this – and many servers remain unpatched.

---

### Alert 2 – Reconnaissance | Rule 31151 | Level 10 (High)

![Reconnaissance and web scan alerts in Wazuh](screenshots/wazuh-reconnaissance-alerts.png)

| Field | Value |
|-------|-------|
| Rule ID | 31151 |
| Level | 10 – high |
| Description | Multiple web server 400 error codes from same source IP |
| MITRE ATT&CK | T1595.002 |
| Tactic | Reconnaissance |
| Technique | Active Scanning: Vulnerability Scanning |
| Trigger threshold | 14+ HTTP 4xx errors from the same IP within 90 seconds |
| Timestamp | 2026-05-21T20:40:07Z |
| Source IP | `<YOUR_IP>` |

**What happened:**  
Nikto systematically probed the server, generating hundreds of HTTP 404 responses by testing thousands of URL paths. Wazuh rule 31151 fires when the same source IP causes 14+ error responses within 90 seconds – a textbook pattern for automated vulnerability scanning. The rule escalates from rule 31101 (single 400 error) to a Reconnaissance alert with MITRE mapping once the threshold is crossed.

---

### Overall Results

| Metric | Value |
|--------|-------|
| Total alerts | 7768 |
| Level 12+ alerts | 4 |
| Alert groups | `web`, `accesslog`, `attack`, `recon`, `web_scan` |
| Scan duration | 571 seconds (8069 requests) |
| Most critical | Shellshock CVE-2014-6271 – Level 15 |

---

## 9. What I Learned

**Technical:**
- NSG is an Azure L4 firewall – it filters by IP address and port, not packet content
- Docker isolates the filesystem including logs – without volume mapping, the SIEM sees nothing
- Wazuh agent and manager must have compatible versions – the agent cannot be newer than the manager
- Shellshock (2014) is still tested by Nikto – vulnerabilities don't expire, they just get forgotten
- MITRE ATT&CK helps contextualize an attack within the kill chain

**Process:**
- A lab environment is the best way to learn – theory without hands-on practice is not enough
- Every infrastructure decision (VM size, configuration) should have a reason you can articulate
- Debugging is part of every real-world installation – version mismatches, Docker isolation, and timing issues are normal

---

## 10. Production Recommendations

| Lab issue | Production fix |
|-----------|----------------|
| Manual alert response | Wazuh Active Response – automatic IP blocking |
| No WAF | Azure WAF in front of the server |
| Apache 2.4.25 (outdated) | Update to 2.4.66+ |
| Missing HTTP security headers | Add CSP, HSTS, X-Content-Type-Options |
| Directory indexing on /config/ | Disable in Apache configuration |
| Short log retention | Minimum 90 days (PCI DSS requirement) |
| Wazuh 4.7.5 (outdated) | Update to 4.14.5 (current stable) |
| No alerting | Email/Slack notifications for Level 10+ alerts |

---

## Cost

| Item | Cost |
|------|------|
| vm-dvwa Standard_B2as_v2 (~3 hours) | ~€0.30 |
| vm-wazuh Standard_B2as_v2 (~3 hours) | ~€0.50 |
| Public IP × 2 (~3 hours) | ~€0.02 |
| Disks, VNet, NSG | ~€0.20 |
| **Total** | **~€1** |

> Deallocate VMs when not working – `az vm deallocate` stops CPU/RAM billing. You only pay for the managed disk (~€0.02/hour for both VMs combined).

---

## Tech Stack

- [Microsoft Azure](https://azure.microsoft.com) – cloud infrastructure
- [Wazuh 4.7.5](https://wazuh.com) – open-source SIEM/XDR
- [DVWA](https://github.com/digininja/DVWA) – Damn Vulnerable Web Application
- [Nikto](https://github.com/sullo/nikto) – web vulnerability scanner
- [MITRE ATT&CK](https://attack.mitre.org) – attack classification framework
