# How to Export a PAN-OS Running Configuration

OpenWatcher's PAN-OS module works by reading a configuration export — a snapshot
of the firewall's running config saved as XML. No direct connection to the firewall
is required at assessment time.

This guide covers every method for getting that file.

---

## What You're Exporting

The file is called `running-config.xml` (or whatever you name it). It contains the
full device configuration: management settings, security policy, security profiles,
network interfaces, zones, and more. It does **not** contain traffic logs or session
state — just configuration.

> **Sensitivity:** This file contains your full security policy and configuration.
> Treat it like a credential. Store it only in secure, access-controlled locations.
> Do not commit it to version control.

---

## Method 1 — Web UI (Recommended for Most Users)

Works on: PAN-OS 8.x and later, standalone firewalls and Panorama-managed devices.

1. Log in to the firewall web UI (`https://<firewall-ip>`)
2. Navigate to **Device > Setup > Operations**
3. Under **Configuration Management**, click **Export Named Configuration Snapshot**
4. In the dialog, select **running-config.xml** from the dropdown
5. Click **OK** — your browser will download the file

> **Tip:** If you don't see `running-config.xml` in the list, use
> **Export Configuration** instead — this exports the current running config directly.

---

## Method 2 — CLI over SSH

Works on: any PAN-OS version with SSH management access.

### Option A: Copy to a remote host via SCP

```bash
# From the firewall CLI (after SSH login):
scp export configuration from running-config.xml to <user>@<host>:<path>

# Example:
scp export configuration from running-config.xml to analyst@10.0.0.50:/tmp/fw01-config.xml
```

### Option B: Capture `show config running` output

```bash
# SSH into the firewall, then:
show config running > /tmp/running-config.xml
```

> **Note:** `show config running` outputs the full XML to stdout.
> If your SSH client supports it, you can pipe it to a local file:
>
> ```bash
> ssh admin@<firewall-ip> "show config running" > fw01-running-config.xml
> ```

---

## Method 3 — XML API (Scriptable / Automated)

Works on: PAN-OS 7.x and later. Useful for automated collection pipelines.

### Step 1: Get an API key

```bash
curl -k -X GET \
  "https://<firewall-ip>/api/?type=keygen&user=<username>&password=<password>"
```

Response:
```xml
<response status="success">
  <result>
    <key>LUFRPT14MW5...</key>
  </result>
</response>
```

### Step 2: Export the configuration

```bash
curl -k -X GET \
  "https://<firewall-ip>/api/?type=export&category=configuration&key=<api-key>" \
  -o running-config.xml
```

> **Security note:** Avoid passing credentials on the command line in production.
> Use an environment variable or a secrets manager, and rotate the API key after use.
> API keys can be generated with least-privilege read-only admin accounts.

---

## Method 4 — Panorama (Centrally Managed Deployments)

If your firewalls are managed by Panorama, you can export from the Panorama UI:

1. Log in to Panorama
2. Navigate to **Panorama > Managed Devices > Summary**
3. Click on the target device name
4. Select **Config** in the device detail panel
5. Click **Export** to download that device's running config

Alternatively, use the Panorama XML API with `target=<device-serial>`:

```bash
curl -k -X GET \
  "https://<panorama-ip>/api/?type=export&category=configuration&target=<serial>&key=<api-key>" \
  -o fw01-running-config.xml
```

---

## Verifying the Export

Before running OpenWatcher, confirm the file is valid:

```bash
# Check it's well-formed XML with the right root element
python3 -c "
import xml.etree.ElementTree as ET
tree = ET.parse('running-config.xml')
root = tree.getroot()
print(f'Root: <{root.tag}>')
print(f'PAN-OS version: {root.get(\"version\", \"unknown\")}')
device = root.find('./devices/entry')
print(f'Hostname: {device.findtext(\"./deviceconfig/system/hostname\", \"not found\")}')
"
```

Expected output:
```
Root: <config>
PAN-OS version: 11.0.2
Hostname: fw01-prod
```

If you see `Root: <response>` instead of `<config>`, the export captured an API
response wrapper rather than the raw config. Re-export using the web UI or add
`&format=xml` to the API request.

---

## Running the Assessment

Once you have the file:

```bash
# Coming in Phase 1 CLI — preview of the interface:
openwatcher run \
  --module panos.cis_benchmark \
  --target /path/to/running-config.xml
```

For now, you can use the parser directly in Python:

```python
from openwatcher.modules.panos.parser import PANOSConfig

config = PANOSConfig.from_file("/path/to/running-config.xml")

print(config.hostname)               # fw01-prod
print(config.pan_os_version)         # 11.0.2
print(config.management_services())  # ManagementServices(http_disabled=True, ...)
print(config.admin_lockout())        # AdminLockout(failed_attempts=5, lockout_time=30)

for rule in config.security_rules():
    if rule.is_any_any:
        print(f"WARNING: any/any/allow rule: {rule.name!r}")
```

---

## Supported PAN-OS Versions

| Version | Status |
|---|---|
| PAN-OS 11.x | Tested |
| PAN-OS 10.x | Tested |
| PAN-OS 9.x | Expected to work |
| PAN-OS 8.x | Expected to work |
| PAN-OS 7.x and below | Not tested — config structure may differ |

If you encounter a parsing error on an older version, open an issue with a
(sanitized) config snippet and the error message.

---

## Sanitizing Configs Before Sharing

If you need to share a config export for debugging or collaboration, strip
sensitive values first:

```bash
# Replace password hashes
sed -i 's/<phash>.*<\/phash>/<phash>REDACTED<\/phash>/g' running-config.xml

# Replace IP addresses (optional, depending on sensitivity)
# Use your preferred tool — sed, Python, or a dedicated XML sanitizer
```

A config sanitizer utility is planned for a future OpenWatcher release.
