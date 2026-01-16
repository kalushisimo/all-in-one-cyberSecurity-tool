# All-in-One Cybersecurity Tool

Defensive-only cybersecurity toolkit (CLI-first) — passive recon, non-exploit scanning, fingerprinting, and reporting.

## Quickstart

### Setup (one-time)
```powershell
py -3 -m venv .venv
. .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pytest -q
```

### Help
```powershell
python -m all_in_one_cyber --help
python -m all_in_one_cyber <command> --help
```

### Common commands (dry-run by default)
Passive recon:
```powershell
python -m all_in_one_cyber passive example.com --cert-details --warn-days 30 --output table
```

Scan:
```powershell
python -m all_in_one_cyber scan example.com example.org --workers 4 --timeout 5 --output json --json-file results.json
```

Remediation (dry-run):
```powershell
python -m all_in_one_cyber remediate example.com --webhook https://example.com/webhook
```

Harden suggestions (dry-run):
```powershell
python -m all_in_one_cyber harden --block-ip 203.0.113.5
```

Monitor logs (dry-run):
```powershell
python -m all_in_one_cyber monitor --logfile C:\path\to\auth.log --pattern "Failed password"
# stream via stdin:
Get-Content C:\path\to\auth.log -Wait | python -m all_in_one_cyber monitor --pattern "Failed password"
```

### Applying changes (DANGEROUS — requires admin & explicit guard)
- Interactive apply (prompts for YES):
```powershell
python -m all_in_one_cyber remediate example.com --apply --force
python -m all_in_one_cyber harden --apply --force
```
- Non-interactive (must set guard env var first):
```powershell
$env:ALLINONE_ALLOW_FIREWALL_CHANGES=1
python -m all_in_one_cyber remediate example.com --apply --force
```
Run PowerShell as Administrator.

### Config
Create `all_in_one_cyber_config.json` in the repo or set `ALLINONE_CONFIG` to point to a JSON file. Example:
```json
{
  "warn_days": 30,
  "output": "text",
  "timeout": 5,
  "retries": 2,
  "backoff": 0.5
}
```

Legal / Ethical Notice

Use this tool only on systems you own or have explicit permission to test. The project is intended for defensive and educational use.
