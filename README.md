# ManageEngine UEMS-themed loader — IOC

Staged downloader/beacon delivered as a fake PDF. The ZIP carries a VHD
(Mark-of-the-Web bypass); inside, a signed Notepad++ updater (`GUP.exe`)
side-loads a malicious `libcurl.dll`. The DLL exports only 6 stub `curl_*`
functions as camouflage, elevates via UAC bypass, then beacons and pulls a
stage-2 (`y.zip`). Masquerades as a ManageEngine UEMS / Krita updater.

Stage-2 is the **genuine, Zoho-signed ManageEngine Endpoint Central agent**,
silently installed and enrolled into the **attacker's** management server — so a
legitimate RMM becomes the backdoor. Stage-1 only loads, elevates, persists, and
installs; it does not steal credentials and has no process injection.

Full write-up: [`ANALYSIS.md`](ANALYSIS.md).

## Initial access

Delivery abuses a **hijacked legitimate business chat account** (account takeover),
used to message that business's own contacts — so the lure arrives from a trusted
sender, not a stranger. The operator sends a **fake payment receipt** first to
build trust, then pressures the victim to *open the file on a computer — required because the chain is Windows-only — and
attaches the ZIP as a document to print. The account owner is also a victim.

## Samples

| File | Role | SHA-256 |
|---|---|---|
| `PDF_UNOUGU_20261218100105_00177.zip` | Delivery (fake PDF) | `9f17c10bf27bb54db222e234c2f9ea6ba629c40278f320c3136558d79eb630cf` |
| `PDF_UNOUGU_20261218100105_00177.vhd` | VHD inside the ZIP | `63b940a5ca084b9d35df314c32283f2c0dce8b484797b76e4200097a045d7aa1` |
| `GUP.exe` | Legit signed loader (Notepad++ updater) | `eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1` |
| `libcurl.dll` | Malicious side-loaded DLL | `8efdcad1b778799bcdba98979d31631d86079800fbc6fa48027d60119432bd4e` |
| `y.zip` | Stage-2 payload | `c6a47ee0ea8b7c716dace1de86eb2648e1537fe712248f729f88d5c697435abb` |

## Delivery chain

```
ZIP (fake PDF) -> VHD (MOTW bypass) -> mount
  -> GUP.exe (signed) side-loads libcurl.dll (fake, 6 stub exports)
  -> UAC bypass + install root CA
  -> beacon (computername + OS + lang) -> C2
  -> download stage-2 (y.zip)
```

## Network IOCs

| Indicator | Context |
|---|---|
| `https://ccc.kkkog.com/beacon/beacon.php` | Beacon / check-in (`&os=win&lang=en`) |
| `https://www.kkkkwb.com/y.zip` | Stage-2 download |
| `ccc.kkkog.com` | C2 domain |
| `www.kkkkwb.com` / `kkkkwb.com` | C2 domain |
| `43.224.224.26:10087` (TCP/HTTPS) | Attacker ManageEngine mgmt server (host `hk2-10118d`) |

## Host IOCs

- Persistence: Run key `HKCU\…\CurrentVersion\Run` value **`KritaUpdater`**;
  scheduled task **`\Microsoft\Krita`** (`/SC ONLOGON /RL HIGHEST`).
- Dropped: `%APPDATA%\krita.dat`, `UEMSAgent.msi/.mst`, `DMRootCA.crt`,
  `DMRootCA-Server.crt`, `steps.log`, `Agentinstalllog.txt`.
- UAC bypass: `fodhelper.exe` (`Software\Classes\ms-settings\shell\open\command`
  + `DelegateExecute`) and `cmstp.exe`.
- Root CA installed: `CN=ManageEngineCA` / `CN=ManageEngineCA-DS-CA`.
- Masquerade: ManageEngine UEMS / Krita updater.
- `libcurl.dll` (internal `libcurl_1266.dll`) with only 6 exports
  (`Run`, `RunElevated`, + 4 `curl_easy_*` stubs); strings RC4-encrypted
  (key from seed `0xB1`) — see [`tools/rc4_strings.py`](tools/rc4_strings.py).

## MITRE ATT&CK

- T1586.001 — Compromise Accounts (hijacked business chat account)
- T1566.003 — Spearphishing via Service (business-account chat)
- T1566.001 — Spearphishing Attachment
- T1204.002 — User Execution: Malicious File
- T1553.005 — Mark-of-the-Web Bypass (VHD)
- T1574.002 — DLL Side-Loading
- T1548.002 — Abuse Elevation Control: UAC Bypass
- T1553.004 — Install Root Certificate
- T1547.001 / T1053.005 — Persistence (Run key / Scheduled Task)
- T1218.011 / T1218.007 — Signed Binary Proxy: rundll32 / msiexec
- T1059.001 — PowerShell (hidden DownloadData)
- T1105 — Ingress Tool Transfer (curl / PowerShell download of stage-2)
- T1027 — Obfuscated strings (RC4, key from seed 0xB1)

## Detection

YARA rules in [`rules/uems_loader.yar`](rules/uems_loader.yar):

- `fake_libcurl_sideload_dll` — the fake DLL by its export table (`Run` +
  `RunElevated` + curl stubs, exactly 6 exports). Low FP.
- `uems_loader_known_samples` — exact SHA-256 of the 5 chain artifacts.
- `pdf_named_vhd_in_zip_lure` — heuristic for a PDF-named ZIP carrying a VHD.

```
yara rules/uems_loader.yar <file-or-dir>
```

## Remediation

Script: [`remediation/Remove-UemsLoader.ps1`](remediation/Remove-UemsLoader.ps1)
(PowerShell 5.1+, run elevated).

> **An impacted host had the operator's RMM agent + a rogue root CA installed —
> i.e. full, admin-level remote control. Treat it as fully compromised: reimage
> it and rotate every credential used or stored on it.** The script is for
> containment, EDR-assisted cleanup, and lab use; it removes the *known* IOCs but
> cannot guarantee a clean host, because the operator could have deployed anything
> over the RMM channel.

What it removes:

- Persistence — Run value `KritaUpdater`, task `\Microsoft\Krita`.
- The rogue **ManageEngine / Endpoint Central (UEMS) agent** — stops + disables
  the service, then runs its silent uninstall.
- The fake **`ManageEngineCA`** root CA from every machine/user store (Root, CA,
  AuthRoot). *Highest priority — while trusted, the operator's server is trusted.*
- The `fodhelper` UAC-bypass hijack (`HKCU\…\ms-settings\shell`).
- Dropped files (`krita.dat`, `UEMSAgent.*`, `DMRootCA*.crt`, logs, and the
  `GUP.exe` + `libcurl.dll` side-load pair).
- `-Block` — sinkholes the C2 domains (hosts file) and firewalls the mgmt IP.

Run `-DryRun` first to preview; matches are scoped to the IOCs above (CA subject
must contain `Zoho`) to avoid touching a *genuine* ManageEngine deployment —
still, review the dry-run output before applying. Actions are logged to
`%ProgramData%\uems_removal_*.log`.

```powershell
powershell -ExecutionPolicy Bypass -File remediation\Remove-UemsLoader.ps1 -DryRun
powershell -ExecutionPolicy Bypass -File remediation\Remove-UemsLoader.ps1 -Block
```

After remediation: rotate all credentials (local, domain, browser-saved, tokens)
and threat-hunt for anything deployed via the RMM channel.

## Samples access

Live samples are not hosted here. Options:

1. MalShare — look up by any SHA-256 above (stage-1 `libcurl.dll` + delivery ZIP).
2. On request — encrypted bundle `samples.7z`, password `infected`. See `decrypt.sh`.
