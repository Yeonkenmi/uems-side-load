# Technical analysis — UEMS-themed staged loader

## TL;DR

A ZIP masquerading as a PDF carries a VHD (Mark-of-the-Web bypass). The VHD holds
a signed Notepad++ updater (`GUP.exe`) that DLL-side-loads a malicious
`libcurl.dll`. The DLL self-elevates, drops a fake root CA, and silently installs
the **genuine, Zoho-signed ManageEngine Endpoint Central (UEMS) agent**, enrolling
the victim into the **attacker's** management server. The endgame is not a custom
RAT binary — it is abuse of a legitimate RMM: once enrolled, the operator can push
and run any software on the host. Stage-1 only loads, elevates, persists, and
installs; it does not touch credentials and has no process-injection code.

## Kill chain

```
Hijacked business chat account
  -> fake payment receipt + "open on your computer"
  -> PDF_UNOUGU_*.zip  (fake PDF)
     -> *.vhd  (MOTW bypass, mounts as a drive)
        -> GUP.exe (signed Notepad++ updater)
           -> side-loads libcurl.dll (fake, 6 exports, RC4 strings)
              -> export Run:         check admin -> self-elevate (UAC)
              -> export RunElevated: beacon + download + install + persist
                 - beacon  https://ccc.kkkog.com/beacon/beacon.php?...&os=win&lang=en
                 - download https://www.kkkkwb.com/y.zip  (stage-2)
                 - install fake root CA (ManageEngineCA)
                 - msiexec /qn install UEMSAgent.msi  (genuine ME agent)
                 - enroll into 43.224.224.26:10087  (attacker's ME server)
                 - persist: Run key "KritaUpdate" + task "\Microsoft\Krita"
```

## Stage 1 — `libcurl.dll` (DLL side-loading)

Genuine `libcurl.dll` exports hundreds of functions; this one exports **6**:

| Export | Purpose |
|---|---|
| `curl_easy_init` / `curl_easy_setopt` / `curl_easy_perform` / `curl_easy_cleanup` | Stubs — only so `GUP.exe` loads it without crashing (camouflage) |
| `Run` | Malicious entry — admin check + self-elevation |
| `RunElevated` | Malicious entry — beacon, download, install, persist (runs as admin) |

All meaningful strings are obfuscated with **RC4** (embedded key, custom
key-schedule) and decrypted at runtime.

### export `Run` — elevation

- Checks for admin. If not elevated:
  `ShellExecuteW(verb="runas", "rundll32.exe", '"<path>\libcurl.dll",RunElevated')`
  → raises a **UAC prompt**, looped up to **300×** (~350 ms apart) = UAC spam until
  the victim clicks *Yes*.
- Also carries ready-to-use **UAC bypasses**: `fodhelper.exe`
  (`HKCU\Software\Classes\ms-settings\shell\open\command` + `DelegateExecute`) and
  `cmstp.exe` — elevation *without* a prompt.

### export `RunElevated` — payload (as admin)

1. **Beacon / fingerprint** — `GetComputerNameA` + OS + language →
   `https://ccc.kkkog.com/beacon/beacon.php?...&os=win&lang=en`.
   This is the only "recon"; no credential or data theft.
2. **Download stage-2** — `https://www.kkkkwb.com/y.zip`
   (WININET `InternetOpenUrlW`, IAT thunk `0x24b135518`, real call `0x24b13b500`
   inside `FUN_24b132430`; also uses `curl.exe`).
3. **Install fake root CA** — `DMRootCA.crt`, `DMRootCA-Server.crt`
   (`CN=ManageEngineCA`) so the victim trusts the attacker's server.
4. **Silent MSI install** —
   `msiexec /i "...\UEMSAgent.msi" /qn TRANSFORMS="...\UEMSAgent.mst" ENABLESILENT=yes REBOOT=ReallySuppress`
5. **Persistence**
   - Run key: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value
     `KritaUpdate` → `rundll32 "...\krita.dat"` (payload disguised as a Krita file).
   - Scheduled task: `schtasks /Create /TN "\Microsoft\Krita" /SC ONLOGON /RL HIGHEST`.

### Capabilities (present / absent)

- **Present:** `CreatePipe` + `CreateProcessW` + `ReadFile` to run and capture
  child processes — `rundll32.exe`, `curl.exe`, `msiexec.exe`, `schtasks.exe`,
  `powershell.exe`.
- **Absent:** no `VirtualAllocEx` / `WriteProcessMemory` / `CreateRemoteThread`
  (no process injection); no credential access.

## Stage 2 — `y.zip`

Contents are a **genuine ManageEngine Endpoint Central agent**, unmodified:

| File | Notes |
|---|---|
| `UEMSAgent.msi` (~63 MB) | Genuine agent, **signed by Zoho**, not tampered |
| `setup.bat` | Vendor installer script |
| `UEMSAgent.mst` | MSI transform |
| `DMRootCA.crt`, `DMRootCA-Server.crt` | Attacker's self-signed root CAs |
| `DCAgentServerInfo.json` | Enrollment config → attacker's server |

**The trick:** the attacker runs their own ManageEngine Endpoint Central server
and enrolls victims into it. With the fake root CA installed, the victim's agent
trusts that server. The operator then has full RMM control — deploy any `.exe`/
`.msi`, run commands — persistent because the agent runs as a Windows service.
Legitimate signed software becomes the backdoor.

## Certificates

- `CN=ManageEngineCA`, `O=Zoho Corporation` — self-signed, created 2026-12-06,
  expires 2051 (spoofs the Zoho/ManageEngine PKI).
- `CN=ManageEngineCA-DS-CA` — SHA-256 `8E1C7DFF3457527A39D85086FF53C306EC3981C205395350…`

## Infrastructure

- `43.224.224.26` TCP **10087** (HTTPS) — attacker's ManageEngine management
  server, hostname `hk2-10118d` (`hk2` ~ Hong Kong region).
- `ccc.kkkog.com` — beacon. `www.kkkkwb.com` / `kkkkwb.com` — stage-2 host.

## Host artifacts

- Dropped: `krita.dat`, `UEMSAgent.msi`, `UEMSAgent.mst`, `DMRootCA.crt`,
  `DMRootCA-Server.crt`.
- Run key value `KritaUpdate`; scheduled task `\Microsoft\Krita`.
- Spawned: `rundll32.exe`, `curl.exe`, `msiexec.exe`, `schtasks.exe`,
  `powershell.exe`.

## Reversing reference

| Item | Value |
|---|---|
| Main payload function | `FUN_24b132430` (~1450 lines pseudocode) |
| `InternetOpenUrlW` IAT thunk | `0x24b135518` |
| Real network call | `0x24b13b500` |
| String crypto | RC4, embedded key, custom key-schedule |
