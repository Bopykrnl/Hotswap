# Potential Missing Authorization in Hyper-V SEV-SNP Firmware Management via HvService

**Product:** Microsoft Windows / Hyper-V  
**Affected component:** `hvservice.sys`, `winhvr.sys`, Hyper-V hypervisor  
**Vulnerability classification:** Potential CWE-862 — Missing Authorization / CWE-863 — Incorrect Authorization  
**Attack vector:** Local user mode via a read-capable device handle  
**Privileges demonstrated:** Non-elevated, UAC-filtered administrator token (`TokenElevationTypeLimited`), using `GENERIC_READ`; a true non-administrator account has not yet been tested  
**Security impact:** Potential unauthorized AMD SEV-SNP firmware management  
**Current status:** Hypervisor firmware update/commit processor reachability confirmed; both update requests fail a zero-capacity check, and commit returns `0x71` from an initialization-prerequisite check with both state fields zero. No firmware change demonstrated  
**Tested OS:** Windows 11 Home Insider Preview, version 26H1, build `28120.3181` (x64; `EditionID=Core`, `InstallationType=Client`)  
**Reporter:** `bopykrnl`  
**VBS:** Running (`VirtualizationBasedSecurityStatus=2`); security service `2` configured and running (Hypervisor-enforced Code Integrity / memory integrity)

## 1. Vulnerability Summary

I identified a potential authorization issue in Microsoft's Hyper-V firmware-management interface exposed through `\\.\HvServiceDevice`.

The device security descriptor permits ordinary users to open the device for reading, while two security-sensitive firmware-management IOCTLs specify `FILE_ANY_ACCESS`:

- `0x223FF1` — `WinHvUpdateSecFw`
- `0x223FEC` — `WinHvCommitSecFwSvn`

Static analysis indicates that these IOCTL handlers invoke `winhvr.sys` firmware-management functions, which subsequently submit Hyper-V hypercalls associated with AMD SEV-SNP firmware update and security-version commitment operations.

The hypervisor checks the calling partition's `CpuManagement` privilege. However, no corresponding authorization check tied to the original Windows user token was identified in the examined firmware dispatch paths.

A **non-elevated process running with a UAC-filtered administrator token** submitted these IOCTLs using a read-only device handle. The available log reports `TokenElevationTypeLimited`; a test from a genuinely non-administrative account is still required to substantiate the stronger standard-user claim.

The concern is that the Windows root partition may act as a confused deputy, allowing a standard user to request firmware-management operations using privileges held by the partition rather than by the initiating process.

**No AMD Secure Processor firmware command acceptance, successful image staging, persistent firmware-state change, or firmware rollback was demonstrated.** The runtime environment is VMware Workstation with nested Hyper-V and no demonstrated SEV-SNP hardware support.

## 2. Security Impact

AMD SEV-SNP firmware participates in enforcing confidential virtual machine security, including guest initialization, platform attestation, and firmware security-version state.

Firmware-update and SVN-commit operations are security-sensitive because they can potentially change the firmware version, the committed rollback state, and the security baseline against which confidential workloads are evaluated.

If a non-administrative Windows process can cause an otherwise permitted firmware update or security-version commitment, the resulting authorization failure could allow an unprivileged caller to change platform security state.

Depending on the firmware and platform configuration, potential consequences could include:

- Unauthorized changes to SEV-SNP firmware versions.
- Reintroduction of previously corrected firmware vulnerabilities through a permitted rollback.
- Unauthorized changes to committed firmware or TCB state.
- Attestation-state changes or confidential-workload availability impact.

These consequences are potential impacts, not outcomes demonstrated by the current PoC.

This finding does not establish arbitrary PSP code execution, arbitrary firmware loading, Windows kernel R/W, VTL1 compromise, or an HVCI bypass.

## 3. Affected Interface

**Device path:**

`\\.\HvServiceDevice`

**Relevant IOCTL definitions:**

| Operation | IOCTL | Transfer method | Required access |
|---|---|---|---|
| Firmware SVN commitment | `0x223FEC` | `METHOD_BUFFERED` | `FILE_ANY_ACCESS` |
| SEV firmware update | `0x223FF1` | `METHOD_IN_DIRECT` | `FILE_ANY_ACCESS` |

By comparison, most other examined Hyper-V management IOCTLs in this driver specify `FILE_WRITE_ACCESS`.

## 4. Device Security Descriptor

The installed driver INF specifies the following device security descriptor:

`D:P(A;;GA;;;SY)(A;;GRGWGX;;;BA)(A;;GR;;;WD)`

This grants:

- SYSTEM: Generic All
- Administrators: Generic Read, Write, and Execute
- Everyone: Generic Read

The DACL grants `GENERIC_READ` to Everyone. The tested **UAC-filtered administrator token** could open `GENERIC_READ` but not `GENERIC_WRITE`; access under a non-administrator-only account remains to be tested.

Because the firmware IOCTLs specify `FILE_ANY_ACCESS`, the I/O manager does not require a write-capable handle for these requests.

The security descriptor does not establish that the firmware operations themselves were intended to be available to standard users.

## 5. Steps to Reproduce

**Environment:**

- Windows: Windows 11 Home Insider Preview 26H1, build `28120.3181` (`CurrentBuild=28120`, `UBR=3181`, x64)
- Windows build lab: `28000.7.amd64fre.br_release_flt.260716-1702` (build-lab metadata; not the installed OS build)
- Hyper-V: Enabled
- VBS: `VirtualizationBasedSecurityStatus=2` (running)
- Configured VBS security services: `{2}`; running security services: `{2}` (HVCI / memory integrity)
- Execution context: Windows inside VMware Workstation with nested Hyper-V
- Account tested: Non-elevated UAC-filtered administrator (`TokenElevationTypeLimited`); true standard-user test is outstanding
- Device: `\\.\HvServiceDevice`

**Steps:**

1. Reproduce under the previously tested non-elevated UAC-filtered account; for stronger authorization evidence, repeat separately under an account with no Administrators membership.
2. Open `\\.\HvServiceDevice` using `CreateFileW` with `GENERIC_READ`.
3. Confirm that the device handle opens successfully.
4. Initial reachability test: call `DeviceIoControl(0x223FF1)` with zero-length input/output and record `122` (`ERROR_INSUFFICIENT_BUFFER`).
5. Subsequent isolated VMware diagnostic: submit the 16-byte update header with `Mode=0` or `1`, `Metadata=0`, `TransferUnit=1`, `PayloadLength=1`, and one byte (`0xAA`) in the MDL-backed secondary buffer. Both returned `0xC0350005`.
6. Submit the existing zero-input `0x223FEC` diagnostic in an authorized disposable environment; this operation may be state-changing on actual supported hardware. The VMware test returned `0xC0350071`.
7. Compare read-only access to a `FILE_WRITE_ACCESS` IOCTL such as `0x22805C`.
8. In the separate Hyper-V WinDbg network session, log the dispatch and the firmware processor return sites, without modifying processor state.

**Observed results:**

| IOCTL | Handle access | Result |
|---|---|---|
| `0x223FF1` | No requested access | `122` — insufficient buffer |
| `0x223FF1` | `GENERIC_READ` | `122` — insufficient buffer |
| `0x223FEC` | No requested access | `0xC0350071` — Hyper-V operation failure |
| `0x223FEC` | `GENERIC_READ` | `0xC0350071` — Hyper-V operation failure |
| `0x22805C` | `GENERIC_READ` | `5` — access denied |
| Device open | `GENERIC_WRITE` | `5` — access denied |
| Device open | `GENERIC_READ | GENERIC_WRITE` | `5` — access denied |

The two firmware IOCTLs were not rejected by the same write-access requirement that prevented execution of the other management IOCTLs.

The firmware-update request reached an insufficient-buffer validation path.

The SVN commit request returned `0xC0350071`. Subsequent live debugging identified its origin as the hypervisor prerequisite function `hv+0x2612B0`, with both gating fields equal to zero (see Section 11).

No successful firmware update or commitment was observed.

## 6. Reverse Engineering — Windows Driver

**Module:** `hvservice.sys`  
**Analysis image base:** `0x140000000`

Relevant functions and locations:

| RVA | Description |
|---|---|
| `0xCAD0` | Device-control dispatcher |
| `0xCD20` | Firmware update handler |
| `0xCD26` | Minimum 16-byte input-header check |
| `0xCD38` | Secondary transfer-length validation |
| `0xCD4B` | IRP MDL processing |
| `0xCD71` | `MmMapLockedPagesSpecifyCache` call |
| `0xCD9F` | Call to `WinHvUpdateSecFw` |
| `0xCDBF` | Call to `WinHvCommitSecFwSvn` |

The firmware-update handler reads a 16-byte request header and obtains the firmware payload through the MDL-backed secondary buffer.

The handler performs buffer validation before invoking `WinHvUpdateSecFw`.

The SVN commitment handler invokes the corresponding imported firmware-management API without requiring a firmware payload.

The identified firmware dispatch paths did not contain an explicit original-caller authorization check equivalent to requiring administrative access.

## 7. Reverse Engineering — Hyper-V Wrapper

**Module:** `winhvr.sys`

Relevant RVAs:

| RVA | Description |
|---|---|
| `0x23C00` | `WinHvUpdateSecFw` |
| `0x4BC0` | `WinHvCommitSecFwSvn` |
| `0x22A0` | Hypercall request setup |
| `0x3670` | Shared hypercall submission |
| `0x8290` | Asynchronous completion wait |

Both firmware APIs construct requests for Hypercall `0x0007`.

The request contains an operation selector at offset `0x18`:

- Selector `2`: Firmware update mode
- Selector `3`: Alternate firmware update mode
- Selector `4`: Firmware security-version commitment

The wrappers process asynchronous completion through the shared wait function when the corresponding pending status is returned.

No explicit check of the initiating Windows process's administrator status was identified in these wrappers.

## 8. Reverse Engineering — Hypervisor

**Module:** `hvax64.exe`

Relevant RVAs:

| RVA | Description |
|---|---|
| `0x2BF4A0` | Hypercall 7 dispatcher |
| `0x2BF624` | Firmware-update hypercall handler |
| `0x216030` | Partition privilege validation |
| `0x36DC50` | Firmware update processing |
| `0x36DA0C` | Firmware SVN commitment processing |
| `0x36DE8F` | Firmware payload staging/copy |
| `0x36CB14` | Firmware command-processing state machine |

The hypervisor checks the partition privilege mask:

`0x0000100000000000`

This corresponds to the Hyper-V `CpuManagement` privilege bit.

The important distinction is that this is a partition-level privilege. It is not equivalent to validating the access token of the original Windows process submitting the IOCTL.

The identified firmware-processing code performs further address, size, and platform-state validation before attempting to process firmware commands.

The analyzed command path appears to correspond to AMD's `SNP_DOWNLOAD_FIRMWARE_EX` and `SNP_COMMIT` firmware operations.

**This analysis establishes the intended call chain, but it does not establish successful command execution on physical AMD SEV-SNP hardware.**

## 9. Suspected Root Cause

The suspected issue is an authorization mismatch between the Windows device interface and the privileged firmware operations executed downstream.

The device grants read access to ordinary users.

The two firmware-management IOCTLs use `FILE_ANY_ACCESS`.

The Windows firmware-dispatch paths do not contain an identified check requiring the original caller to be an administrator or otherwise authorized firmware-management principal.

The Hyper-V privilege check evaluates the root partition's authority rather than the original Windows user's permissions.

Consequently, the presence of the Hyper-V `CpuManagement` privilege may not prevent a lower-privileged Windows process from requesting the operation.

Whether this is a security vulnerability depends on Microsoft's intended authorization policy and whether a firmware-management operation can produce a security-sensitive effect.

## 10. Observed Behavior and Unresolved Impact

**Observed behavior:**

The tested non-elevated filtered-admin process opened a read-only handle and submitted both firmware-management IOCTL codes without being rejected by the I/O manager's write-access enforcement.

The initial zero-length update request returned `122`. Subsequent minimally sized update requests reached `hv+0x36DC50` but returned `0xC0350005` because the hypervisor's allocated transfer capacity was zero. The SVN commitment reached `hv+0x36DA0C` and returned `0xC0350071` after `hv+0x2612B0` returned `0x71` for state `0` and alternate field `0` (see Section 11).

The successful execution of a firmware-management operation remains unverified.

## 11. Confirmed Runtime Evidence — Hypervisor WinDbg (November 22, 2026)

**Primary capture:** `hypervisor_trace_2900_2026-11-22_17-16-31-435.log`. This timestamped log was opened and closed by WinDbg. It includes the initial and final configuration dumps, all 17 enabled breakpoints, the three requests, the complete relevant `uf` disassemblies, and initialization-site `u` disassembly. The earlier `hypervisor_trace_2900_2026-11-22_16-07-45-035.log` is retained as historical corroboration but is not needed to establish the commit prerequisite failure.

**Execution environment:** Windows 11 Home Insider Preview 26H1 build `28120.3181` under VMware Workstation, with nested Hyper-V. Windows kernel KDNET port `50000`; hypervisor debugging port `50001`. `vertarget` reports Microsoft Hypervisor Kernel Version `28000` (4 processors), loaded module `hv` at ``fffff80a`12a00000`` (no symbols); the hypervisor's build identifier and Windows OS servicing build are distinct.

**Breakpoint-confirmed request sequence** (line wrapping added for readability; pointer values retained from the primary capture):

```text
[HYPERCALL 7] CPU=2935800 Selector=4 Request=ffffe70000212000
[PRIVILEGE] Context=ffffe80000002000 Required=0000100000000000 Present=002bb9ff00002fff
[COMMIT ENTRY] Commit processor entered
[COMMIT] State=0 Alternate=0
[PREREQUISITE FAILED] State=0 Alternate=0
[PREREQUISITE RETURN] AX=0x71
[COMMIT RETURN] Status=71

[HYPERCALL 7] CPU=3292152 Selector=2 Request=ffffe70000412000
[UPDATE ENTRY] Mode=0 Length=1 GPA=ffffd500c8bf5a50
[PRIVILEGE] Context=ffffe80000002000 Required=0000100000000000 Present=002bb9ff00002fff
[PROCESSOR ENTRY] Metadata=0 TransferUnit=1 Length=1 Mode=0
[CAPACITY CHECK] Length=1 Capacity=0
[CAPACITY FAILED] Length=1 Capacity=0
[UPDATE RETURN] Status=5

[HYPERCALL 7] CPU=2935800 Selector=3 Request=ffffe70000212000
[UPDATE ENTRY] Mode=1 Length=1 GPA=ffffd500c8c14a50
[PRIVILEGE] Context=ffffe80000002000 Required=0000100000000000 Present=002bb9ff00002fff
[PROCESSOR ENTRY] Metadata=0 TransferUnit=1 Length=1 Mode=1
[CAPACITY CHECK] Length=1 Capacity=0
[CAPACITY FAILED] Length=1 Capacity=0
[UPDATE RETURN] Status=5
```

**Directly established:** The `CpuManagement` partition privilege check (`hv+0x216030`, required mask `0x0000100000000000`) did not block these operations. Commit selector 4 reached `hv+0x36DA0C` and failed at the prerequisite routine `hv+0x2612B0`; its failure instruction `hv+0x2612C2` and subsequent return value `AX=0x71` were both observed. Both firmware updates reached `hv+0x36DC50` and failed at the capacity comparison `hv+0x36DD2E–0x36DD33` because length `1` exceeded capacity `0`.

**Not established:** Execution of `hv+0x36DE8F` (staging copy) or `hv+0x36DEB7` (command processing) in the instrumented requests; AMD PSP acceptance; any persistent firmware-state change; or caller access by a verified non-administrator account.

### Commit prerequisite, directly corroborated by logged disassembly

```asm
hv+0x2612B0  cmp dword ptr [hv+0xB7570],4
hv+0x2612B7  je  hv+0x2612C9
hv+0x2612B9  cmp dword ptr [hv+0xB0CBC],1
hv+0x2612C0  je  hv+0x2612C9
hv+0x2612C2  mov eax,71h
hv+0x2612C7  ret
```

Both globals were `0` before and after the PoC. The commit processor's call at `hv+0x36DA2F` returned `AX=0x71` at `hv+0x36DA34`, so the error was produced internally by Hyper-V **before any demonstrated PSP command submission**. The exact meaning and boot-time producer of these configuration fields is not proven.

## 12. Exact Source of Update Failure: Zero Transfer Capacity

WinDbg read-only memory inspection:

```text
kd> dd hv+0xBA358 L1
fffff80a`12aba358  00000000
kd> dd hv+0xBA350 L8
fffff80a`12aba350  00000000 00000000 00000000 00000001
fffff80a`12aba360  00226000 ffffe800 00000000 00000000
```

The relevant observed/previously reconstructed `hvax64.exe` instructions are:

```asm
hv+0x36DCD4  mov r12d,dword ptr [hv+0xBA358] ; registered page count
hv+0x36DCEE  shl r12d,0Ch                    ; multiply by 4096
hv+0x36DD2E  cmp r15d,r12d                  ; requested bytes vs capacity
hv+0x36DD31  jbe hv+0x36DD70
hv+0x36DD33  lea edi,[rax+5]                ; status 5 path
```

**Observed:** `r15d = 1`, `r12d = 0`; the request is rejected because `1 > 0`. The stored page count itself is zero, not merely a nonzero count that wrapped to zero during the left shift. This explains the update errors in the VMware environment. It does **not** establish why the loader left the count at zero.

## 13. Ghidra Cross-Binary Initialization Trace

These are *static reverse-engineering observations from the previously examined matched binaries*; the loader's original branch decision has not been captured dynamically at boot.

### Hypervisor consumer — `hvax64.exe` (image base `0x140000000`)

| Image RVA | Role |
|---|---|
| `0x36AA46` | Reads configuration page count at `config+0x26A8` |
| `0x36D8D8` | Firmware buffer registration/initialization function |
| `0x36D8FF` | Writes selected page count to `hv+0xBA358` |
| `0x36DC50` | Firmware update processor |

```asm
hv+0x36AA46  mov edx,[rdi+26A8h]
hv+0x36AA4C  test edx,edx
hv+0x36AA4E  je  hv+0x36AA71            ; skips registration if zero
hv+0x36AA50  mov r8d,[rdi+26ACh]
hv+0x36AA57  mov rcx,[rdi+26A0h]
hv+0x36AA5E  call hv+0x36D8D8

hv+0x36D8FF  mov [hv+0xBA358],edx       ; registration page count
```

### Loader producer — `hvloader.dll` (preferred image base `0x180000000`)

| Loader RVA | Role |
|---|---|
| `0x1496C` | Firmware/platform transfer-buffer preparation |
| `0xEE74–0xEE8E` | Select count from loader globals and test zero |
| `0xEEA3` | Writes address to loader block `+0x26A0` |
| `0xEEC7` | Writes page count to loader block `+0x26A8` |
| `0xEED8` | Writes byte count to loader block `+0x26AC` |
| `0x352F0` / `0x35320` | Candidate page-count configuration globals |
| `0x3D980` | Flags controlling which page count is selected |
| `0x3D9A4` / `0x3D99E` | Early preparation guard globals |

```asm
hvloader+0xEE74  mov eax,[hvloader+0x3D980]
hvloader+0xEE7A  mov ecx,[hvloader+0x35320]
hvloader+0xEE80  shr eax,2
hvloader+0xEE85  cmovne ecx,[hvloader+0x352F0]
hvloader+0xEE8C  test ecx,ecx
hvloader+0xEE8E  je  hvloader+0xEEEF   ; no buffer assignment
hvloader+0xEEA3  mov [rbx+26A0h],rax
hvloader+0xEEC7  mov [rax+26A8h],ecx
hvloader+0xEED8  mov [rcx+26ACh],eax
```

Previously inspected guards in `hvloader+0x1496C` include checks of the globals at `+0x3D9A4` and `+0x3D99E`, platform descriptor type, and—on one branch—hardware MSR/firmware-record prerequisites. Some of those tests involve Intel MSRs, indicating that the preparatory machinery is **not proven to be exclusively AMD SNP-specific**.

**Precise causality statement:** The dynamic trace proves `hv+0xBA358` is zero and causes the update error. Static code shows how a zero loader page count skips registration. It remains **unproven which specific loader guard or platform capability produced zero on this boot**. Running under VMware with no exposed SNP firmware interface is the leading environmental explanation, not a debugger-confirmed branch result. These fields are supplied by host boot-time code, not known to be a buffer autonomously allocated and returned by the AMD PSP.

## 14. Security Analysis and Hypotheses

| ID | Hypothesis / observation | Evidence level | Remaining requirement |
|---|---|---|---|
| H001 | Insufficient Windows caller authorization for firmware management | **Potential vulnerability; privileged processor reachability confirmed with non-elevated filtered-admin token** | True non-admin reproduction and intended-policy/impact assessment |
| H002 | Selector 3 bypasses a local hypervisor version-comparison block | **Static control-flow finding; selector 3 entry confirmed** | Demonstrate security consequence; AMD firmware protections may still block rollback |
| H003 | `SNP_COMMIT` can irreversibly advance committed firmware/TCB state | **ABI/design property; Windows commit processor entry confirmed** | Actual successful platform commitment from an unauthorized Windows caller not demonstrated |

The local mode/selector distinction is visible in `hv+0x2BF4A0` (`2` -> update mode 0; `3` -> mode 1). The update processor's version-comparison block at approximately `hv+0x36DDA4–0x36DDCC` is skipped in one mode, but **both live test requests fail at `hv+0x36DD33`, before reaching that comparison**. No AMD firmware signature bypass is established.

The presence of `FILE_ANY_ACCESS` or a partition capability alone is **not automatically a vulnerability**. The question is whether an unauthorized Windows principal can cause a security-sensitive firmware operation. In particular, the physical root partition's privileges are not a substitute for a Windows caller-token policy.

## 15. Linux and AMD Comparative Evidence (External Research)

Linux uses `/dev/sev` and a host-side write-access model for state-changing platform commands. A **November 18, 2026 submitted Linux kernel patch** titled *crypto: ccp: Require a writable file for SNP_COMMIT* adds write-permission enforcement for the commit ioctl. This is a **proposed patch**, not evidence here that it has been merged or backported. It is relevant policy precedent for the Windows question, not proof of shared copied source code or an identical exploitable Windows bug.

AMD's **November 13, 2026 v6 Linux patch series** implements `SNP_DOWNLOAD_FIRMWARE_EX` as a provisional firmware upload, explicitly leaving the commit bit unset so that an administrator may separately issue `SNP_COMMIT`. That Linux implementation allocates host memory for a firmware image and submits its physical address to the PSP. This distinction reinforces that firmware authenticity/rollback verification at the PSP does not, by itself, answer which *OS user* should be authorized to initiate host firmware management.

Sources:

- Linux `SNP_COMMIT` write-permission proposal (2026-11-18): https://lists.openwall.net/linux-kernel/2026/11/18/2027
- AMD Linux `SNP_DOWNLOAD_FIRMWARE_EX` v6 patch (2026-11-13): https://lists.openwall.net/linux-kernel/2026/11/13/2829
- Microsoft IOCTL access guidance: https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/security-issues-for-i-o-control-codes
- AMD SEV-SNP firmware ABI: https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf

No conclusion is drawn that Microsoft copied Linux's implementation. Similar authorization decisions could have arisen independently around the same underlying AMD ABI.

## 16. Artifacts, Tools, and Reproduction Boundaries

**Binary identity (hashes from the analyzed files):**

| Binary | SHA-256 |
|---|---|
| `hvservice.sys` | `cb6571ed6bc46380e6ccead5c9c47da833a0689a18aed2d78cbab24978c842db` |
| `winhvr.sys` | `a375f3953dac5749c01d25a4cffa9ca16012541c8ebffb825091f2a0655764d0` |
| `hvax64.exe` | `593652f860202a6eadab2561ce670f86562b4ba62ae1ba6c4994b50d7d52f7fd` |
| `hvloader.dll` | `720689cbf5160f7c052cdb7f0acb7be8b8e33fc3ae70921f452c8d824a2aac16` |

**Component versions collected from the tested VM:**

| Binary | File version |
|---|---|
| `hvservice.sys` | `10.0.28000.2564` |
| `winhvr.sys` | `10.0.28000.2912` |
| `hvloader.dll` | `10.0.28000.2564` |
| `hvax64.exe` | `10.0.28000.3181` |

These component-version revisions need not equal the OS build, and the SHA-256 hashes above match the analyzed files. The legacy `ProductName` registry string reported `Windows 10 Home`; `DisplayVersion`, `CurrentBuild`, `UBR`, and the actual Windows installation identify this target as Windows 11 26H1.

**Primary live evidence:** `hypervisor_trace_2900_2026-11-22_17-16-31-435.log` (17 breakpoints, complete three-request run and disassembly; timestamped log closed normally).

**Analysis methods:** Ghidra/static x64 disassembly; PE import and IOCTL bitfield analysis; `CreateFileW`/`DeviceIoControl` C++ diagnostic PoC; WinDbg kernel and hypervisor debugging; return-site and validation-branch breakpoints; read-only hypervisor global inspection; public Linux patch and AMD ABI comparison.

**What could be directly viewed/tested:** Live Hyper-V hypercall selector dispatch; partition privilege mask; update and commit processor entry/return; commit prerequisite rejection with both fields zero; normal/alternate update arguments; zero-capacity failure (`1 > 0`); `hv` global page count; static code paths from Windows IOCTL to boot loader producer and hypervisor consumer.

**What could not be tested:** AMD EPYC SEV-SNP host hardware, real PSP firmware command acceptance, signed firmware staging/installation, an irreversible SVN ratchet, actual rollback impact, or whether a physical SNP-capable host would allocate a nonzero transfer buffer with SNP disabled. No HVCI/VTL1 bypass or kernel memory compromise was established.

**Limits of available evidence:** The test used a UAC-filtered administrator token rather than a verified standard-user account. The exact OS build and component versions have been captured and recorded above. No supported physical SEV-SNP hardware was available, so PSP command acceptance and persistent state changes could not be tested. The examined code paths did not reveal an original-user authorization check; this does not exclude enforcement elsewhere.

## 17. AI-Assisted Research Disclosure

The researcher reports use of the following AI models during code review, hypothesis generation, documentation, and investigation planning. Their inclusion is a **research-tool attribution**, not independent verification of the technical findings:

- **ChatGPT 6 — Astra Medium**
- **ChatGPT 5.6 — Luna High**
- **Claude 4.6 — High**

All model-generated interpretations were treated as hypotheses unless supported by binary disassembly, debugger output, user-run diagnostics, or linked primary documentation. The runtime traces and original binaries remain the primary evidence. This report does not claim that each model independently reproduced every finding.

**Disclosure status:** Private security research; no public disclosure of a confirmed exploit.

**Reporter:** `bopykrnl`  
**Date:** November 23, 2026 (research update; replace with actual submission date if later)


## 18. Submitted Evidence Files and Integrity

The following research artifacts were uploaded with this report. SHA-256 values below identify the files in this package, not the four Windows binaries documented in Section 16.

| File | SHA-256 | Purpose |
|---|---|---|
| `hvservice.cpp` | `bb942368f6758d9fc13c1fd4f59517d478794366cb7ff2e8ec72632d889affa8` | Exact source of the three-request user-mode diagnostic; status and token reporting |
| `hvservice.vcxproj` | `9908cc8d5c0318de16eed111c0479ff9de048df600b76e11c09b338c00c509f2` | Visual Studio C++ project, x86/x64 Debug/Release configurations, MSVC v145 |
| `hvservice.vcxproj.filters` | `7946869b6249d0a64a8fec893b3f4a316a63c79a849ad4878347ab90b851962b` | Visual Studio source-file filter |
| `hypervisor_trace_2900_2026-11-22_17-16-31-435.log` | `b568fbd7b193d84a43de7362e0a881268ff73c534b79699430d4201acee30f12` | Primary full WinDbg run with 17 breakpoints, three requests, disassembly and `.logclose` |
| `hypervisor_trace_2900_2026-11-22_16-07-45-035.log` | `7b08018119352460f30e533f1d3903fbb6acef1b8dc335c21bcad0c206a5c50b` | Earlier hypervisor debug capture, preceding the prerequisite breakpoints |

The uploaded `hvservice.cpp` calls `CreateFileW` for `\\.\HvServiceDevice` requesting `GENERIC_READ`, then submits the zero-input commit request followed by two update requests using a 16-byte header and one-byte diagnostic payload (`0xAA`). The source prints `TokenElevation` and `TokenElevationType`; it does not independently verify the absence of membership in the local Administrators group. A source inspection and project-file inspection were performed; successful compilation and execution of this exact uploaded source have not been independently verified by this review. The runtime breakpoint log corroborates the three-operation request sequence, not a source-to-executable cryptographic provenance chain.

The debugger log reports the internal hypervisor version `28000`, while the nested Windows test VM's OS build was reported separately as `28120.3181`. Module-file versions and their SHA-256 hashes are recorded in Section 16. No physical SEV-SNP-capable host was used.
