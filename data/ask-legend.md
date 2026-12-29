# umber-finch ask prefix legend (20.3155.1)

Windows ask specs (published run): 153 lines. Offline stub run (app.system=4) executed 146 asks.
Ask strings are composed incrementally in VM memory; the host receives `ask` and `arg` as the two ask arguments (joined with `\n` by the harness), e.g. `a|` + `/tmp`, `M` + `89168`.

## Windows

| prefix | #specs | meaning | longest spec in memory |
|---|---:|---|---|
| `f` | 52 | Win32 API call `dll|symbol|args[|outLen[|inLen]]` (bN = buffer slot, g = handle, xHEX = byte literal) | `f|slc|SLGetWindowsInformationDWORD|b8,b0|128|x0000000000000000530065006300750072006900740079002d00530050005000` |
| `v` | 36 | HKLM registry value read `v|key|value` | `v|SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform|KeyManagementServiceName` |
| `k` | 25 | Registry key existence check `k|key` | `k|SYSTEM\CurrentControlSet\Control\CloudDomainJoin\TenantInfo` |
| `single` | 12 | Single-letter platform-dispatched checks: M, P, b, i, j, m, n, o, r, s, u, y; each takes an optional 2nd argument (pid/path). | `` |
| `c` | 7 | Constant / flag-level check by numeric ID | `c|2147483650` |
| `g` | 5 | Win32 API call + cleanup `dll|symbol|args|freeFunc|outLen|inLen` | `g|wtsapi32|WTSQuerySessionInformationW|0,4294967295,25,b0,b8|WTSFreeMemory|20|0` |
| `p` | 3 | TPM / platform attestation structure (`p|PCP_PLATFORM_TYPE|PCP_EKPUB|PCP_SRKPUB`) | `p|PCP_PLATFORM_TYP` |
| `a` | 2 | Filesystem path probe; path arrives as the ask's 2nd argument | `a|/private/var/db/ConfigurationProfiles/Settings/.cloudConfigNoActivationRecord` |
| `h` | 2 | Win32 API call with process handle + out buffer (status/bool result) | `h|kernel32|CheckRemoteDebuggerPresent|g,b0|4` |
| `A` | 1 | Process information query (`A|basic|ntdll|NtQueryInformationProcess|...`, class 60 = command line) | `A|basic|ntdll|NtQueryInformationProcess|g,60,b0,65536,0` |
| `E` | 1 | Environment variable list `E|VAR1,VAR2,...` | `E|XDG_SESSION_ID,XDG_SESSION_TYPE,XDG_CURRENT_DESKTOP,USER,USERNAME,LANG,LC_ALL,LC_TIME,LC_MESSAGES` |
| `K` | 1 | Hosts-file domain lookup `K|hostsPath|csv,of,domains` | `K|SystemRoot/System32/drivers/etc/hosts|claude.ai,claude.com,anthropic.com,hcaptcha.com,challenges.cloudflare.` |
| `V` | 1 | Registry value with enumerated subkey prefix (`V|...\Video\|DriverVersion`) | `V|SYSTEM\CurrentControlSet\Control\Video\|DriverVersion` |
| `d` | 1 | Numeric constant / version query (`d|2954240`) / disk property chain on macOS | `d|/System/Volumes/Data|Protocol Characteristics|Physical Interconnect` |
| `e` | 1 | Export probe / call returning string (`e|ntdll|wine_get_version`) | `e|CoreGraphics/CGSessionCopyCurrentDictionary|CGSSessionScreenIsLocked` |
| `l` | 1 | Registry value enumeration (fonts) / plist read on macOS | `l|/private/var/db/com.apple.xpc.launchd/disabled.plist|com.apple.screensharing` |
| `t` | 1 | Device interface enumeration (`t|cfgmgr32|CM_Get_Device_Interface_ListW|GUID|...`) | `t|cfgmgr32|CM_Get_Device_Interface_ListW|x541e6372a478d011bcf700aa00b7b32a|2703424|2703428|0\` |
| `w` | 1 | WinRT namespace query (`w|Windows.System.Profile.SystemIdentification`) | `w|Windows.System.Profile.SystemIdentification` |

## macOS / Linux spec family (present in the same wasm; selected when `app.system` is darwin/linux)

The offline stub run passed `app.system = 4` (Windows), so this family was **not exercised**; the specs below were decoded from memory only.

| prefix | meaning | longest spec in memory |
|---|---|---|
| `C` | Unix: directory listing (`C|/dev`, `C|/sys`) | `C|/sys` |
| `D` | macOS: directory listing (`D|/Library/LaunchDaemons`) | `D|/Library/LaunchDaemons` |
| `J` | macOS: IORegistry class-match property (`J|AGXAccelerator|vendor-id`) | `J|IOPCIDevice|class-code,vendor-id,device-id` |
| `K` | Unix: hosts-file lookup (`K|/etc/hosts|...`) | `K|SystemRoot/System32/drivers/etc/hosts|claude.ai,claude.com,anthropic.com,hcaptcha.com,challenges.cloudflare.` |
| `M` | macOS: dyld image enumeration (`M|_dyld_get_image_name`) | `M|_dyld_get_image_name` |
| `R` | Unix: recursive directory walk (`R|/sys`, `R|/proc/driver/nvidia/gpus`) | `R|/proc/driver/nvidia/gpus` |
| `a` | Unix: file existence probe (`a|/private/var/db/.AppleSetupDone`) | `a|/private/var/db/ConfigurationProfiles/Settings/.cloudConfigNoActivationRecord` |
| `d` | macOS: IOKit media property chain (`d|/System/Volumes/Data|Device Characteristics|Product Name`) | `d|/System/Volumes/Data|Protocol Characteristics|Physical Interconnect` |
| `e` | macOS: call function and read dictionary key (`e|CoreGraphics/CGSessionCopyCurrentDictionary|CGSSessionScreenIsLocked`) | `e|CoreGraphics/CGSessionCopyCurrentDictionary|CGSSessionScreenIsLocked` |
| `f` | macOS: framework function call (`f|CoreGraphics/CGPreflightScreenCaptureAccess||0`, `f|VideoToolbox/VTIsHardwareDecodeSupported|codec|0`) | `f|VideoToolbox/VTIsHardwareDecodeSupported|1635148593|0` |
| `g` | macOS: generic C function call (`g|CFPreferencesCopyAppValue|key|kCFPreferencesAnyApplication`) | `g|CFPreferencesCopyAppValue|AppleLanguages|kCFPreferencesAnyApplication` |
| `h` | macOS: call with process handle + buffer (`h|proc_pidpath|g,b0,4096|4096`, `h|csops|g,N,b0,len|len`) | `h|proc_pidpath|g,b0,4096|4096` |
| `i` | macOS: IOKit registry property (`i|IOPlatformExpertDevice|IOPlatformUUID`, `i|AppleSmartBattery|CycleCount`, `i|IOHIDSystem|HIDIdleTime`) | `i|IOPlatformExpertDevice|IOPlatformSerialNumber` |
| `l` | macOS: plist read (`l|/Library/Preferences/com.apple.loginwindow.plist|autoLoginUser`) | `l|/private/var/db/com.apple.xpc.launchd/disabled.plist|com.apple.screensharing` |
| `n` | macOS: call returning CFArray, index (`n|Security/SecTrustSettingsCopyCertificates|0`) | `n|Security/SecTrustSettingsCopyCertificates|0,b0` |
| `o` | macOS: IODeviceTree property (`o|IODeviceTree:/chosen|secure-boot|...`) - secure boot / production / SEP status | `o|IODeviceTree:/chosen|effective-production-status-sep` |
| `q` | macOS: Objective-C message chain (`q|DeviceCheck/DCDevice|currentDevice|isSupported|`, `q|LocalAuthentication/LAContext|new|canEvaluatePolicy:error:|1`) | `q|LocalAuthentication/LAContext|new|canEvaluatePolicy:error:|1` |
| `r` | Unix: read file content (`r|/proc/cpuinfo`, `r|/etc/machine-id`, `r|/System/Library/CoreServices/SystemVersion.plist`) | `r|/System/Library/CoreServices/SystemVersion.plist` |
| `s` | macOS: sysctlbyname read (`s|hw.memsize`, `s|kern.hv_vmm_present`, `s|sysctl.proc_translated`) | `s|hw.perflevel0.physicalcpu` |
| `u` | macOS: NSURL volume resource key (`u|/System/Volumes/Data|NSURLVolumeIsEncryptedKey;`) | `u|/System/Volumes/Data|NSURLVolumeIsEncryptedKey` |
| `x` | macOS: extended attribute read (`x|com.apple.quarantine`) | `x|com.apple.quarantine` |
| `y` | macOS: function call + key extraction (`y|SecAssessmentControl|g,b0,0|ui-status`) | `y|SecAssessmentControl|g,b0,0|ui-status` |
| `z` | Unix: readlink (`z|/etc/localtime`) | `z|/etc/localtime` |

Single-letter asks executed on macOS: `M`, `P`, `b`, `i`, `j`, `m`, `n`, `o`, `r`, `s`, `u`, `y` (12 distinct, 12 calls).

## Full macOS/Linux spec list (as found in memory)

- `C|/sys`
- `D|/Library/LaunchDaemons`
- `J|IOPCIDevice|class-code,vendor-id,device-id`
- `K|SystemRoot/System32/drivers/etc/hosts|claude.ai,claude.com,anthropic.com,hcaptcha.com,challenges.cloudflare.com,sentry.io,datadoghq,statsig,stripe.com`
- `M|_dyld_get_image_name`
- `R|/proc/driver/nvidia/gpus`
- `a|/private/var/db/ConfigurationProfiles/Settings/.cloudConfigNoActivationRecord`
- `d|/System/Volumes/Data|Protocol Characteristics|Physical Interconnect`
- `e|CoreGraphics/CGSessionCopyCurrentDictionary|CGSSessionScreenIsLocked`
- `f|slc|SLGetWindowsInformationDWORD|b8,b0|128|x0000000000000000530065006300750072006900740079002d005300500050002d00410063007400690076006100740069006f006e005200650073006500740043006f0075006e007400`
- `g|wtsapi32|WTSQuerySessionInformationW|0,4294967295,25,b0,b8|WTSFreeMemory|20|0`
- `h|kernel32|CheckRemoteDebuggerPresent|g,b0|4`
- `i|IOPlatformExpertDevice|IOPlatformSerialNumber`
- `l|/private/var/db/com.apple.xpc.launchd/disabled.plist|com.apple.screensharing`
- `n|Security/SecTrustSettingsCopyCertificates|0,b0`
- `o|IODeviceTree:/chosen|effective-production-status-sep`
- `q|LocalAuthentication/LAContext|new|canEvaluatePolicy:error:|1`
- `r|/System/Library/CoreServices/SystemVersion.plist`
- `s|hw.perflevel0.physicalcpu`
- `u|/System/Volumes/Data|NSURLVolumeIsEncryptedKey`
- `x|com.apple.quarantine`
- `y|SecAssessmentControl|g,b0,0|ui-status`
- `z|/etc/localtime`
