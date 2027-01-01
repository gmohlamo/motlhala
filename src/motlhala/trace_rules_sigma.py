"""Granular MITRE ATT&CK / Atomic Red Team / SigmaHQ rule library for `motlhala trace`.

Every FindingRule registered here includes:
- A granular rule ID prefixed with `art_` (Atomic Red Team) or `sigma_` (SigmaHQ)
- Exact MITRE ATT&CK technique / sub-technique IDs in `tags`
- A `prefilter` tuple of lowercase literal substrings checked via C-speed `in`
  before regex evaluation so 130+ rules scan large logs faster than un-prefiltered rules.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .trace_rules import RuleRegistry


def register_atomic_and_sigma_rules(reg: "RuleRegistry") -> None:
    """Register granular Atomic Red Team & SigmaHQ finding rules and multi-step sequences."""
    from .trace_rules import FindingRule, SequenceRule, SequenceStep

    def _add(rule: FindingRule) -> None:
        reg.add_finding_rule(rule)

    # ==================================================================
    # 1. Execution & LOLBins (18 rules, category="execution")
    # ==================================================================
    _add(FindingRule(
        id="art_t1218_005_mshta",
        name="MSHTA Remote/Script Execution (T1218.005)",
        category="execution",
        severity="high",
        description="mshta.exe invoking remote URLs, inline vbscript/javascript, .hta files, or UNC paths.",
        prefilter=("mshta",),
        patterns=(
            r"\bmshta(?:\.exe)?\b[^\n]*(?:https?://|vbscript:|javascript:|\.hta\b|\\\\[A-Za-z0-9._-]+\\)",
        ),
        tags=("execution", "lolbin", "atomic_red_team", "sigma", "T1218.005"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1218_010_regsvr32",
        name="Regsvr32 Squiblydoo / Remote Scriptlet (T1218.010)",
        category="execution",
        severity="high",
        description="regsvr32 loading remote scriptlets or scrobj.dll with /s /n /u /i flags.",
        prefilter=("regsvr32",),
        patterns=(
            r"\bregsvr32(?:\.exe)?\b[^\n]*(?:/i:(?:https?://|\\\\)|scrobj\.dll|/s\b[^\n]*/n\b[^\n]*/u\b|/u\b[^\n]*/s\b)",
        ),
        tags=("execution", "lolbin", "atomic_red_team", "sigma", "T1218.010"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1218_011_rundll32_js",
        name="Rundll32 Proxy Execution (T1218.011)",
        category="execution",
        severity="high",
        description="rundll32 invoking javascript, mshtml/RunHTMLApplication, pcwutl, advpack, or shell32 handlers.",
        prefilter=("rundll32",),
        patterns=(
            r"\brundll32(?:\.exe)?\b[^\n]*(?:javascript:|mshtml|RunHTMLApplication|pcwutl\.dll|(?:ie)?advpack\.dll|shell32\.dll,Control_RunDLL|url\.dll,FileProtocolHandler|zipfldr\.dll)",
        ),
        tags=("execution", "lolbin", "atomic_red_team", "sigma", "T1218.011"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1218_007_msiexec_remote",
        name="Msiexec Remote / Quiet Package Install (T1218.007)",
        category="execution",
        severity="high",
        description="msiexec installing remote HTTP/UNC .msi packages or quietly executing from temp/public directories.",
        prefilter=("msiexec",),
        patterns=(
            r"\bmsiexec(?:\.exe)?\b[^\n]*(?:https?://|\\\\[A-Za-z0-9._-]+\\|/q[nrb]?\b[^\n]*(?:\\Temp\\|\\Public\\|\\ProgramData\\|\\AppData\\))",
        ),
        tags=("execution", "lolbin", "atomic_red_team", "sigma", "T1218.007"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1218_003_cmstp",
        name="CMSTP INF Profile Execution (T1218.003)",
        category="execution",
        severity="high",
        description="cmstp.exe executing silent .inf installer profiles.",
        prefilter=("cmstp",),
        patterns=(
            r"\bcmstp(?:\.exe)?\b[^\n]*(?:/ni\b|/s\b|/au\b|\.inf\b)",
        ),
        tags=("execution", "lolbin", "atomic_red_team", "sigma", "T1218.003"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1218_004_installutil",
        name="InstallUtil Proxy Execution (T1218.004)",
        category="execution",
        severity="high",
        description="InstallUtil.exe abused with /logfile=, /LogToConsole=false, or /U to bypass AppLocker.",
        prefilter=("installutil",),
        patterns=(
            r"\binstallutil(?:\.exe)?\b[^\n]*(?:/logfile=|/logtoconsole=false|\s/u\b)",
        ),
        tags=("execution", "lolbin", "atomic_red_team", "sigma", "T1218.004"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1127_001_msbuild",
        name="MSBuild Inline Task Execution (T1127.001)",
        category="execution",
        severity="high",
        description="MSBuild compiling/executing project or XML files from user-writable paths or with /noconsolelogger.",
        prefilter=("msbuild",),
        patterns=(
            r"\bmsbuild(?:\.exe)?\b[^\n]*(?:/noconsolelogger|\\(?:Users|Temp|ProgramData|Public)\\[^\n]*\.(?:csproj|vbproj|xml)\b)",
        ),
        tags=("execution", "lolbin", "atomic_red_team", "sigma", "T1127.001"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1220_xsl_script",
        name="XSL Script Processing (T1220)",
        category="execution",
        severity="high",
        description="WMIC /format XSL remote stylesheet execution or msxsl.exe script processing.",
        prefilter=("/format:", "msxsl"),
        patterns=(
            r"\bwmic(?:\.exe)?\b[^\n]*/format:(?:https?://|[^\s]*\.xsl\b)",
            r"\bmsxsl(?:\.exe)?\b",
        ),
        tags=("execution", "lolbin", "atomic_red_team", "sigma", "T1220"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1047_wmic_process_call",
        name="WMIC Process Creation / Shadowcopy (T1047)",
        category="execution",
        severity="high",
        description="WMIC invoking process call create or manipulating shadow copies.",
        prefilter=("wmic",),
        patterns=(
            r"\bwmic(?:\.exe)?\b[^\n]*(?:process\s+call\s+create|shadowcopy\b)",
        ),
        tags=("execution", "atomic_red_team", "sigma", "T1047"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1059_001_ps_amsi_bypass",
        name="PowerShell AMSI / ETW / Logging Bypass (T1059.001)",
        category="execution",
        severity="critical",
        description="PowerShell commands attempting to disable AMSI, ETW, ScriptBlockLogging, or execution policy.",
        prefilter=("amsi", "etweventwrite", "scriptblocklogging", "executionpolicy"),
        patterns=(
            r"\b(?:AmsiUtils|amsiInitFailed|AmsiScanBuffer|EtwEventWrite|EnableScriptBlockLogging)\b",
            r"\bSet-ExecutionPolicy\s+(?:-\w+\s+)*Bypass\b",
        ),
        tags=("execution", "defense_evasion", "atomic_red_team", "sigma", "T1059.001", "T1562.001"),
    ))
    _add(FindingRule(
        id="art_t1059_001_ps_download_cradle",
        name="PowerShell Download & Execute Cradle (T1059.001)",
        category="execution",
        severity="critical",
        description="PowerShell IEX/Invoke-Expression combined with WebClient, Invoke-WebRequest, or Invoke-RestMethod.",
        prefilter=("downloadstring", "downloaddata", "downloadfile", "webclient", "invoke-webrequest", "invoke-restmethod", "iwr ", "irm "),
        patterns=(
            r"\b(?:IEX|Invoke-Expression)\b[^\n]*(?:DownloadString|DownloadData|DownloadFile|Net\.WebClient|Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod)",
            r"\b(?:Net\.WebClient|DownloadString|DownloadFile)\b[^\n]*(?:https?://|\bIEX\b|Invoke-Expression)",
            r"\b(?:Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod)\b[^\n]*\|\s*(?:IEX|Invoke-Expression)\b",
        ),
        tags=("execution", "atomic_red_team", "sigma", "T1059.001", "T1105"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1059_005_wsh_script",
        name="Windows Script Host Suspicious Script (T1059.005)",
        category="execution",
        severity="high",
        description="cscript/wscript running VBS/JS/WSF scripts from user-writable directories or forcing script engines.",
        prefilter=("cscript", "wscript"),
        patterns=(
            r"\b(?:cscript|wscript)(?:\.exe)?\b[^\n]*(?:\\(?:Temp|AppData|ProgramData|Public)\\[^\n]*\.(?:vbs|vbe|js|jse|wsf)\b|//e:(?:jscript|vbscript)\b)",
        ),
        tags=("execution", "atomic_red_team", "sigma", "T1059.005", "T1059.007"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1202_indirect_cmd",
        name="Indirect Command Execution (T1202)",
        category="execution",
        severity="high",
        description="Indirect execution via forfiles /c, pcalua -a, conhost --headless, or ssh ProxyCommand.",
        prefilter=("forfiles", "pcalua", "conhost", "proxycommand"),
        patterns=(
            r"\bforfiles(?:\.exe)?\b[^\n]*/p\b[^\n]*/c\b",
            r"\bpcalua(?:\.exe)?\b[^\n]*-a\b",
            r"\bconhost(?:\.exe)?\b[^\n]*--headless\b",
            r"\bssh(?:\.exe)?\b[^\n]*-o\s*ProxyCommand=",
        ),
        tags=("execution", "atomic_red_team", "sigma", "T1202"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1197_bitsadmin",
        name="BITSAdmin Job Abuse (T1197)",
        category="execution",
        severity="high",
        description="BITS transfers or notification callbacks abused for download or persistence.",
        prefilter=("bitsadmin", "start-bitstransfer"),
        patterns=(
            r"\bbitsadmin(?:\.exe)?\b[^\n]*(?:/transfer|/create|/addfile|/setnotifycmdline)\b",
            r"\bStart-BitsTransfer\b[^\n]*-Source\s+https?://",
        ),
        tags=("execution", "persistence", "atomic_red_team", "sigma", "T1197"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_lolbin_certutil",
        name="Certutil Download / Decode Abuse (T1105/T1140)",
        category="execution",
        severity="high",
        description="certutil.exe abused to fetch remote payloads or encode/decode staged files.",
        prefilter=("certutil",),
        patterns=(
            r"\bcertutil(?:\.exe)?\b[^\n]*(?:-urlcache|-split|-decode|-decodehex|-encode|-verifyctl)\b",
        ),
        tags=("execution", "lolbin", "sigma", "atomic_red_team", "T1105", "T1140"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_lolbin_certreq_esentutl",
        name="Certreq / Esentutl / Expand LOLBin Abuse (T1105/T1003)",
        category="execution",
        severity="high",
        description="certreq exfiltration/post, esentutl file copy, makecab, expand, extrac32, or replace.exe staging.",
        prefilter=("certreq", "esentutl", "makecab", "extrac32", "replace.exe", "expand "),
        patterns=(
            r"\bcertreq(?:\.exe)?\b[^\n]*-post\b[^\n]*-config\b",
            r"\besentutl(?:\.exe)?\b[^\n]*/y\b",
            r"\b(?:makecab|extrac32|replace)(?:\.exe)?\b[^\n]*(?:\\Temp\\|\\Public\\|\\ProgramData\\)",
            r"\bexpand(?:\.exe)?\b[^\n]*-f:\S+\s+\\\\",
        ),
        tags=("execution", "lolbin", "sigma", "T1105", "T1003"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_lolbin_hh_mavinject_syncappv",
        name="Rare Signed Binary Proxy Execution (T1218)",
        category="execution",
        severity="high",
        description="hh.exe, mavinject, SyncAppvPublishingServer, RegAsm, RegSvcs, odbcconf, InfDefaultInstall, ieexec, or Control.exe .cpl.",
        prefilter=("hh.exe", "mavinject", "syncappvpublishingserver", "regasm", "regsvcs", "odbcconf", "infdefaultinstall", "ieexec", "control.exe"),
        patterns=(
            r"\b(?:hh|ieexec)(?:\.exe)?\b[^\n]*https?://",
            r"\bmavinject(?:\.exe)?\b[^\n]*/injectrunning\b",
            r"\bSyncAppvPublishingServer(?:\.exe)?\b",
            r"\b(?:regasm|regsvcs)(?:\.exe)?\b[^\n]*(?:/u\b|\\Temp\\|\\Public\\|\\Users\\)",
            r"\bodbcconf(?:\.exe)?\b[^\n]*/a\b",
            r"\bInfDefaultInstall(?:\.exe)?\b",
            r"\bcontrol(?:\.exe)?\b[^\n]*\.cpl\b",
        ),
        tags=("execution", "lolbin", "sigma", "T1218"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_linux_memfd_fileless",
        name="Linux Fileless / Memfd Execution (T1620)",
        category="execution",
        severity="critical",
        description="Fileless Linux execution via /proc/*/fd/, memfd_create, or inline interpreter exec from /dev/shm.",
        prefilter=("/proc/self/fd/", "/proc/", "memfd_create", "/dev/shm"),
        patterns=(
            r"/proc/(?:self|\d+)/fd/\d+",
            r"\bmemfd_create\b",
            r"\b(?:python[23]?|perl|ruby)\b[^\n]*(?:-c|-e)\b[^\n]*/dev/shm/",
        ),
        tags=("execution", "defense_evasion", "linux", "sigma", "T1620", "T1059.004"),
        extract_artifacts=True,
    ))

    # ==================================================================
    # 2. Persistence (14 rules, category="persistence")
    # ==================================================================
    _add(FindingRule(
        id="art_t1053_005_schtasks_create",
        name="Windows Scheduled Task Creation (T1053.005)",
        category="persistence",
        severity="high",
        description="Creating scheduled tasks via schtasks /create, Register-ScheduledTask, or at.exe.",
        prefilter=("schtasks", "register-scheduledtask", "at.exe"),
        patterns=(
            r"\bschtasks(?:\.exe)?\b[^\n]*/create\b",
            r"\bRegister-ScheduledTask\b",
            r"\bat\.exe\b[^\n]*\d{1,2}:\d{2}\b",
        ),
        tags=("persistence", "atomic_red_team", "sigma", "T1053.005"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1053_003_linux_cron",
        name="Linux Cron / At Persistence (T1053.003)",
        category="persistence",
        severity="high",
        description="Crontab editing/listing, writes to /etc/cron* or /var/spool/cron, or scheduling jobs via at.",
        prefilter=("crontab", "/etc/cron", "/var/spool/cron", "at -f", "at now"),
        patterns=(
            r"\bcrontab\s+-[el]\b|\bcrontab\s+[^\s-]",
            r"/etc/cron(?:\.[a-z]+)?/|/var/spool/cron",
            r"\bat\s+(?:-f\s+\S+|now\s*\+)",
        ),
        tags=("persistence", "linux", "atomic_red_team", "sigma", "T1053.003"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1547_001_registry_run",
        name="Registry Run Key / Startup Persistence (T1547.001)",
        category="persistence",
        severity="high",
        description="Modifying CurrentVersion\\Run, RunOnce, Explorer\\Run, UserInitMprLogonScript, or Startup folder.",
        prefilter=("currentversion\\run", "explorer\\run", "userinitmprlogonscript", "start menu\\programs\\startup"),
        patterns=(
            r"\b(?:reg(?:\.exe)?\s+add|Set-ItemProperty|New-ItemProperty)\b[^\n]*(?:\\CurrentVersion\\Run(?:Once)?|\\Policies\\Explorer\\Run|UserInitMprLogonScript)",
            r"Start Menu\\Programs\\Startup\\",
        ),
        tags=("persistence", "atomic_red_team", "sigma", "T1547.001"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1547_004_winlogon_helper",
        name="Winlogon / AppInit / LSA Helper DLL (T1547.004)",
        category="persistence",
        severity="critical",
        description="Tampering with Winlogon Userinit/Shell/Notify, AppInit_DLLs, AppCertDlls, or LSA packages.",
        prefilter=("\\winlogon", "appinit_dlls", "appcertdlls", "notification packages", "security packages"),
        patterns=(
            r"\\Winlogon\b[^\n]*(?:Userinit|Shell|Notify)",
            r"\b(?:AppInit_DLLs|AppCertDlls|Notification Packages|Security Packages)\b",
        ),
        tags=("persistence", "atomic_red_team", "sigma", "T1547.004", "T1546.010"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1546_012_ifeo_debugger",
        name="IFEO Debugger / SilentProcessExit Hijack (T1546.012)",
        category="persistence",
        severity="critical",
        description="Image File Execution Options Debugger, GlobalFlag, or SilentProcessExit registry hijacking.",
        prefilter=("image file execution options", "silentprocessexit"),
        patterns=(
            r"Image File Execution Options[^\n]*(?:Debugger|GlobalFlag)",
            r"\bSilentProcessExit\b",
        ),
        tags=("persistence", "privilege_escalation", "atomic_red_team", "sigma", "T1546.012"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1546_003_wmi_subscription",
        name="WMI Event Subscription Persistence (T1546.003)",
        category="persistence",
        severity="critical",
        description="Permanent WMI event filters, consumers, or filter-to-consumer bindings.",
        prefilter=("__eventfilter", "__eventconsumer", "commandlineeventconsumer", "activescripteventconsumer", "__filtertoconsumerbinding"),
        patterns=(
            r"\b(?:__EventFilter|__EventConsumer|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)\b",
        ),
        tags=("persistence", "atomic_red_team", "sigma", "T1546.003"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1546_008_accessibility_hijack",
        name="Accessibility Feature Binary Hijack (T1546.008)",
        category="persistence",
        severity="critical",
        description="Replacing or attaching a debugger to sethc, utilman, osk, narrator, magnify, or displayswitch.",
        prefilter=("sethc", "utilman", "osk.exe", "narrator.exe", "magnify.exe", "displayswitch.exe"),
        patterns=(
            r"\b(?:copy|xcopy|move|reg\s+add)\b[^\n]*\b(?:sethc|utilman|osk|narrator|magnify|displayswitch)\.exe\b",
            r"Image File Execution Options\\(?:sethc|utilman|osk|narrator|magnify|displayswitch)\.exe",
        ),
        tags=("persistence", "privilege_escalation", "atomic_red_team", "sigma", "T1546.008"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1543_003_windows_service",
        name="Windows Service Creation / Hijack (T1543.003)",
        category="persistence",
        severity="high",
        description="Creating or modifying Windows service binary paths via sc.exe, New-Service, or Set-Service.",
        prefilter=("sc ", "sc.exe", "new-service", "set-service"),
        patterns=(
            r"\bsc(?:\.exe)?\s+(?:create|config)\b[^\n]*binPath=",
            r"\b(?:New-Service|Set-Service)\b[^\n]*(?:-BinaryPathName|-StartupType)",
        ),
        tags=("persistence", "atomic_red_team", "sigma", "T1543.003"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1543_002_systemd_service",
        name="Linux Systemd / Init Persistence (T1543.002)",
        category="persistence",
        severity="high",
        description="Creating/enabling systemd unit files or modifying /etc/init.d/ or /etc/rc.local.",
        prefilter=("/etc/systemd/system/", "/lib/systemd/system/", ".config/systemd/user/", "systemctl enable", "/etc/init.d/", "/etc/rc.local"),
        patterns=(
            r"(?:/etc/systemd/system/|/lib/systemd/system/|\.config/systemd/user/)\S+\.(?:service|timer)",
            r"\bsystemctl\s+enable\b",
            r"(?:>|>>|tee|cp|mv)\s+[^\n]*(?:/etc/init\.d/|/etc/rc\.local)",
        ),
        tags=("persistence", "linux", "atomic_red_team", "sigma", "T1543.002"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1546_004_shell_profile",
        name="Shell / PowerShell Profile Modification (T1546.004)",
        category="persistence",
        severity="high",
        description="Appending or writing to .bashrc, .bash_profile, .zshrc, /etc/profile, or PowerShell $PROFILE.",
        prefilter=(".bashrc", ".bash_profile", ".zshrc", "/etc/profile", "$profile"),
        patterns=(
            r"(?:>>?|tee|sed\s+-i|echo[^\n]*>)\s*[^\n]*(?:\.bashrc|\.bash_profile|\.zshrc|/etc/profile(?:\.d/)?|\$PROFILE)",
            r"\bAdd-Content\b[^\n]*\$PROFILE",
        ),
        tags=("persistence", "atomic_red_team", "sigma", "T1546.004", "T1546.013"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1098_004_ssh_authorized_keys",
        name="SSH Authorized Keys / Config Persistence (T1098.004)",
        category="persistence",
        severity="critical",
        description="Injecting SSH public keys into authorized_keys or weakening sshd_config settings.",
        prefilter=("authorized_keys", "sshd_config", "permitrootlogin", "authorizedkeysfile"),
        patterns=(
            r"(?:>>?|tee|echo[^\n]*>|cp|mv)\s*[^\n]*authorized_keys\b",
            r"\bsshd_config\b[^\n]*(?:PermitRootLogin\s+yes|AuthorizedKeysFile)",
            r"\b(?:PermitRootLogin\s+yes|AuthorizedKeysFile)\b[^\n]*sshd_config",
        ),
        tags=("persistence", "atomic_red_team", "sigma", "T1098.004"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1136_001_local_account",
        name="Local Account Creation (T1136.001)",
        category="persistence",
        severity="high",
        description="Creating local user accounts via net user /add, New-LocalUser, useradd, adduser, or dscl.",
        prefilter=("net ", "net.exe", "new-localuser", "useradd", "adduser", "dscl "),
        patterns=(
            r"\bnet(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add\b",
            r"\bNew-LocalUser\b",
            r"\b(?:useradd|adduser)\s+",
            r"\bdscl\s+\.\s+-create\s+/Users/",
        ),
        tags=("persistence", "atomic_red_team", "sigma", "T1136.001"),
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1098_admin_group_add",
        name="Privileged Group Membership Addition (T1098)",
        category="persistence",
        severity="critical",
        description="Adding accounts to Administrators, Domain Admins, Remote Desktop Users, sudo, wheel, root, or docker.",
        prefilter=("localgroup", "net group", "net.exe group", "add-localgroupmember", "add-adgroupmember", "usermod"),
        patterns=(
            r"\bnet(?:\.exe)?\s+(?:localgroup|group)\s+(?:\"?(?:administrators|domain admins|enterprise admins|remote desktop users)\"?)\s+\S+\s+/add\b",
            r"\b(?:Add-LocalGroupMember|Add-ADGroupMember)\b",
            r"\busermod\b[^\n]*-(?:aG|G)\s+[^\n]*(?:sudo|wheel|root|docker|adm)\b",
        ),
        tags=("persistence", "privilege_escalation", "atomic_red_team", "sigma", "T1098", "T1098.001"),
    ))
    _add(FindingRule(
        id="sigma_linux_ld_preload",
        name="Linux LD_PRELOAD / PAM Hijack (T1574.006)",
        category="persistence",
        severity="critical",
        description="Writing to /etc/ld.so.preload, injecting LD_PRELOAD=, or modifying /etc/pam.d/.",
        prefilter=("ld.so.preload", "ld_preload=", "/etc/pam.d/"),
        patterns=(
            r"/etc/ld\.so\.preload\b",
            r"\bLD_PRELOAD=\S+",
            r"(?:>|>>|tee|cp|mv|sed\s+-i)\s+[^\n]*/etc/pam\.d/",
        ),
        tags=("persistence", "defense_evasion", "linux", "sigma", "T1574.006", "T1556.003"),
        extract_artifacts=True,
    ))

    # ==================================================================
    # 3. Privilege Escalation (8 rules, category="privilege_escalation")
    # ==================================================================
    _add(FindingRule(
        id="art_t1548_001_suid_sgid",
        name="Linux SUID / SGID Abuse (T1548.001)",
        category="privilege_escalation",
        severity="high",
        description="Setting SUID/SGID bits via chmod or hunting SUID binaries via find -perm.",
        prefilter=("chmod", "-perm"),
        patterns=(
            r"\bchmod\s+(?:[ugoa]*\+s|[246][0-7]{3})\s+\S+",
            r"\bfind\s+\S+[^\n]*-perm\s+(?:-4000|-u=s|/4000|/u=s)",
        ),
        tags=("privilege_escalation", "linux", "atomic_red_team", "sigma", "T1548.001"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1548_003_sudoers_abuse",
        name="Sudoers Enumeration / GTFOBins Escalation (T1548.003)",
        category="privilege_escalation",
        severity="high",
        description="sudo -l, NOPASSWD sudoers edits, visudo, or classic GTFOBins sudo escapes.",
        prefilter=("sudo", "nopasswd", "visudo"),
        patterns=(
            r"\bsudo\s+-l\b",
            r"\bNOPASSWD\b[^\n]*/etc/sudoers|\bvisudo\b",
            r"\bsudo\s+(?:su\b|(?:/bin/)?(?:ba|da|z)?sh\b|python[23]?\b|perl\b|ruby\b|awk\b|find\b[^\n]*-exec|vim?\b|less\b|more\b|tar\b[^\n]*checkpoint-action|nmap\b[^\n]*--interactive|env\s+/bin/)",
        ),
        tags=("privilege_escalation", "linux", "atomic_red_team", "sigma", "T1548.003"),
    ))
    _add(FindingRule(
        id="art_t1548_002_uac_bypass",
        name="Windows UAC Bypass (T1548.002)",
        category="privilege_escalation",
        severity="high",
        description="Known UAC bypass binaries and registry hijack paths (fodhelper, eventvwr, computerdefaults, sdclt, ms-settings).",
        prefilter=("fodhelper", "eventvwr", "computerdefaults", "sdclt", "slui", "wsreset", "ms-settings", "mscfile"),
        patterns=(
            r"\b(?:fodhelper|eventvwr|computerdefaults|sdclt|slui|wsreset)(?:\.exe)?\b",
            r"(?:ms-settings|mscfile)\\shell\\open\\command",
        ),
        tags=("privilege_escalation", "defense_evasion", "atomic_red_team", "sigma", "T1548.002"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1134_token_impersonation",
        name="Windows Token Impersonation / Potato Exploits (T1134.001)",
        category="privilege_escalation",
        severity="critical",
        description="Token abuse privileges or Potato family exploits (PrintSpoofer, GodPotato, JuicyPotato, Incognito, getsystem).",
        prefilter=("seimpersonateprivilege", "seassignprimarytokenprivilege", "sedebugprivilege", "printspoofer", "potato", "incognito", "getsystem"),
        patterns=(
            r"\b(?:SeImpersonatePrivilege|SeAssignPrimaryTokenPrivilege|SeDebugPrivilege)\b",
            r"\b(?:PrintSpoofer|GodPotato|SweetPotato|JuicyPotato|RoguePotato|EfsPotato|SigmaPotato|Incognito|getsystem)(?:\.exe)?\b",
        ),
        tags=("privilege_escalation", "atomic_red_team", "sigma", "T1134.001"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1611_container_escape",
        name="Container Escape / Privileged Mount (T1611)",
        category="privilege_escalation",
        severity="critical",
        description="Privileged container runs, host root mounts, nsenter, cgroup release_agent escapes.",
        prefilter=("--privileged", "-v /:/", "nsenter", "chroot /host", "release_agent", "mount -t cgroup"),
        patterns=(
            r"\b(?:docker|ctr)\s+run\b[^\n]*(?:--privileged|-v\s+/:/)\b",
            r"\bnsenter\b[^\n]*--mount\b|\bchroot\s+/host\b",
            r"\bmount\s+-t\s+cgroup\b|\brelease_agent\b",
        ),
        tags=("privilege_escalation", "container", "atomic_red_team", "sigma", "T1611"),
    ))
    _add(FindingRule(
        id="sigma_linux_capabilities",
        name="Linux Capabilities Discovery / Abuse (T1548.001)",
        category="privilege_escalation",
        severity="high",
        description="Assigning dangerous Linux capabilities (setuid, sys_admin, dac_override, net_raw) or recursive getcap.",
        prefilter=("setcap", "getcap"),
        patterns=(
            r"\bsetcap\s+cap_(?:setuid|sys_admin|dac_override|net_raw)\b",
            r"\bgetcap\s+-r\s+/",
        ),
        tags=("privilege_escalation", "linux", "sigma", "T1548.001"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_linux_kernel_lpe",
        name="Linux Kernel / Pkexec Local Privilege Exploit (T1068)",
        category="privilege_escalation",
        severity="critical",
        description="Indicators of known Linux LPE exploits (PwnKit, DirtyPipe, DirtyCow, OverlayFS, sudoedit CVE).",
        prefilter=("pwnkit", "pkexec", "dirtypipe", "dirtycow", "cve-2021-4034", "cve-2022-0847", "cve-2023-32233", "overlayfs", "sudoedit"),
        patterns=(
            r"\b(?:pwnkit|dirtypipe|dirtycow|cve-2021-4034|cve-2022-0847|cve-2023-32233)\b",
            r"\bpkexec\b[^\n]*(?:pwnkit|GCONV_PATH)",
            r"\boverlayfs\b[^\n]*exploit|\bsudoedit\s+-s\b",
        ),
        tags=("privilege_escalation", "linux", "sigma", "T1068"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_win_privesc_tools",
        name="Privilege Escalation Enumeration Toolkit (T1068/T1082)",
        category="privilege_escalation",
        severity="high",
        description="Known privesc audit/enumeration tools (WinPEAS, LinPEAS, Seatbelt, SharpUp, PowerUp, PrivescCheck, pspy).",
        prefilter=("winpeas", "linpeas", "seatbelt", "sharpup", "powerup", "invoke-allchecks", "watson.exe", "privesccheck", "linux-exploit-suggester", "pspy"),
        patterns=(
            r"\b(?:winpeas|linpeas|seatbelt|sharpup|powerup|Invoke-AllChecks|Watson\.exe|PrivescCheck|linux-exploit-suggester|pspy\d*)\b",
        ),
        tags=("privilege_escalation", "discovery", "sigma", "T1068", "T1082"),
        extract_artifacts=True,
    ))

    # ==================================================================
    # 4. Defense Evasion (14 rules, category="defense_evasion")
    # ==================================================================
    _add(FindingRule(
        id="art_t1562_001_defender_disable",
        name="Windows Defender Disable / Exclusion (T1562.001)",
        category="defense_evasion",
        severity="critical",
        description="Disabling Windows Defender monitoring, adding exclusions, disabling TamperProtection, or removing definitions.",
        prefilter=("-mppreference", "disableantispyware", "tamperprotection", "mpcmdrun"),
        patterns=(
            r"\b(?:Set|Add)-MpPreference\b[^\n]*(?:-DisableRealtimeMonitoring|-DisableBehaviorMonitoring|-DisableIOAVProtection|-DisableScriptScanning|-ExclusionPath|-ExclusionProcess|-ExclusionExtension)",
            r"\b(?:DisableAntiSpyware|TamperProtection)\b",
            r"\bMpCmdRun(?:\.exe)?\b[^\n]*-RemoveDefinitions\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1562.001"),
    ))
    _add(FindingRule(
        id="art_t1562_004_firewall_disable",
        name="Host Firewall Disable / Flush (T1562.004)",
        category="defense_evasion",
        severity="critical",
        description="Disabling Windows Firewall, ufw, firewalld, or flushing iptables/nftables rulesets.",
        prefilter=("advfirewall", "netfirewallprofile", "ufw disable", "iptables -f", "nft flush", "firewalld"),
        patterns=(
            r"\bnetsh(?:\.exe)?\s+advfirewall\s+set\b[^\n]*state\s+off\b",
            r"\bSet-NetFirewallProfile\b[^\n]*-Enabled\s+False\b",
            r"\bufw\s+disable\b|\biptables\s+-F\b|\bnft\s+flush\s+ruleset\b",
            r"\bsystemctl\s+(?:stop|disable)\s+(?:firewalld|ufw)\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1562.004"),
    ))
    _add(FindingRule(
        id="art_t1562_001_edr_service_stop",
        name="Security / EDR / Audit Service Tampering (T1562.001)",
        category="defense_evasion",
        severity="critical",
        description="Stopping, disabling, killing, or deleting AV/EDR/Sysmon/auditd/SELinux controls.",
        prefilter=("windefend", "sysmon", "eventlog", "mpssvc", "crowdstrike", "falcon-sensor", "sentinelagent", "cbdefense", "auditd", "wazuh", "falco", "ossec", "apparmor", "setenforce", " sense"),
        patterns=(
            r"\b(?:sc(?:\.exe)?\s+(?:stop|config|delete)|taskkill(?:\.exe)?\s+[^\n]*/f)\s+[^\n]*\b(?:WinDefend|Sense|Sysmon\d*|EventLog|MpsSvc|CrowdStrike|SentinelAgent|CbDefense)\b",
            r"\bsystemctl\s+(?:stop|disable)\s+(?:auditd|apparmor|falco|wazuh|ossec|falcon-sensor)\b",
            r"\bsetenforce\s+0\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1562.001"),
    ))
    _add(FindingRule(
        id="art_t1070_001_wevtutil_clear",
        name="Windows Event Log Clearing (T1070.001)",
        category="defense_evasion",
        severity="critical",
        description="Clearing Windows Event Logs via wevtutil, Clear-EventLog, Remove-EventLog, or WMIC.",
        prefilter=("wevtutil", "clear-eventlog", "remove-eventlog", "limit-eventlog", "cleareventlog"),
        patterns=(
            r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\s+\S+",
            r"\b(?:Clear-EventLog|Remove-EventLog|Limit-EventLog)\b",
            r"\bwmic(?:\.exe)?\s+nteventlog\b[^\n]*cleareventlog\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1070.001"),
    ))
    _add(FindingRule(
        id="art_t1070_002_linux_log_clear",
        name="Linux System Log Truncation / Deletion (T1070.002)",
        category="defense_evasion",
        severity="critical",
        description="Truncating, shredding, or deleting /var/log files, utmp/wtmp/btmp, lastlog, or vacuuming journald.",
        prefilter=("/var/log/", "utmp", "wtmp", "btmp", "lastlog", "journalctl"),
        patterns=(
            r"(?:>|truncate\s+-s\s*0|shred\b|rm\s+-[rf]+)\s+[^\n]*(?:/var/log/|/var/run/utmp|wtmp|btmp|lastlog)",
            r"\bjournalctl\b[^\n]*(?:--vacuum-time=1s|--rotate)\b",
        ),
        tags=("defense_evasion", "linux", "atomic_red_team", "sigma", "T1070.002"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1070_003_history_clear",
        name="Command History Clearing / Evasion (T1070.003)",
        category="defense_evasion",
        severity="high",
        description="Clearing shell history, disabling HISTFILE/HISTSIZE, or deleting ConsoleHost_history.txt.",
        prefilter=("history -c", "history -w", "histfile", "histsize=0", "set +o history", "bash_history", "zsh_history", "consolehost_history"),
        patterns=(
            r"\bhistory\s+-[cw]\b|\bunset\s+HISTFILE\b|\bHIST(?:FILE)?SIZE=0\b|\bset\s+\+o\s+history\b",
            r"\b(?:rm|shred|truncate|Remove-Item)\b[^\n]*(?:bash_history|zsh_history|ConsoleHost_history\.txt)",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1070.003"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1070_006_timestomp",
        name="File Timestomping (T1070.006)",
        category="defense_evasion",
        severity="high",
        description="Backdating file timestamps with touch -r/-d/-t, timestomp, or PowerShell CreationTime/LastWriteTime.",
        prefilter=("touch -r", "touch -d", "touch -t", "timestomp", ".creationtime", ".lastwritetime"),
        patterns=(
            r"\btouch\s+-[rdt]\s+",
            r"\btimestomp\b",
            r"\.(?:CreationTime|LastWriteTime)\s*=",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1070.006"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1140_deobfuscate",
        name="Deobfuscate / Decode Staged Payload (T1140)",
        category="defense_evasion",
        severity="high",
        description="Decoding staged payloads via base64 -d, FromBase64String, xxd -r, openssl enc -d, or certutil -decode.",
        prefilter=("base64", "frombase64string", "xxd -r", "openssl enc -d", "certutil"),
        patterns=(
            r"\bbase64\s+(?:-d|--decode)\b[^\n]*(?:\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z|k|a|da)?sh\b|>\s*/(?:tmp|dev/shm|var/tmp)/)",
            r"\bFromBase64String\b|\bxxd\s+-r\b|\bopenssl\s+enc\s+-d\b",
            r"\bcertutil(?:\.exe)?\s+-decode(?:hex)?\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1140"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1222_attrib_icacls",
        name="File Permission / Attribute Tampering (T1222)",
        category="defense_evasion",
        severity="medium",
        description="Hiding files or seizing permissions via attrib +h/+s, icacls /grant Everyone:F, takeown, cacls, or chattr.",
        prefilter=("attrib ", "icacls ", "takeown ", "cacls ", "chattr "),
        patterns=(
            r"\battrib\b[^\n]*\+[hs]\b",
            r"\bicacls\b[^\n]*/grant\s+(?:Everyone|Administrators):F\b",
            r"\btakeown\s+/f\b|\bcacls\b[^\n]*/g\b|\bchattr\s+[+-]i\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1222", "T1564.001"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1036_masquerading",
        name="System Binary Masquerading / Staging (T1036.003)",
        category="defense_evasion",
        severity="high",
        description="Copying Windows system binaries to temp/public paths or executing svchost/lsass/csrss outside System32.",
        prefilter=("svchost.exe", "lsass.exe", "csrss.exe", "cmd.exe", "powershell.exe"),
        patterns=(
            r"\b(?:copy|xcopy|cp)\b[^\n]*\b(?:cmd|powershell|svchost|lsass)\.exe\b[^\n]*(?:\\Temp\\|\\Public\\|\\ProgramData\\|\\Users\\)",
            r"(?:\\Temp\\|\\Public\\|\\ProgramData\\|\\AppData\\)[^\s]*(?:svchost|lsass|csrss)\.exe\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1036.003", "T1036.005"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1564_001_hidden_staging",
        name="Hidden Dotfile / ADS Staging (T1564.001/T1564.004)",
        category="defense_evasion",
        severity="high",
        description="Staging hidden dotfiles in /tmp, /dev/shm, or /var/tmp, or Windows Alternate Data Streams.",
        prefilter=("/tmp/.", "/dev/shm/.", "/var/tmp/.", "type "),
        patterns=(
            r"(?:/tmp/|/dev/shm/|/var/tmp/)\.[A-Za-z0-9_-]{2,}",
            r"\btype\s+\S+\s*>\s*\S+:[A-Za-z0-9_.-]+\.(?:exe|dll|ps1|bat|vbs)\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1564.001", "T1564.004"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1562_006_audit_sysmon_tamper",
        name="Audit Policy / Sysmon / Driver Tampering (T1562.006)",
        category="defense_evasion",
        severity="critical",
        description="Disabling Windows auditpol logging, uninstalling Sysmon, deleting auditctl rules, or unloading minifilters.",
        prefilter=("auditpol", "sysmon", "auditctl", "fltmc"),
        patterns=(
            r"\bauditpol(?:\.exe)?\b[^\n]*(?:/success:disable|/failure:disable|/clear)\b",
            r"\bsysmon\d*(?:\.exe)?\s+-u\b",
            r"\bauditctl\s+-D\b|\bfltmc\s+unload\b",
        ),
        tags=("defense_evasion", "atomic_red_team", "sigma", "T1562.006", "T1562.002"),
    ))
    _add(FindingRule(
        id="sigma_cmd_caret_obfuscation",
        name="CMD Caret / Env-Var Obfuscation (T1027)",
        category="defense_evasion",
        severity="high",
        description="Heavy cmd.exe caret (^) escaping or %COMSPEC% / delayed-expansion string slicing.",
        prefilter=("^", "%comspec%", ":~"),
        patterns=(
            r"(?:[A-Za-z]\^){3,}[A-Za-z]",
            r"%COMSPEC%\s*/[cvk]\b|![A-Za-z0-9_]+:~-?\d+,\d+!",
        ),
        tags=("defense_evasion", "obfuscation", "sigma", "T1027"),
    ))
    _add(FindingRule(
        id="sigma_linux_rm_self_cleanup",
        name="Linux Staged Payload Cleanup (T1070.004)",
        category="defense_evasion",
        severity="medium",
        description="Removing or shredding staged artifacts from /tmp, /dev/shm, or /var/tmp.",
        prefilter=("rm ", "shred ", "srm ", "wipe "),
        patterns=(
            r"\brm\s+-[rf]+\s+(?:/tmp/|/dev/shm/|/var/tmp/)\S+",
            r"\b(?:shred\s+-u|srm\s+|wipe\s+)\S+",
        ),
        tags=("defense_evasion", "linux", "sigma", "T1070.004"),
        extract_artifacts=True,
    ))

    # ==================================================================
    # 5. Credential Access (14 rules, category="credential_access")
    # ==================================================================
    _add(FindingRule(
        id="art_t1003_001_lsass_comsvcs",
        name="LSASS Dump via Comsvcs / MiniDump (T1003.001)",
        category="credential_access",
        severity="critical",
        description="Dumping LSASS memory using comsvcs.dll MiniDump or Out-Minidump.",
        prefilter=("comsvcs", "minidump", "out-minidump"),
        patterns=(
            r"\bcomsvcs(?:\.dll)?\b[^\n]*MiniDump\b|\brundll32(?:\.exe)?\b[^\n]*comsvcs",
            r"\bOut-Minidump\b",
        ),
        tags=("credential_access", "atomic_red_team", "sigma", "T1003.001"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1003_001_lsass_procdump",
        name="LSASS Dump via ProcDump / Mimikatz / Nanodump (T1003.001)",
        category="credential_access",
        severity="critical",
        description="Memory dumping tools targeting LSASS (procdump, nanodump, pypykatz, mimikatz, sekurlsa, sqldumper, createdump).",
        prefilter=("procdump", "nanodump", "pypykatz", "mimikatz", "sekurlsa", "lsadump", "dumpert", "handlekatz", "sqldumper", "createdump"),
        patterns=(
            r"\b(?:procdump|sqldumper|createdump)(?:\.exe)?\b[^\n]*lsass",
            r"\b(?:nanodump|pypykatz|mimikatz|sekurlsa|lsadump|dumpert|handlekatz)\b",
        ),
        tags=("credential_access", "atomic_red_team", "sigma", "T1003.001"),
        extract_creds=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1003_002_sam_reg_save",
        name="SAM / SYSTEM / SECURITY Hive Dump (T1003.002)",
        category="credential_access",
        severity="critical",
        description="Saving SAM/SYSTEM/SECURITY registry hives or extracting hives via esentutl /vss or Invoke-NinjaCopy.",
        prefilter=("reg ", "reg.exe", "esentutl", "invoke-ninjacopy"),
        patterns=(
            r"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b",
            r"\besentutl(?:\.exe)?\b[^\n]*/vss\b[^\n]*(?:ntds\.dit|\bSAM\b)",
            r"\bInvoke-NinjaCopy\b",
        ),
        tags=("credential_access", "atomic_red_team", "sigma", "T1003.002"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1003_003_ntds_dump",
        name="NTDS.dit / DCSync Credential Dump (T1003.003)",
        category="credential_access",
        severity="critical",
        description="NTDS extraction or DCSync via ntdsutil IFM, secretsdump, or DRSUAPI.",
        prefilter=("ntdsutil", "ntds.dit", "secretsdump", "dcsync", "drsuapi"),
        patterns=(
            r"\bntdsutil(?:\.exe)?\b[^\n]*\bifm\b|\bntds\.dit\b",
            r"\b(?:secretsdump(?:\.py)?|dcsync|DRSUAPI)\b",
        ),
        tags=("credential_access", "active_directory", "atomic_red_team", "sigma", "T1003.003", "T1003.006"),
        extract_hosts=True,
        extract_creds=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1003_008_etc_shadow",
        name="Linux /etc/shadow Access (T1003.008)",
        category="credential_access",
        severity="critical",
        description="Reading, copying, or unshadowing /etc/shadow, /etc/gshadow, or /etc/security/opasswd.",
        prefilter=("/etc/shadow", "/etc/gshadow", "opasswd", "unshadow"),
        patterns=(
            r"/etc/(?:shadow|gshadow|security/opasswd)\b",
            r"\bunshadow\s+",
        ),
        tags=("credential_access", "linux", "atomic_red_team", "sigma", "T1003.008"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1558_003_kerberoasting",
        name="Kerberoasting Attack (T1558.003)",
        category="credential_access",
        severity="critical",
        description="Requesting TGS tickets for SPNs via GetUserSPNs, Invoke-Kerberoast, Rubeus kerberoast, or setspn.",
        prefilter=("getuserspns", "kerberoast", "setspn"),
        patterns=(
            r"\b(?:GetUserSPNs(?:\.py)?|Invoke-Kerberoast)\b",
            r"\bRubeus(?:\.exe)?\b[^\n]*kerberoast\b",
            r"\bsetspn(?:\.exe)?\s+-T\s+\S+\s+-Q\b",
        ),
        tags=("credential_access", "active_directory", "atomic_red_team", "sigma", "T1558.003"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1558_004_asreproast",
        name="AS-REP Roasting Attack (T1558.004)",
        category="credential_access",
        severity="critical",
        description="Targeting accounts without Kerberos pre-authentication via GetNPUsers, Rubeus asreproast, or DONT_REQ_PREAUTH.",
        prefilter=("getnpusers", "asreproast", "dont_req_preauth"),
        patterns=(
            r"\bGetNPUsers(?:\.py)?\b",
            r"\bRubeus(?:\.exe)?\b[^\n]*asreproast\b",
            r"\bDONT_REQ_PREAUTH\b",
        ),
        tags=("credential_access", "active_directory", "atomic_red_team", "sigma", "T1558.004"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1558_001_kerberos_ticket_abuse",
        name="Kerberos Ticket Theft / Forgery / PTT (T1558.001)",
        category="credential_access",
        severity="critical",
        description="Forging, requesting, or passing Kerberos tickets via Rubeus, ticketer.py, getTGT, getST, KRB5CCNAME, or mimikatz.",
        prefilter=("rubeus", "ticketer.py", "gettgt", "getst.py", "krb5ccname", "kerberos::", "klist"),
        patterns=(
            r"\bRubeus(?:\.exe)?\b[^\n]*(?:ptt|asktgt|asktgs|s4u|dump|monitor|tgtdeleg)\b",
            r"\b(?:ticketer|getTGT|getST)(?:\.py)?\b",
            r"\bKRB5CCNAME=\S+|\bkerberos::(?:golden|ptt)\b|\bklist\s+(?:purge|tickets)\b",
        ),
        tags=("credential_access", "lateral_movement", "active_directory", "atomic_red_team", "sigma", "T1558.001", "T1558.002", "T1550.003"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1649_adcs_abuse",
        name="ADCS Certificate Abuse / NTLM Coercion (T1649)",
        category="credential_access",
        severity="critical",
        description="ADCS exploitation or coercion via Certipy, Certify.exe, ESC1-ESC8, certreq -submit, PetitPotam, or Coercer.",
        prefilter=("certipy", "certify.exe", "petitpotam", "coercer", "dfscoerce", "certreq"),
        patterns=(
            r"\b(?:certipy|Certify\.exe|PetitPotam|Coercer|DFSCoerce)\b",
            r"\bcertreq(?:\.exe)?\b[^\n]*-submit\b",
        ),
        tags=("credential_access", "active_directory", "atomic_red_team", "sigma", "T1649", "T1187"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1552_001_cred_file_hunting",
        name="Unsecured Credential File / String Hunting (T1552.001)",
        category="credential_access",
        severity="high",
        description="Searching configs/files for secrets via findstr, grep, Select-String, or reading unattend/Groups/web.config/.env.",
        prefilter=("findstr", "grep", "select-string", "unattend.xml", "sysprep.xml", "groups.xml", "web.config", ".env"),
        patterns=(
            r"\bfindstr(?:\.exe)?\b[^\n]*/si?\b[^\n]*(?:password|passwd|cred|secret)",
            r"\b(?:grep|rg|Select-String)\b[^\n]*(?:password|passwd|secret|apikey|api_key|token)[^\n]*(?:/|\.(?:conf|cfg|env|ini|xml|yaml|yml|json|php))",
            r"\b(?:unattend\.xml|sysprep\.xml|Groups\.xml|web\.config)\b",
        ),
        tags=("credential_access", "atomic_red_team", "sigma", "T1552.001", "T1552.006"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1552_004_private_keys",
        name="Private Key / Keystore Access (T1552.004)",
        category="credential_access",
        severity="high",
        description="Accessing SSH private keys, PEM/PFX/P12/PPK certificates, KeePass vaults, or ssh-agent sockets.",
        prefilter=("id_rsa", "id_ed25519", "id_ecdsa", ".kdbx", ".pfx", ".p12", ".ppk", "ssh_auth_sock"),
        patterns=(
            r"\b(?:id_rsa|id_ed25519|id_ecdsa)\b(?!\.pub)",
            r"\b(?:cat|type|copy|cp|find|Get-Content)\b[^\n]*\.(?:pfx|p12|ppk|kdbx)\b",
            r"\bSSH_AUTH_SOCK=\S+",
        ),
        tags=("credential_access", "atomic_red_team", "sigma", "T1552.004"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1555_browser_vault_keychain",
        name="Browser / Vault / DPAPI / Keychain Dumping (T1555)",
        category="credential_access",
        severity="high",
        description="Dumping stored creds from Credential Manager, DPAPI, browsers, macOS Keychain, or Linux secret-tool.",
        prefilter=("cmdkey", "vaultcmd", "sharpdpapi", "dpapi::", "lazagne", "hackbrowserdata", "login data", "logins.json", "dump-keychain", "find-generic-password", "secret-tool"),
        patterns=(
            r"\b(?:cmdkey(?:\.exe)?\s+/list|vaultcmd(?:\.exe)?\s+/list|SharpDPAPI|dpapi::|LaZagne|HackBrowserData)\b",
            r"(?:Login Data|logins\.json)",
            r"\bsecurity\s+(?:dump-keychain|find-generic-password)\b|\bsecret-tool\s+lookup\b",
        ),
        tags=("credential_access", "atomic_red_team", "sigma", "T1555", "T1555.001", "T1555.003"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1552_005_cloud_imds_creds",
        name="Cloud IMDS / Token Credential Theft (T1552.005)",
        category="credential_access",
        severity="critical",
        description="Querying AWS/GCP/Azure metadata services or reading local cloud CLI credential stores/tokens.",
        prefilter=("169.254.169.254", "169.254.170.2", "metadata.google.internal", ".aws/credentials", "accesstokens", "print-access-token", "get-caller-identity", "get-access-token"),
        patterns=(
            r"\b(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)\b",
            r"(?:\.aws/credentials|\.azure/accessTokens)",
            r"\b(?:gcloud\s+auth\s+print-access-token|aws\s+sts\s+get-caller-identity|az\s+account\s+get-access-token)\b",
        ),
        tags=("credential_access", "cloud", "atomic_red_team", "sigma", "T1552.005", "T1552.001"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1110_brute_spray_tools",
        name="Brute Force / Password Spraying / Cracking Tools (T1110)",
        category="credential_access",
        severity="high",
        description="Credential spraying, brute-force, or offline cracking tools (hydra, crackmapexec, netexec, kerbrute, hashcat, john).",
        prefilter=("hydra", "medusa", "ncrack", "crackmapexec", "netexec", "nxc ", "kerbrute", "sprayhound", "trevorspray", "hashcat", "john "),
        patterns=(
            r"\b(?:hydra|medusa|ncrack|crackmapexec|netexec|kerbrute|sprayhound|trevorspray|hashcat)\b",
            r"\b(?:nxc\s+(?:smb|winrm|ldap|ssh|mssql|rdp)|john\s+--(?:wordlist|format))",
        ),
        tags=("credential_access", "atomic_red_team", "sigma", "T1110", "T1110.003"),
        extract_hosts=True,
        extract_creds=True,
    ))

    # ==================================================================
    # 6. Discovery (10 rules, category="discovery")
    # ==================================================================
    _add(FindingRule(
        id="art_t1082_system_info",
        name="System Information Discovery (T1082)",
        category="discovery",
        severity="low",
        description="Enumerating OS version, hardware, and host configuration.",
        prefilter=("systeminfo", "uname -a", "lsb_release", "os-release", "hostnamectl", "wmic os get", "dmidecode"),
        patterns=(
            r"\b(?:systeminfo(?:\.exe)?|uname\s+-a|lsb_release|hostnamectl|dmidecode)\b",
            r"\bcat\s+/etc/os-release\b|\bwmic(?:\.exe)?\s+os\s+get\b",
        ),
        tags=("discovery", "atomic_red_team", "sigma", "T1082"),
    ))
    _add(FindingRule(
        id="art_t1087_account_discovery",
        name="Account / AD User Discovery (T1087)",
        category="discovery",
        severity="medium",
        description="Enumerating local or domain accounts (net user /domain, Get-ADUser, /etc/passwd, ldapsearch, BloodHound).",
        prefilter=("net ", "net.exe", "net accounts", "get-aduser", "get-localuser", "dsquery user", "/etc/passwd", "getent passwd", "ldapsearch", "bloodhound", "sharphound", "adexplorer"),
        patterns=(
            r"\bnet(?:\.exe)?\s+(?:user\s+/domain|accounts)\b",
            r"\b(?:Get-ADUser|Get-LocalUser|dsquery\s+user|getent\s+passwd|ldapsearch|bloodhound|sharphound|adexplorer)\b",
            r"\b(?:cat|head|tail|grep|awk)\b[^\n]*/etc/passwd\b",
        ),
        tags=("discovery", "active_directory", "atomic_red_team", "sigma", "T1087.001", "T1087.002"),
    ))
    _add(FindingRule(
        id="art_t1069_group_discovery",
        name="Permission Group / Privilege Discovery (T1069)",
        category="discovery",
        severity="medium",
        description="Enumerating domain/local groups or current user privileges.",
        prefilter=("net group", "net.exe group", "localgroup administrators", "get-adgroup", "get-netgroup", "whoami"),
        patterns=(
            r"\bnet(?:\.exe)?\s+group\b[^\n]*/domain\b|\bnet(?:\.exe)?\s+localgroup\s+administrators\b",
            r"\b(?:Get-ADGroup|Get-ADGroupMember|Get-NetGroup)\b",
            r"\bwhoami(?:\.exe)?\s+/(?:groups|priv|all)\b",
        ),
        tags=("discovery", "active_directory", "atomic_red_team", "sigma", "T1069.001", "T1069.002"),
    ))
    _add(FindingRule(
        id="art_t1482_domain_trust",
        name="Domain Trust / DC Discovery (T1482)",
        category="discovery",
        severity="medium",
        description="Enumerating AD trusts and domain controllers via nltest, Get-ADTrust, dsquery server, or AdFind.",
        prefilter=("nltest", "get-adtrust", "get-domaintrust", "dsquery server", "adfind"),
        patterns=(
            r"\bnltest(?:\.exe)?\b[^\n]*(?:/domain_trusts|/dclist)\b",
            r"\b(?:Get-ADTrust|Get-DomainTrust|dsquery\s+server|adfind)\b",
        ),
        tags=("discovery", "active_directory", "atomic_red_team", "sigma", "T1482"),
    ))
    _add(FindingRule(
        id="art_t1135_network_share",
        name="Network Share Discovery (T1135)",
        category="discovery",
        severity="medium",
        description="Enumerating SMB/NFS shares via net view/share, Get-SmbShare, smbclient -L, smbmap, enum4linux, or showmount.",
        prefilter=("net view", "net.exe view", "net share", "net.exe share", "get-smbshare", "smbclient", "smbmap", "enum4linux", "rpcclient", "showmount"),
        patterns=(
            r"\bnet(?:\.exe)?\s+(?:view|share)\b",
            r"\b(?:Get-SmbShare|smbmap|enum4linux|rpcclient|showmount\s+-e)\b|\bsmbclient\b[^\n]*-L\b",
        ),
        tags=("discovery", "atomic_red_team", "sigma", "T1135"),
        extract_hosts=True,
    ))
    _add(FindingRule(
        id="art_t1018_remote_system",
        name="Remote System / Host Sweep Discovery (T1018)",
        category="discovery",
        severity="medium",
        description="Discovering remote hosts via Get-ADComputer, arp -a, ip neigh, fping, masscan, rustscan, arp-scan, or nbtscan.",
        prefilter=("net view /domain", "get-adcomputer", "arp -a", "ip neigh", "ping -c", "fping", "masscan", "rustscan", "arp-scan", "nbtscan", "nbtstat"),
        patterns=(
            r"\b(?:Get-ADComputer|arp\s+-a|ip\s+neigh|ping\s+-c\s+\d+|fping|masscan|rustscan|arp-scan|nbtscan|nbtstat)\b",
            r"\bnet(?:\.exe)?\s+view\s+/domain\b",
        ),
        tags=("discovery", "atomic_red_team", "sigma", "T1018"),
        extract_hosts=True,
    ))
    _add(FindingRule(
        id="art_t1049_network_connections",
        name="Network Connection / Session Discovery (T1049)",
        category="discovery",
        severity="low",
        description="Enumerating active sockets and logged-on sessions (netstat, ss, lsof -i, Get-NetTCPConnection, qwinsta, quser).",
        prefilter=("netstat", "ss -", "lsof -i", "get-nettcpconnection", "qwinsta", "quser", "query user"),
        patterns=(
            r"\bnetstat(?:\.exe)?\b[^\n]*-(?:ano|antp|tulnp|anp)\b",
            r"\bss\s+-(?:tulpn|antp|tnlp)\b|\blsof\s+-i\b",
            r"\b(?:Get-NetTCPConnection|qwinsta|quser|query\s+user)\b",
        ),
        tags=("discovery", "atomic_red_team", "sigma", "T1049"),
    ))
    _add(FindingRule(
        id="art_t1016_network_config",
        name="Network Configuration Discovery (T1016)",
        category="discovery",
        severity="low",
        description="Inspecting network interfaces, routes, DNS resolvers, or hosts file.",
        prefilter=("ipconfig", "ifconfig", "ip addr", "ip route", "route print", "/etc/resolv.conf", "/etc/hosts", "nslookup", "dig "),
        patterns=(
            r"\bipconfig(?:\.exe)?\s+/all\b|\bifconfig\s+-a\b|\bip\s+(?:addr|route)\b|\broute\s+print\b",
            r"\bcat\s+/etc/(?:resolv\.conf|hosts)\b",
            r"\b(?:nslookup|dig)\s+\S+",
        ),
        tags=("discovery", "atomic_red_team", "sigma", "T1016"),
    ))
    _add(FindingRule(
        id="art_t1057_process_discovery",
        name="Process Discovery (T1057)",
        category="discovery",
        severity="low",
        description="Enumerating running processes via tasklist, Get-Process, ps aux/ef, wmic process/service list, or query process.",
        prefilter=("tasklist", "get-process", "ps aux", "ps -ef", "wmic", "query process"),
        patterns=(
            r"\b(?:tasklist(?:\.exe)?|Get-Process|ps\s+(?:aux|-ef)|query\s+process)\b",
            r"\bwmic(?:\.exe)?\s+(?:process|service)\s+list\b",
        ),
        tags=("discovery", "atomic_red_team", "sigma", "T1057"),
    ))
    _add(FindingRule(
        id="art_t1518_001_security_soft_disc",
        name="Security Software / Firewall Discovery (T1518.001)",
        category="discovery",
        severity="medium",
        description="Enumerating AV/EDR, Defender status, firewall rules, minifilters, auditd rules, or SELinux status.",
        prefilter=("securitycenter2", "get-mpcomputerstatus", "get-mppreference", "advfirewall show", "fltmc filters", "auditctl -l", "sestatus"),
        patterns=(
            r"\\root\\securitycenter2\b|\b(?:Get-MpComputerStatus|Get-MpPreference)\b",
            r"\bnetsh(?:\.exe)?\s+advfirewall\s+show\b|\bfltmc\s+filters\b|\bauditctl\s+-l\b|\bsestatus\b",
        ),
        tags=("discovery", "atomic_red_team", "sigma", "T1518.001"),
    ))

    # ==================================================================
    # 7. Lateral Movement & C2 (10 rules)
    # ==================================================================
    _add(FindingRule(
        id="art_t1021_002_smb_admin_share",
        name="SMB Admin Share Lateral Movement (T1021.002)",
        category="lateral_movement",
        severity="high",
        description="Mounting or copying files to IPC$, ADMIN$, or C$ shares, or running smbexec/psexec.",
        prefilter=("ipc$", "admin$", "c$", "smbexec", "psexec"),
        patterns=(
            r"\bnet(?:\.exe)?\s+use\b[^\n]*\\\\\S+\\(?:IPC|ADMIN|C)\$",
            r"\b(?:copy|xcopy|robocopy)\b[^\n]*\\\\\S+\\(?:ADMIN|C)\$",
            r"\bsmbclient\b[^\n]*//\S+/(?:ADMIN|C)\$",
            r"\b(?:smbexec|psexec)(?:\.py|\.exe)?\b",
        ),
        tags=("lateral_movement", "atomic_red_team", "sigma", "T1021.002"),
        extract_hosts=True,
        extract_creds=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1021_006_winrm_psremoting",
        name="WinRM / PowerShell Remoting (T1021.006)",
        category="lateral_movement",
        severity="high",
        description="Lateral movement via Enter-PSSession, Invoke-Command -ComputerName, New-PSSession, winrs, or evil-winrm.",
        prefilter=("enter-pssession", "invoke-command", "new-pssession", "winrs", "evil-winrm", "enable-psremoting"),
        patterns=(
            r"\b(?:Enter-PSSession|New-PSSession|evil-winrm|Enable-PSRemoting)\b",
            r"\bInvoke-Command\b[^\n]*-ComputerName\b|\bwinrs(?:\.exe)?\b[^\n]*-r:",
        ),
        tags=("lateral_movement", "atomic_red_team", "sigma", "T1021.006"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1021_001_rdp_execution",
        name="RDP Lateral Connection / Hijack (T1021.001)",
        category="lateral_movement",
        severity="high",
        description="Outbound RDP clients, session hijacking via tscon, or enabling RDP via fDenyTSConnections.",
        prefilter=("mstsc", "xfreerdp", "rdesktop", "tscon ", "fdenytsconnections"),
        patterns=(
            r"\bmstsc(?:\.exe)?\s+/v:|\b(?:xfreerdp|rdesktop)\b|\btscon\s+\d+\b",
            r"\bfDenyTSConnections\b",
        ),
        tags=("lateral_movement", "atomic_red_team", "sigma", "T1021.001"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1047_remote_wmi_exec",
        name="Remote WMI / DCOM Execution (T1047/T1021.003)",
        category="lateral_movement",
        severity="high",
        description="Remote execution via wmic /node:, wmiexec, Invoke-WmiMethod/CimMethod -ComputerName, or dcomexec.",
        prefilter=("/node:", "wmiexec", "invoke-wmimethod", "invoke-cimmethod", "dcomexec"),
        patterns=(
            r"\bwmic(?:\.exe)?\s+/node:",
            r"\b(?:wmiexec|dcomexec)(?:\.py)?\b",
            r"\bInvoke-(?:Wmi|Cim)Method\b[^\n]*-ComputerName\b",
        ),
        tags=("lateral_movement", "atomic_red_team", "sigma", "T1047", "T1021.003"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1569_002_remote_sc_psexec",
        name="Remote Service / Task Execution (T1569.002)",
        category="lateral_movement",
        severity="critical",
        description="Remote service/task creation via sc \\\\host, psexec/paexec \\\\host, atexec, or schtasks /s.",
        prefilter=("sc \\\\", "sc.exe \\\\", "psexec \\\\", "paexec \\\\", "atexec", "schtasks "),
        patterns=(
            r"\bsc(?:\.exe)?\s+\\\\\S+\s+(?:create|start|config)\b",
            r"\b(?:psexec|paexec)(?:\.exe)?\s+\\\\\S+",
            r"\batexec(?:\.py)?\b|\bschtasks(?:\.exe)?\b[^\n]*/s\s+\S+",
        ),
        tags=("lateral_movement", "atomic_red_team", "sigma", "T1569.002", "T1053.005"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1090_socks_proxy_tunnel",
        name="SOCKS Proxy / Reverse Tunneling (T1090/T1572)",
        category="command_and_control",
        severity="critical",
        description="Tunneling/pivoting via chisel, ligolo, frpc/frps, ngrok, cloudflared, bore, socat, ssh -D/-L/-R, plink, portproxy, or gost.",
        prefilter=("chisel", "ligolo", "frpc", "frps", "ngrok", "cloudflared", "bore ", "socat", "ssh ", "plink", "portproxy", "gost "),
        patterns=(
            r"\bchisel\s+(?:client|server)\b|\b(?:ligolo|frpc|frps|ngrok|gost)\b|\bcloudflared\s+tunnel\b|\bbore\s+local\b",
            r"\bsocat\b[^\n]*TCP-LISTEN:",
            r"\b(?:ssh|plink)(?:\.exe)?\b[^\n]*\s-(?:[A-Za-z]*[DLR])\s+\d+",
            r"\bnetsh(?:\.exe)?\s+interface\s+portproxy\s+add\b",
        ),
        tags=("command_and_control", "tunneling", "atomic_red_team", "sigma", "T1090", "T1572"),
        extract_hosts=True,
    ))
    _add(FindingRule(
        id="art_t1021_004_ssh_lateral",
        name="SSH / SCP / SFTP / Rsync Lateral Movement (T1021.004)",
        category="lateral_movement",
        severity="medium",
        description="Interactive SSH/SCP/SFTP/rsync connections to user@host or non-interactive sshpass usage.",
        prefilter=("ssh ", "scp ", "sftp ", "sshpass", "rsync "),
        patterns=(
            r"\b(?:ssh|scp|sftp)\b[^\n]*\b[A-Za-z0-9._-]+@[A-Za-z0-9._-]+",
            r"\bsshpass\s+-p\b",
            r"\brsync\b[^\n]*\b[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:",
        ),
        tags=("lateral_movement", "atomic_red_team", "sigma", "T1021.004"),
        extract_hosts=True,
        extract_creds=True,
    ))
    _add(FindingRule(
        id="art_t1105_ingress_tool_transfer",
        name="Ingress Tool Transfer / Payload Drop (T1105)",
        category="command_and_control",
        severity="high",
        description="Downloading payloads to disk or piping remote scripts into a shell (curl -o/-O/|, wget -O/-P/|, IWR -OutFile, certutil, tftp, ftp).",
        prefilter=("curl ", "wget ", "invoke-webrequest", "certutil", "tftp ", "ftp "),
        patterns=(
            r"\bcurl\b[^\n]*(?:\s-[A-Za-z]*[oO]\s+\S+|--output\s+\S+|\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z|da|a)?sh\b)",
            r"\bwget\b[^\n]*(?:\s-[OP]\s+\S+|--output-document\S*|\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z|da|a)?sh\b|(?:/tmp/|/dev/shm/|/var/tmp/))",
            r"\bInvoke-WebRequest\b[^\n]*-OutFile\b",
            r"\bcertutil(?:\.exe)?\b[^\n]*-urlcache\b[^\n]*-f\b",
            r"\btftp\b[^\n]*-i\b[^\n]*\bget\b|\bftp\b[^\n]*-s:",
        ),
        tags=("command_and_control", "atomic_red_team", "sigma", "T1105"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_c2_framework_indicators",
        name="C2 Framework / Implant Indicator (T1071)",
        category="command_and_control",
        severity="critical",
        description="Known C2 framework names and payloads (Cobalt Strike, Sliver, Metasploit, Havoc, Mythic, Covenant, PoshC2, Empire, Merlin, Adaptix, Brute Ratel).",
        prefilter=("cobaltstrike", "beacon.exe", "sliver", "metasploit", "meterpreter", "msfvenom", "havoc", "mythic", "covenant", "poshc2", "empire", "merlin", "adaptix", "brute ratel", "bruteratel"),
        patterns=(
            r"\b(?:cobaltstrike|beacon\.exe|sliver|metasploit|meterpreter|msfvenom|havoc|mythic|covenant|poshc2|merlin|adaptix|brute\s*ratel|bruteratel)\b",
            r"\b(?:powershell-)?empire\b",
        ),
        tags=("command_and_control", "sigma", "T1071", "T1105"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_linux_port_forward",
        name="Linux Port Forwarding / Proxychains Pivot (T1090.001)",
        category="command_and_control",
        severity="high",
        description="NAT PREROUTING DNAT redirects, socat TCP listeners, backgrounded SSH tunnels (-NfR/L/D), or proxychains.",
        prefilter=("prerouting", "socat", "ssh ", "proxychains"),
        patterns=(
            r"\biptables\s+-t\s+nat\s+-A\s+PREROUTING\b[^\n]*DNAT\b",
            r"\bsocat\b[^\n]*TCP-LISTEN",
            r"\bssh\b[^\n]*-Nf[RLD]\b",
            r"\bproxychains\d*\b",
        ),
        tags=("command_and_control", "linux", "sigma", "T1090.001"),
        extract_hosts=True,
    ))

    # ==================================================================
    # 8. Collection, Exfiltration, Impact, K8s & macOS (8 rules)
    # ==================================================================
    _add(FindingRule(
        id="art_t1560_archive_collected",
        name="Archive Staging of Collected Data (T1560.001)",
        category="collection",
        severity="high",
        description="Compressing or password-protecting staged archives via 7z, rar, zip -P/-e, tar -c to temp dirs, Compress-Archive, or makecab.",
        prefilter=("7z ", "rar ", "zip ", "tar ", "compress-archive", "makecab"),
        patterns=(
            r"\b(?:7z|rar)(?:\.exe)?\s+a\b",
            r"\bzip\s+[^\n]*-(?:[rP]|e)\b[^\n]*(?:-P\s*\S+|-e\b)",
            r"\btar\s+-c[zjJ]f\s+(?:/tmp/|/dev/shm/|/var/tmp/)\S+",
            r"\b(?:Compress-Archive|makecab(?:\.exe)?)\b",
        ),
        tags=("collection", "atomic_red_team", "sigma", "T1560.001"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1005_db_dump_collect",
        name="Database Dump Collection (T1005)",
        category="collection",
        severity="high",
        description="Exporting database contents via mysqldump, pg_dump, mongodump, sqlite3 .dump, sqlcmd BACKUP DATABASE, or bcp out.",
        prefilter=("mysqldump", "pg_dump", "mongodump", "sqlite3", "sqlcmd", "bcp "),
        patterns=(
            r"\b(?:mysqldump|pg_dumpall|pg_dump|mongodump)\b",
            r"\bsqlite3\b[^\n]*\.dump\b",
            r"\bsqlcmd\b[^\n]*BACKUP\s+DATABASE\b|\bbcp\b[^\n]*\bout\b",
        ),
        tags=("collection", "atomic_red_team", "sigma", "T1005"),
        extract_creds=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1567_cloud_exfil",
        name="Cloud / Webhook / File-Drop Exfiltration (T1567.002)",
        category="exfiltration",
        severity="critical",
        description="Uploading data via rclone, aws s3, azcopy, gsutil, megacmd, curl -T/-F, or to public drop/webhook services.",
        prefilter=("rclone", "aws s3", "azcopy", "gsutil", "megacmd", "mega-put", "curl ", "transfer.sh", "file.io", "pastebin.com", "discord.com/api/webhooks"),
        patterns=(
            r"\brclone\s+(?:copy|sync|move)\b|\baws\s+s3\s+(?:cp|sync)\b|\bazcopy\s+copy\b|\bgsutil\s+cp\b|\b(?:megacmd|mega-put)\b",
            r"\bcurl\b[^\n]*(?:\s-T\s+|\s--upload-file\s+|\s-F\s+)",
            r"\b(?:transfer\.sh|file\.io|pastebin\.com|discord\.com/api/webhooks)\b",
        ),
        tags=("exfiltration", "atomic_red_team", "sigma", "T1567.002"),
        extract_hosts=True,
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="art_t1048_dns_icmp_exfil",
        name="DNS / ICMP Exfiltration Channel (T1048.003)",
        category="exfiltration",
        severity="critical",
        description="DNS/ICMP tunneling or encoded exfiltration (dnscat, iodine, dns2tcp, Invoke-DNSExfiltrator, command-substituted nslookup/dig, ping -p).",
        prefilter=("dnscat", "iodine", "dns2tcp", "dnsexfiltrator", "nslookup", "dig ", "ping -p"),
        patterns=(
            r"\b(?:dnscat\d*|iodine|dns2tcp|Invoke-DNSExfiltrator)\b",
            r"\b(?:nslookup|dig)\b[^\n]*\$\(",
            r"\bping\b[^\n]*\s-p\s+[0-9a-fA-F]{8,}",
        ),
        tags=("exfiltration", "atomic_red_team", "sigma", "T1048.003"),
        extract_hosts=True,
    ))
    _add(FindingRule(
        id="art_t1490_inhibit_recovery",
        name="Inhibit System Recovery / Shadow Deletion (T1490)",
        category="impact",
        severity="critical",
        description="Deleting Volume Shadow Copies, backups, or disabling Windows boot recovery.",
        prefilter=("vssadmin", "shadowcopy", "wbadmin", "bcdedit", "delete-shadowcopy", ".bak"),
        patterns=(
            r"\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)\b",
            r"\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b",
            r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b",
            r"\bbcdedit(?:\.exe)?\s+/set\b[^\n]*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)\b",
            r"\bDelete-ShadowCopy\b|\bRemove-Item\b[^\n]*\*\.bak\b",
        ),
        tags=("impact", "ransomware", "atomic_red_team", "sigma", "T1490"),
    ))
    _add(FindingRule(
        id="art_t1486_ransomware_wipe",
        name="Ransomware Encryption / Disk Wipe / ESXi Kill (T1486)",
        category="impact",
        severity="critical",
        description="Bulk encryption, disk wiping, secure deletion, or powering off ESXi VMs.",
        prefilter=("cipher /w", "esxcli vm process kill", "vim-cmd vmsvc/power.off", "openssl enc -aes", "gpg -c", "dd if=/dev/", "shred -vfz"),
        patterns=(
            r"\bcipher(?:\.exe)?\s+/w:",
            r"\besxcli\s+vm\s+process\s+kill\b|\bvim-cmd\s+vmsvc/power\.off\b",
            r"\bopenssl\s+enc\s+-aes|\bgpg\s+-c\b",
            r"\bdd\s+if=/dev/(?:zero|urandom)\s+of=/dev/(?:sd|nvme|vd)\S*|\bshred\s+-vfz\b",
        ),
        tags=("impact", "ransomware", "atomic_red_team", "sigma", "T1486", "T1485"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_k8s_container_abuse",
        name="Kubernetes / Container Credential & Exec Abuse (T1552.007)",
        category="credential_access",
        severity="critical",
        description="Reading K8s secrets or serviceaccount tokens, execing into pods/containers, RBAC privilege escalation, or helm secrets.",
        prefilter=("kubectl ", "serviceaccount/token", "/var/run/secrets/kubernetes.io", "crictl exec", "helm get values"),
        patterns=(
            r"\bkubectl\s+(?:get\s+secrets?|exec\b|auth\s+can-i\b|create\s+clusterrolebinding\b)",
            r"(?:serviceaccount/token|/var/run/secrets/kubernetes\.io)",
            r"\bcrictl\s+exec\b|\bhelm\s+get\s+values\b",
        ),
        tags=("credential_access", "kubernetes", "container", "sigma", "T1552.007", "T1609"),
        extract_artifacts=True,
    ))
    _add(FindingRule(
        id="sigma_macos_persistence_evasion",
        name="macOS Persistence / Gatekeeper / AppleScript Abuse (T1543.001)",
        category="persistence",
        severity="high",
        description="macOS LaunchAgents/Daemons, launchctl load/bootstrap, osascript, quarantine removal, Gatekeeper/SIP disable, or admin grant.",
        prefilter=("launchagents", "launchdaemons", "launchctl", "osascript", "com.apple.quarantine", "spctl", "csrutil", "/groups/admin", "pbpaste"),
        patterns=(
            r"\b(?:LaunchAgents|LaunchDaemons)\b|\blaunchctl\s+(?:load|bootstrap)\b",
            r"\bosascript\s+-e\b|\bxattr\s+-d\s+com\.apple\.quarantine\b",
            r"\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b",
            r"\bdscl\s+\.\s+-append\s+/Groups/admin\b|\bpbpaste\b",
        ),
        tags=("persistence", "defense_evasion", "macos", "sigma", "T1543.001", "T1543.004", "T1553.001", "T1059.002"),
        extract_artifacts=True,
    ))

    # ==================================================================
    # 9. Six New Multi-Step SequenceRules (total: 14)
    # ==================================================================
    reg.add_sequence_rule(SequenceRule(
        id="seq_ad_recon_to_kerberoast_or_adcs",
        name="AD Discovery -> Kerberoast / AS-REP / ADCS Abuse",
        description="Active Directory user/group/trust enumeration followed by Kerberoasting, AS-REP Roasting, or ADCS abuse.",
        severity="critical",
        steps=(
            SequenceStep(
                name="ad_recon",
                rule_ids=(
                    "art_t1087_account_discovery",
                    "art_t1069_group_discovery",
                    "art_t1482_domain_trust",
                ),
            ),
            SequenceStep(
                name="ad_cred_attack",
                rule_ids=(
                    "art_t1558_003_kerberoasting",
                    "art_t1558_004_asreproast",
                    "art_t1649_adcs_abuse",
                ),
            ),
        ),
        window_seconds=3600.0,
        same_host=True,
        tags=("sequence", "active_directory", "credential_access"),
    ))
    reg.add_sequence_rule(SequenceRule(
        id="seq_lolbin_to_lsass_or_ntds",
        name="LOLBin / PS Cradle -> LSASS / SAM / NTDS Dump",
        description="Signed binary proxy execution or PowerShell download cradle followed by Windows credential dumping.",
        severity="critical",
        steps=(
            SequenceStep(
                name="lolbin_exec",
                rule_ids=(
                    "art_t1218_005_mshta",
                    "art_t1218_010_regsvr32",
                    "art_t1218_011_rundll32_js",
                    "art_t1218_007_msiexec_remote",
                    "art_t1218_003_cmstp",
                    "art_t1218_004_installutil",
                    "art_t1059_001_ps_download_cradle",
                    "sigma_lolbin_certutil",
                    "exec_windows_lolbins",
                ),
            ),
            SequenceStep(
                name="cred_dump",
                rule_ids=(
                    "art_t1003_001_lsass_comsvcs",
                    "art_t1003_001_lsass_procdump",
                    "art_t1003_002_sam_reg_save",
                    "art_t1003_003_ntds_dump",
                    "cred_dumping_tools",
                ),
            ),
        ),
        window_seconds=3600.0,
        same_host=True,
        tags=("sequence", "execution", "credential_access"),
    ))
    reg.add_sequence_rule(SequenceRule(
        id="seq_tunnel_to_lateral",
        name="Tunnel / SOCKS Proxy -> Lateral Movement",
        description="Establishing a reverse tunnel, SOCKS proxy, or port forward followed by lateral movement activity.",
        severity="critical",
        steps=(
            SequenceStep(
                name="tunnel",
                rule_ids=(
                    "art_t1090_socks_proxy_tunnel",
                    "sigma_linux_port_forward",
                ),
            ),
            SequenceStep(
                name="lateral",
                rule_ids=(
                    "art_t1021_002_smb_admin_share",
                    "art_t1021_006_winrm_psremoting",
                    "art_t1021_001_rdp_execution",
                    "art_t1047_remote_wmi_exec",
                    "art_t1569_002_remote_sc_psexec",
                    "art_t1021_004_ssh_lateral",
                    "cmd_impacket",
                    "host_lateral_movement",
                ),
            ),
        ),
        window_seconds=3600.0,
        same_host=True,
        tags=("sequence", "command_and_control", "lateral_movement"),
    ))
    reg.add_sequence_rule(SequenceRule(
        id="seq_cloud_k8s_to_exfil",
        name="Cloud / K8s Secret or DB Dump -> Exfiltration",
        description="Accessing cloud IMDS credentials, Kubernetes secrets, or dumping a database followed by outbound exfiltration.",
        severity="critical",
        steps=(
            SequenceStep(
                name="secret_or_dump",
                rule_ids=(
                    "art_t1552_005_cloud_imds_creds",
                    "sigma_k8s_container_abuse",
                    "art_t1005_db_dump_collect",
                    "cloud_metadata_k8s_creds",
                ),
            ),
            SequenceStep(
                name="exfil",
                rule_ids=(
                    "art_t1567_cloud_exfil",
                    "art_t1048_dns_icmp_exfil",
                    "exfil_transfer_tools",
                ),
            ),
        ),
        window_seconds=3600.0,
        same_host=True,
        tags=("sequence", "cloud", "exfiltration"),
    ))
    reg.add_sequence_rule(SequenceRule(
        id="seq_evasion_to_ransomware",
        name="Defense Evasion -> Recovery Inhibition / Ransomware",
        description="Disabling defenses or clearing logs followed by deleting shadow copies, backups, or bulk encryption/wiping.",
        severity="critical",
        steps=(
            SequenceStep(
                name="evasion",
                rule_ids=(
                    "art_t1562_001_defender_disable",
                    "art_t1562_001_edr_service_stop",
                    "art_t1070_001_wevtutil_clear",
                    "evasion_impair_defenses",
                    "evasion_log_clearing",
                ),
            ),
            SequenceStep(
                name="impact",
                rule_ids=(
                    "art_t1490_inhibit_recovery",
                    "art_t1486_ransomware_wipe",
                    "impact_ransomware_recovery",
                ),
            ),
        ),
        window_seconds=3600.0,
        same_host=True,
        tags=("sequence", "defense_evasion", "impact", "ransomware"),
    ))
    reg.add_sequence_rule(SequenceRule(
        id="seq_exec_to_profile_or_key_persist",
        name="Shell / Ingress Execution -> Persistence",
        description="Reverse shell, payload download, or PowerShell cradle followed by SSH key, shell profile, systemd, Run key, WMI, or macOS persistence.",
        severity="critical",
        steps=(
            SequenceStep(
                name="initial_exec",
                rule_ids=(
                    "cmd_dev_tcp",
                    "cmd_reverse_shell",
                    "art_t1105_ingress_tool_transfer",
                    "art_t1059_001_ps_download_cradle",
                ),
            ),
            SequenceStep(
                name="persist",
                rule_ids=(
                    "art_t1098_004_ssh_authorized_keys",
                    "art_t1546_004_shell_profile",
                    "art_t1543_002_systemd_service",
                    "art_t1547_001_registry_run",
                    "art_t1546_003_wmi_subscription",
                    "sigma_macos_persistence_evasion",
                ),
            ),
        ),
        window_seconds=3600.0,
        same_host=True,
        tags=("sequence", "execution", "persistence"),
    ))
