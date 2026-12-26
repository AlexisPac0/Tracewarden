# What Tracewarden sees, and what it does not

[MITRE ATT&CK](https://attack.mitre.org) is the public list of what attackers do, that defenders share. This page compares it with our rules. `cargo xtask coverage` writes the tables, and a test wants them to be up to date.

**How to read it.** A technique counts when at least one rule looks for it. It does not mean that every way of doing it is seen: there is always another one. A technique without a rule is not seen, and that is said here too.

What `tracewarden audit` and `tracewarden hunt` find is not counted: they look when you ask, they do not watch.

## What comes first

The most useful for a PC, among what is not seen today:

1. **A program that watches the screen, the keyboard or the clipboard** ([T1113](https://attack.mitre.org/techniques/T1113/), [T1056](https://attack.mitre.org/techniques/T1056/), [T1115](https://attack.mitre.org/techniques/T1115/)): the webcam and the microphone are watched, these are not.
2. **Secrets that leave** ([T1041](https://attack.mitre.org/techniques/T1041/), [T1567](https://attack.mitre.org/techniques/T1567/)): a program that reads secrets is seen, and one that goes to the Internet too. Nothing says yet that it is the same one.
3. **Tools to control a PC from afar** ([T1219](https://attack.mitre.org/techniques/T1219/)): the ones that false technical supports have people install.
4. **Extensions of the browser** ([T1176](https://attack.mitre.org/techniques/T1176/)) that appear without the browser having asked.
5. **The firewall that is turned off** ([T1686](https://attack.mitre.org/techniques/T1686/)).
6. **Mining on your machine** ([T1496](https://attack.mitre.org/techniques/T1496/)).

## Left out on purpose

- **Discovery**: listing files, programs or accounts is what every program does all day. An alert for each would hide the others.
- **What happens elsewhere**: at the mail provider, in a cloud, in the network of a company. A program on one PC does not see it.
- **What is already seen by its effect**: which message brought a program matters less than what the program then does.

## The tables

<!-- written by `cargo xtask coverage` -->

58 rules, for 40 of the 179 techniques that exist on Linux or Windows in ATT&CK 20.2. One can be in several lines.

| | With a rule | In ATT&CK |
| --- | ---: | ---: |
| Coming in | 4 | 11 |
| Running a program | 6 | 16 |
| Staying after a restart | 9 | 20 |
| Getting more rights | 9 | 13 |
| Hiding | 7 | 28 |
| Turning protections off | 2 | 12 |
| Taking passwords and keys | 6 | 16 |
| Looking around | 0 | 29 |
| Going to other machines | 2 | 9 |
| Gathering what is worth taking | 2 | 15 |
| Talking to its owner | 4 | 18 |
| Taking data out | 1 | 9 |
| Destroying, or asking for money | 2 | 15 |

### Coming in

| Technique | Rules |
| --- | --- |
| [Valid Accounts](https://attack.mitre.org/techniques/T1078/) | TW-IDN-002, TW-IDN-013, TW-WIN-015 |
| [Replication Through Removable Media](https://attack.mitre.org/techniques/T1091/) | TW-PHY-001, TW-PHY-014 |
| [Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | TW-EXE-003, TW-SVC-001, TW-SVC-009, TW-SVC-010 |
| [Hardware Additions](https://attack.mitre.org/techniques/T1200/) | TW-PHY-001, TW-PHY-013, TW-PHY-014 |

No rule: [External Remote Services](https://attack.mitre.org/techniques/T1133/), [Drive-by Compromise](https://attack.mitre.org/techniques/T1189/), [Supply Chain Compromise](https://attack.mitre.org/techniques/T1195/), [Trusted Relationship](https://attack.mitre.org/techniques/T1199/), [Phishing](https://attack.mitre.org/techniques/T1566/), [Content Injection](https://attack.mitre.org/techniques/T1659/), [Wi-Fi Networks](https://attack.mitre.org/techniques/T1669/).

### Running a program

| Technique | Rules |
| --- | --- |
| [Scheduled Task/Job](https://attack.mitre.org/techniques/T1053/) | TW-EXE-009, TW-WIN-003 |
| [Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/) | TW-EXE-003, TW-EXE-004, TW-NET-004, TW-NET-022, TW-WIN-009, TW-WIN-016, TW-WIN-019 |
| [Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/) | TW-EXE-003 |
| [User Execution](https://attack.mitre.org/techniques/T1204/) | TW-EXE-005, TW-WIN-016, TW-WIN-017 |
| [Hijack Execution Flow](https://attack.mitre.org/techniques/T1574/) | TW-EXE-008, TW-FIL-001 |
| [Input Injection](https://attack.mitre.org/techniques/T1674/) | TW-PHY-013, TW-PHY-014 |

No rule: [Windows Management Instrumentation](https://attack.mitre.org/techniques/T1047/), [Software Deployment Tools](https://attack.mitre.org/techniques/T1072/), [Native API](https://attack.mitre.org/techniques/T1106/), [Trusted Developer Utilities Proxy Execution](https://attack.mitre.org/techniques/T1127/), [Shared Modules](https://attack.mitre.org/techniques/T1129/), [BITS Jobs](https://attack.mitre.org/techniques/T1197/), [Inter-Process Communication](https://attack.mitre.org/techniques/T1559/), [System Services](https://attack.mitre.org/techniques/T1569/), [Indirect Prompt Injection](https://attack.mitre.org/techniques/T1698/), [Direct Prompt Injection](https://attack.mitre.org/techniques/T1699/).

### Staying after a restart

| Technique | Rules |
| --- | --- |
| [Scheduled Task/Job](https://attack.mitre.org/techniques/T1053/) | TW-EXE-009, TW-WIN-003 |
| [Valid Accounts](https://attack.mitre.org/techniques/T1078/) | TW-IDN-002, TW-IDN-013, TW-WIN-015 |
| [Account Manipulation](https://attack.mitre.org/techniques/T1098/) | TW-IDN-003, TW-IDN-004, TW-IDN-014, TW-WIN-002 |
| [Create Account](https://attack.mitre.org/techniques/T1136/) | TW-IDN-003, TW-WIN-002 |
| [Server Software Component](https://attack.mitre.org/techniques/T1505/) | TW-SVC-010 |
| [Create or Modify System Process](https://attack.mitre.org/techniques/T1543/) | TW-EXE-009, TW-WIN-003 |
| [Event Triggered Execution](https://attack.mitre.org/techniques/T1546/) | TW-EXE-009 |
| [Boot or Logon Autostart Execution](https://attack.mitre.org/techniques/T1547/) | TW-EXE-009, TW-WIN-003 |
| [Modify Authentication Process](https://attack.mitre.org/techniques/T1556/) | TW-IDN-009 |

No rule: [Boot or Logon Initialization Scripts](https://attack.mitre.org/techniques/T1037/), [Modify Registry](https://attack.mitre.org/techniques/T1112/), [External Remote Services](https://attack.mitre.org/techniques/T1133/), [Office Application Startup](https://attack.mitre.org/techniques/T1137/), [Software Extensions](https://attack.mitre.org/techniques/T1176/), [BITS Jobs](https://attack.mitre.org/techniques/T1197/), [Traffic Signaling](https://attack.mitre.org/techniques/T1205/), [Pre-OS Boot](https://attack.mitre.org/techniques/T1542/), [Compromise Host Software Binary](https://attack.mitre.org/techniques/T1554/), [Power Settings](https://attack.mitre.org/techniques/T1653/), [Exclusive Control](https://attack.mitre.org/techniques/T1668/).

### Getting more rights

| Technique | Rules |
| --- | --- |
| [Scheduled Task/Job](https://attack.mitre.org/techniques/T1053/) | TW-EXE-009, TW-WIN-003 |
| [Process Injection](https://attack.mitre.org/techniques/T1055/) | TW-NET-021 |
| [Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) | TW-EXE-002 |
| [Valid Accounts](https://attack.mitre.org/techniques/T1078/) | TW-IDN-002, TW-IDN-013, TW-WIN-015 |
| [Account Manipulation](https://attack.mitre.org/techniques/T1098/) | TW-IDN-003, TW-IDN-004, TW-IDN-014, TW-WIN-002 |
| [Create or Modify System Process](https://attack.mitre.org/techniques/T1543/) | TW-EXE-009, TW-WIN-003 |
| [Event Triggered Execution](https://attack.mitre.org/techniques/T1546/) | TW-EXE-009 |
| [Boot or Logon Autostart Execution](https://attack.mitre.org/techniques/T1547/) | TW-EXE-009, TW-WIN-003 |
| [Abuse Elevation Control Mechanism](https://attack.mitre.org/techniques/T1548/) | TW-EXE-010, TW-EXE-018, TW-IDN-015 |

No rule: [Boot or Logon Initialization Scripts](https://attack.mitre.org/techniques/T1037/), [Access Token Manipulation](https://attack.mitre.org/techniques/T1134/), [Domain or Tenant Policy Modification](https://attack.mitre.org/techniques/T1484/), [Escape to Host](https://attack.mitre.org/techniques/T1611/).

### Hiding

| Technique | Rules |
| --- | --- |
| [Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) | TW-WIN-019 |
| [Masquerading](https://attack.mitre.org/techniques/T1036/) | TW-NET-018 |
| [Process Injection](https://attack.mitre.org/techniques/T1055/) | TW-NET-021 |
| [Valid Accounts](https://attack.mitre.org/techniques/T1078/) | TW-IDN-002, TW-IDN-013, TW-WIN-015 |
| [System Binary Proxy Execution](https://attack.mitre.org/techniques/T1218/) | TW-NET-021, TW-WIN-009 |
| [Hijack Execution Flow](https://attack.mitre.org/techniques/T1574/) | TW-EXE-008, TW-FIL-001 |
| [Reflective Code Loading](https://attack.mitre.org/techniques/T1620/) | TW-EXE-011 |

No rule: [Direct Volume Access](https://attack.mitre.org/techniques/T1006/), [Rootkit](https://attack.mitre.org/techniques/T1014/), [Indicator Removal](https://attack.mitre.org/techniques/T1070/), [Trusted Developer Utilities Proxy Execution](https://attack.mitre.org/techniques/T1127/), [Access Token Manipulation](https://attack.mitre.org/techniques/T1134/), [Deobfuscate/Decode Files or Information](https://attack.mitre.org/techniques/T1140/), [BITS Jobs](https://attack.mitre.org/techniques/T1197/), [Indirect Command Execution](https://attack.mitre.org/techniques/T1202/), [Traffic Signaling](https://attack.mitre.org/techniques/T1205/), [Exploitation for Stealth](https://attack.mitre.org/techniques/T1211/), [System Script Proxy Execution](https://attack.mitre.org/techniques/T1216/), [XSL Script Processing](https://attack.mitre.org/techniques/T1220/), [Template Injection](https://attack.mitre.org/techniques/T1221/), [Execution Guardrails](https://attack.mitre.org/techniques/T1480/), [Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/), [Pre-OS Boot](https://attack.mitre.org/techniques/T1542/), [Hide Artifacts](https://attack.mitre.org/techniques/T1564/), [Debugger Evasion](https://attack.mitre.org/techniques/T1622/), [Delay Execution](https://attack.mitre.org/techniques/T1678/), [Selective Exclusion](https://attack.mitre.org/techniques/T1679/), [Social Engineering](https://attack.mitre.org/techniques/T1684/).

### Turning protections off

| Technique | Rules |
| --- | --- |
| [Modify Authentication Process](https://attack.mitre.org/techniques/T1556/) | TW-IDN-009 |
| [Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) | TW-FIL-001, TW-SELF-011, TW-WIN-001, TW-WIN-004 |

No rule: [Modify Registry](https://attack.mitre.org/techniques/T1112/), [Rogue Domain Controller](https://attack.mitre.org/techniques/T1207/), [File and Directory Permissions Modification](https://attack.mitre.org/techniques/T1222/), [Domain or Tenant Policy Modification](https://attack.mitre.org/techniques/T1484/), [Subvert Trust Controls](https://attack.mitre.org/techniques/T1553/), [Disable or Modify System Firewall](https://attack.mitre.org/techniques/T1686/), [Exploitation for Defense Impairment](https://attack.mitre.org/techniques/T1687/), [Safe Mode Boot](https://attack.mitre.org/techniques/T1688/), [Downgrade Attack](https://attack.mitre.org/techniques/T1689/), [Prevent Command History Logging](https://attack.mitre.org/techniques/T1690/).

### Taking passwords and keys

| Technique | Rules |
| --- | --- |
| [OS Credential Dumping](https://attack.mitre.org/techniques/T1003/) | TW-WIN-011 |
| [Brute Force](https://attack.mitre.org/techniques/T1110/) | TW-IDN-001, TW-IDN-002, TW-IDN-012, TW-IDN-013, TW-SVC-011, TW-WIN-005, TW-WIN-015, TW-WIN-018 |
| [Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/) | TW-FIL-004 |
| [Unsecured Credentials](https://attack.mitre.org/techniques/T1552/) | TW-FIL-014, TW-FIL-015, TW-FIL-016, TW-FIL-017, TW-FIL-018, TW-FIL-019, TW-SVC-009 |
| [Credentials from Password Stores](https://attack.mitre.org/techniques/T1555/) | TW-FIL-004, TW-FIL-015, TW-FIL-019 |
| [Modify Authentication Process](https://attack.mitre.org/techniques/T1556/) | TW-IDN-009 |

No rule: [Network Sniffing](https://attack.mitre.org/techniques/T1040/), [Input Capture](https://attack.mitre.org/techniques/T1056/), [Multi-Factor Authentication Interception](https://attack.mitre.org/techniques/T1111/), [Forced Authentication](https://attack.mitre.org/techniques/T1187/), [Exploitation for Credential Access](https://attack.mitre.org/techniques/T1212/), [Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/), [Steal or Forge Kerberos Tickets](https://attack.mitre.org/techniques/T1558/), [Forge Web Credentials](https://attack.mitre.org/techniques/T1606/), [Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/), [Steal or Forge Authentication Certificates](https://attack.mitre.org/techniques/T1649/).

### Looking around

No rule: [System Service Discovery](https://attack.mitre.org/techniques/T1007/), [Application Window Discovery](https://attack.mitre.org/techniques/T1010/), [Query Registry](https://attack.mitre.org/techniques/T1012/), [System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/), [Remote System Discovery](https://attack.mitre.org/techniques/T1018/), [System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/), [Network Sniffing](https://attack.mitre.org/techniques/T1040/), [Network Service Discovery](https://attack.mitre.org/techniques/T1046/), [System Network Connections Discovery](https://attack.mitre.org/techniques/T1049/), [Process Discovery](https://attack.mitre.org/techniques/T1057/), [Permission Groups Discovery](https://attack.mitre.org/techniques/T1069/), [System Information Discovery](https://attack.mitre.org/techniques/T1082/), [File and Directory Discovery](https://attack.mitre.org/techniques/T1083/), [Account Discovery](https://attack.mitre.org/techniques/T1087/), [Peripheral Device Discovery](https://attack.mitre.org/techniques/T1120/), [System Time Discovery](https://attack.mitre.org/techniques/T1124/), [Network Share Discovery](https://attack.mitre.org/techniques/T1135/), [Password Policy Discovery](https://attack.mitre.org/techniques/T1201/), [Browser Information Discovery](https://attack.mitre.org/techniques/T1217/), [Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/), [Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/), [Software Discovery](https://attack.mitre.org/techniques/T1518/), [System Location Discovery](https://attack.mitre.org/techniques/T1614/), [Group Policy Discovery](https://attack.mitre.org/techniques/T1615/), [Debugger Evasion](https://attack.mitre.org/techniques/T1622/), [Device Driver Discovery](https://attack.mitre.org/techniques/T1652/), [Log Enumeration](https://attack.mitre.org/techniques/T1654/), [Virtual Machine Discovery](https://attack.mitre.org/techniques/T1673/), [Local Storage Discovery](https://attack.mitre.org/techniques/T1680/).

### Going to other machines

| Technique | Rules |
| --- | --- |
| [Remote Services](https://attack.mitre.org/techniques/T1021/) | TW-WIN-005 |
| [Replication Through Removable Media](https://attack.mitre.org/techniques/T1091/) | TW-PHY-001, TW-PHY-014 |

No rule: [Software Deployment Tools](https://attack.mitre.org/techniques/T1072/), [Taint Shared Content](https://attack.mitre.org/techniques/T1080/), [Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/), [Internal Spearphishing](https://attack.mitre.org/techniques/T1534/), [Use Alternate Authentication Material](https://attack.mitre.org/techniques/T1550/), [Remote Service Session Hijacking](https://attack.mitre.org/techniques/T1563/), [Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570/).

### Gathering what is worth taking

| Technique | Rules |
| --- | --- |
| [Audio Capture](https://attack.mitre.org/techniques/T1123/) | TW-PHY-006 |
| [Video Capture](https://attack.mitre.org/techniques/T1125/) | TW-PHY-006 |

No rule: [Data from Local System](https://attack.mitre.org/techniques/T1005/), [Data from Removable Media](https://attack.mitre.org/techniques/T1025/), [Data from Network Shared Drive](https://attack.mitre.org/techniques/T1039/), [Input Capture](https://attack.mitre.org/techniques/T1056/), [Data Staged](https://attack.mitre.org/techniques/T1074/), [Screen Capture](https://attack.mitre.org/techniques/T1113/), [Email Collection](https://attack.mitre.org/techniques/T1114/), [Clipboard Data](https://attack.mitre.org/techniques/T1115/), [Automated Collection](https://attack.mitre.org/techniques/T1119/), [Browser Session Hijacking](https://attack.mitre.org/techniques/T1185/), [Data from Information Repositories](https://attack.mitre.org/techniques/T1213/), [Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/), [Archive Collected Data](https://attack.mitre.org/techniques/T1560/).

### Talking to its owner

| Technique | Rules |
| --- | --- |
| [Application Layer Protocol](https://attack.mitre.org/techniques/T1071/) | TW-NET-018, TW-NET-019 |
| [Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) | TW-NET-004, TW-NET-020 |
| [Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | TW-WIN-009 |
| [Non-Standard Port](https://attack.mitre.org/techniques/T1571/) | TW-NET-002, TW-NET-017, TW-NET-022 |

No rule: [Data Obfuscation](https://attack.mitre.org/techniques/T1001/), [Fallback Channels](https://attack.mitre.org/techniques/T1008/), [Proxy](https://attack.mitre.org/techniques/T1090/), [Communication Through Removable Media](https://attack.mitre.org/techniques/T1092/), [Web Service](https://attack.mitre.org/techniques/T1102/), [Multi-Stage Channels](https://attack.mitre.org/techniques/T1104/), [Data Encoding](https://attack.mitre.org/techniques/T1132/), [Traffic Signaling](https://attack.mitre.org/techniques/T1205/), [Remote Access Tools](https://attack.mitre.org/techniques/T1219/), [Dynamic Resolution](https://attack.mitre.org/techniques/T1568/), [Protocol Tunneling](https://attack.mitre.org/techniques/T1572/), [Encrypted Channel](https://attack.mitre.org/techniques/T1573/), [Content Injection](https://attack.mitre.org/techniques/T1659/), [Hide Infrastructure](https://attack.mitre.org/techniques/T1665/).

### Taking data out

| Technique | Rules |
| --- | --- |
| [Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/) | TW-NET-020 |

No rule: [Exfiltration Over Other Network Medium](https://attack.mitre.org/techniques/T1011/), [Automated Exfiltration](https://attack.mitre.org/techniques/T1020/), [Scheduled Transfer](https://attack.mitre.org/techniques/T1029/), [Data Transfer Size Limits](https://attack.mitre.org/techniques/T1030/), [Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/), [Exfiltration Over Physical Medium](https://attack.mitre.org/techniques/T1052/), [Exfiltration Over Web Service](https://attack.mitre.org/techniques/T1567/), [AI-Enabled Exfiltration](https://attack.mitre.org/techniques/T1700/).

### Destroying, or asking for money

| Technique | Rules |
| --- | --- |
| [Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) | TW-FIL-007 |
| [Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) | TW-WIN-012 |

No rule: [Data Destruction](https://attack.mitre.org/techniques/T1485/), [Service Stop](https://attack.mitre.org/techniques/T1489/), [Defacement](https://attack.mitre.org/techniques/T1491/), [Firmware Corruption](https://attack.mitre.org/techniques/T1495/), [Resource Hijacking](https://attack.mitre.org/techniques/T1496/), [Network Denial of Service](https://attack.mitre.org/techniques/T1498/), [Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/), [System Shutdown/Reboot](https://attack.mitre.org/techniques/T1529/), [Account Access Removal](https://attack.mitre.org/techniques/T1531/), [Disk Wipe](https://attack.mitre.org/techniques/T1561/), [Data Manipulation](https://attack.mitre.org/techniques/T1565/), [Financial Theft](https://attack.mitre.org/techniques/T1657/), [Email Bombing](https://attack.mitre.org/techniques/T1667/).
