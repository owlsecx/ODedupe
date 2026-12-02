package main

import (
	"sort"
	"strings"
)

// ---- shared MITRE ATT&CK + CWE reference (used by finding renderers) ----
var attckNames = map[string]string{
	"T1003":     "OS Credential Dumping",
	"T1003.001": "LSASS Memory",
	"T1005":     "Data from Local System",
	"T1016":     "System Network Configuration Discovery",
	"T1018":     "Remote System Discovery",
	"T1021":     "Remote Services",
	"T1021.001": "Remote Desktop Protocol",
	"T1021.002": "SMB/Windows Admin Shares",
	"T1033":     "System Owner/User Discovery",
	"T1036":     "Masquerading",
	"T1040":     "Network Sniffing",
	"T1046":     "Network Service Discovery",
	"T1048":     "Exfiltration Over Alternative Protocol",
	"T1055":     "Process Injection",
	"T1057":     "Process Discovery",
	"T1059":     "Command and Scripting Interpreter",
	"T1068":     "Exploitation for Privilege Escalation",
	"T1070":     "Indicator Removal",
	"T1070.002": "Clear Linux or Mac System Logs",
	"T1071":     "Application Layer Protocol",
	"T1071.001": "Web Protocols",
	"T1071.004": "DNS",
	"T1078":     "Valid Accounts",
	"T1082":     "System Information Discovery",
	"T1083":     "File and Directory Discovery",
	"T1090":     "Proxy",
	"T1095":     "Non-Application Layer Protocol",
	"T1098":     "Account Manipulation",
	"T1110":     "Brute Force",
	"T1110.001": "Password Guessing",
	"T1110.003": "Password Spraying",
	"T1133":     "External Remote Services",
	"T1135":     "Network Share Discovery",
	"T1136":     "Create Account",
	"T1190":     "Exploit Public-Facing Application",
	"T1203":     "Exploitation for Client Execution",
	"T1210":     "Exploitation of Remote Services",
	"T1211":     "Exploitation for Defense Evasion",
	"T1217":     "Browser Information Discovery",
	"T1222":     "File and Directory Permissions Modification",
	"T1222.001": "Windows File and Directory Permissions Modification",
	"T1222.002": "Linux and Mac File and Directory Permissions Modification",
	"T1480":     "Execution Guardrails",
	"T1485":     "Data Destruction",
	"T1486":     "Data Encrypted for Impact",
	"T1489":     "Service Stop",
	"T1498":     "Network Denial of Service",
	"T1499":     "Endpoint Denial of Service",
	"T1518":     "Software Discovery",
	"T1543":     "Create or Modify System Process",
	"T1543.002": "Systemd Service",
	"T1547":     "Boot or Logon Autostart Execution",
	"T1548":     "Abuse Elevation Control Mechanism",
	"T1548.001": "Setuid and Setgid",
	"T1552":     "Unsecured Credentials",
	"T1552.001": "Credentials In Files",
	"T1552.004": "Private Keys",
	"T1553":     "Subvert Trust Controls",
	"T1557":     "Adversary-in-the-Middle",
	"T1557.001": "LLMNR/NBT-NS Poisoning and SMB Relay",
	"T1562":     "Impair Defenses",
	"T1562.001": "Disable or Modify Tools",
	"T1565":     "Data Manipulation",
	"T1565.001": "Stored Data Manipulation",
	"T1570":     "Lateral Tool Transfer",
	"T1571":     "Non-Standard Port",
	"T1572":     "Protocol Tunneling",
	"T1573":     "Encrypted Channel",
	"T1573.001": "Symmetric Cryptography",
	"T1574":     "Hijack Execution Flow",
	"T1589":     "Gather Victim Identity Information",
	"T1590":     "Gather Victim Network Information",
	"T1595":     "Active Scanning",
	"T1599":     "Network Boundary Bridging",
	"T1600":     "Weaken Encryption",
	"T1602":     "Data from Configuration Repository",
	"T1610":     "Deploy Container",
	"T1611":     "Escape to Host",
}

var cweNames = map[string]string{
	"CWE-22":   "Path Traversal",
	"CWE-78":   "OS Command Injection",
	"CWE-79":   "Cross-site Scripting",
	"CWE-89":   "SQL Injection",
	"CWE-200":  "Exposure of Sensitive Information",
	"CWE-209":  "Information Exposure Through an Error Message",
	"CWE-250":  "Execution with Unnecessary Privileges",
	"CWE-269":  "Improper Privilege Management",
	"CWE-276":  "Incorrect Default Permissions",
	"CWE-295":  "Improper Certificate Validation",
	"CWE-306":  "Missing Authentication for Critical Function",
	"CWE-307":  "Improper Restriction of Excessive Authentication Attempts",
	"CWE-311":  "Missing Encryption of Sensitive Data",
	"CWE-312":  "Cleartext Storage of Sensitive Information",
	"CWE-319":  "Cleartext Transmission of Sensitive Information",
	"CWE-326":  "Inadequate Encryption Strength",
	"CWE-327":  "Use of a Broken or Risky Cryptographic Algorithm",
	"CWE-328":  "Use of Weak Hash",
	"CWE-330":  "Use of Insufficiently Random Values",
	"CWE-338":  "Use of Cryptographically Weak PRNG",
	"CWE-521":  "Weak Password Requirements",
	"CWE-522":  "Insufficiently Protected Credentials",
	"CWE-532":  "Insertion of Sensitive Information into Log File",
	"CWE-601":  "Open Redirect",
	"CWE-732":  "Incorrect Permission Assignment for Critical Resource",
	"CWE-798":  "Use of Hard-coded Credentials",
	"CWE-918":  "Server-Side Request Forgery",
	"CWE-1104": "Use of Unmaintained Third Party Components",
}

func attckName(id string) string {
	if n, ok := attckNames[id]; ok {
		return n
	}
	return id
}

func cweName(id string) string {
	if !strings.HasPrefix(id, "CWE-") {
		id = "CWE-" + id
	}
	if n, ok := cweNames[id]; ok {
		return id + " (" + n + ")"
	}
	return id
}

func annotateATTCK(ids []string) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if n := attckName(id); n != id {
			parts = append(parts, id+" "+n)
		} else {
			parts = append(parts, id)
		}
	}
	return strings.Join(parts, ", ")
}

// printTechniqueCatalog lists all known ATT&CK techniques referenced by the suite.
func printTechniqueCatalog() {
	var ids []string
	for id := range attckNames {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rows := [][]string{}
	for _, id := range ids {
		rows = append(rows, []string{id, attckNames[id]})
	}
	table([]string{"TECHNIQUE", "NAME"}, rows)
}
