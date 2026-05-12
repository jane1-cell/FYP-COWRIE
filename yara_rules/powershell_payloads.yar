rule Suspicious_PowerShell_Download_Exec : powershell downloader command_execution
{
    meta:
        description = "Detects suspicious PowerShell downloader and execution behavior"
        severity = "HIGH"
        category = "PowerShell Payload"
        tactic = "Execution"
    strings:
        $s1 = "powershell" nocase
        $s2 = "Invoke-WebRequest" nocase
        $s3 = "IEX(" nocase
        $s4 = "DownloadString" nocase
        $s5 = "FromBase64String" nocase
    condition:
        $s1 and 1 of ($s2,$s3,$s4,$s5)
}

rule Suspicious_PowerShell_Encoded_Command : powershell encoded_payload command_execution
{
    meta:
        description = "Detects encoded PowerShell execution flags"
        severity = "CRITICAL"
        category = "Encoded PowerShell Payload"
        tactic = "Defense Evasion"
    strings:
        $s1 = "-enc " nocase
        $s2 = "-encodedcommand" nocase
        $s3 = "powershell.exe" nocase
    condition:
        $s3 and 1 of ($s1,$s2)
}
