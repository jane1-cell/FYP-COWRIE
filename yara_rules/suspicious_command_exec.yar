rule Generic_Command_Execution_Primitives
{
    meta:
        description = "Detects generic command execution and webshell helper functions"
        severity = "HIGH"
    strings:
        $s1 = "shell_exec" nocase
        $s2 = "passthru" nocase
        $s3 = "proc_open" nocase
        $s4 = "popen(" nocase
        $s5 = "subprocess.Popen" nocase
        $s6 = "os.system(" nocase
    condition:
        any of them
}

rule Suspicious_Base64_Execution_Chain
{
    meta:
        description = "Detects base64 decode followed by execution primitives"
        severity = "HIGH"
    strings:
        $s1 = "base64_decode" nocase
        $s2 = "FromBase64String" nocase
        $s3 = "eval(" nocase
        $s4 = "exec(" nocase
        $s5 = "bash -c" nocase
    condition:
        ($s1 or $s2) and 1 of ($s3,$s4,$s5)
}
