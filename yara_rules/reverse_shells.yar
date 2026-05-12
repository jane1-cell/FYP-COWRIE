rule Linux_Reverse_Shell_Patterns
{
    meta:
        description = "Detects common Linux reverse shell payloads"
        severity = "CRITICAL"
    strings:
        $s1 = "/dev/tcp/" nocase
        $s2 = "bash -i" nocase
        $s3 = "0>&1" nocase
        $s4 = "nc -e /bin/sh" nocase
        $s5 = "python -c 'import socket" nocase
    condition:
        any of them
}

rule Bash_Downloader_And_Execute
{
    meta:
        description = "Detects downloader and execute shell chains"
        severity = "HIGH"
    strings:
        $s1 = "curl -o" nocase
        $s2 = "wget http" nocase
        $s3 = "chmod +x" nocase
        $s4 = "bash " nocase
        $s5 = "sh " nocase
    condition:
        ($s1 or $s2) and $s3 and ($s4 or $s5)
}
