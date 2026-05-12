rule Bash_Downloader_Execution : bash downloader command_execution
{
    meta:
        description = "Detects bash download-and-execute payload chains"
        severity = "CRITICAL"
        category = "Bash Downloader"
        tactic = "Execution"
    strings:
        $download1 = "curl " nocase
        $download2 = "wget " nocase
        $exec1 = "chmod +x" nocase
        $exec2 = "/bin/bash" nocase
        $exec3 = "sh " nocase
        $pipe1 = "| bash" nocase
        $pipe2 = "| sh" nocase
    condition:
        1 of ($download*) and (1 of ($exec*) or 1 of ($pipe*))
}

rule Unix_Reverse_Shell_Primitives : reverse_shell command_execution
{
    meta:
        description = "Detects common Unix reverse shell primitives"
        severity = "CRITICAL"
        category = "Reverse Shell"
        tactic = "Command and Control"
    strings:
        $nc1 = "nc -e" nocase
        $nc2 = "netcat -e" nocase
        $bash_tcp = "/dev/tcp/" nocase
        $mkfifo = "mkfifo" nocase
        $python_socket = "socket.socket" nocase
        $perl_socket = "IO::Socket" nocase
    condition:
        any of them
}

rule Suspicious_Base64_Encoded_Payload : encoded_payload obfuscation
{
    meta:
        description = "Detects script payloads with suspicious base64 decode and execution patterns"
        severity = "HIGH"
        category = "Encoded Payload"
        tactic = "Defense Evasion"
    strings:
        $b64_shell = "base64 -d" nocase
        $b64_python = "base64.b64decode" nocase
        $exec1 = "eval(" nocase
        $exec2 = "exec(" nocase
        $exec3 = "bash -c" nocase
    condition:
        1 of ($b64*) and 1 of ($exec*)
}
