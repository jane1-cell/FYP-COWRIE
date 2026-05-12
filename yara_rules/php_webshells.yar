rule PHP_Webshell_Command_Execution : php webshell command_execution
{
    meta:
        description = "Detects PHP webshell command execution primitives"
        severity = "CRITICAL"
        category = "PHP Webshell"
        tactic = "Execution"
    strings:
        $s1 = "system($_GET" nocase
        $s2 = "shell_exec($_POST" nocase
        $s3 = "passthru($_REQUEST" nocase
        $s4 = "exec($_GET" nocase
        $s5 = "cmd=" nocase
    condition:
        2 of them
}

rule PHP_Webshell_Obfuscated_Eval : php webshell encoded_payload
{
    meta:
        description = "Detects obfuscated PHP webshell style eval and decode patterns"
        severity = "CRITICAL"
        category = "PHP Webshell"
        tactic = "Defense Evasion"
    strings:
        $s1 = "base64_decode" nocase
        $s2 = "gzinflate" nocase
        $s3 = "str_rot13" nocase
        $s4 = "eval(" nocase
        $s5 = "assert(" nocase
    condition:
        ($s1 and $s4) or ($s2 and $s4) or ($s3 and $s4) or ($s1 and $s5)
}
