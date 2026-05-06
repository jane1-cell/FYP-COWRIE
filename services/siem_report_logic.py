from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ClassifiedEvent:
    attack_type: str
    attack_phase: str
    severity: str
    risk_score: int
    explanation: str


PHASE_SEVERITY = {
    "Reconnaissance": 22,
    "Initial Access": 48,
    "Execution": 70,
    "Persistence": 76,
    "Privilege Escalation": 82,
    "Lateral Movement": 74,
    "Credential Access": 84,
    "Command and Control": 88,
    "Impact": 92,
}


def severity_from_score(score: int) -> str:
    if score >= 81:
        return "Critical"
    if score >= 61:
        return "High"
    if score >= 31:
        return "Medium"
    return "Low"


def classify_cowrie_event(eventid: str = "", command: str = "", risk_level: str = "", login_success=None) -> ClassifiedEvent:
    eventid_l = (eventid or "").lower()
    command_l = (command or "").lower()
    risk_l = (risk_level or "").upper()

    rules = [
        (
            ("rm -rf", "shutdown", "reboot", "mkfs", "dd "),
            "Destructive Command",
            "Impact",
            "Potential destructive or service-disrupting command observed.",
        ),
        (
            ("nc ", "netcat", "telnet ", "/dev/tcp", "bash -i", "reverse shell", "0>&1"),
            "Command and Control",
            "Command and Control",
            "Possible reverse shell or remote control channel indicator.",
        ),
        (
            ("sudo", " su", "passwd", "/etc/shadow", "/etc/passwd"),
            "Credential or Privilege Probe",
            "Credential Access",
            "Attempted access to credentials or privilege-changing utilities.",
        ),
        (
            ("crontab", "systemctl", "service ", "rc.local", "init.d", ".bashrc", "authorized_keys"),
            "Persistence Attempt",
            "Persistence",
            "Command suggests an attempt to survive reboot or maintain access.",
        ),
        (
            ("ssh ", "scp ", "rsync ", "sftp "),
            "Lateral Movement Attempt",
            "Lateral Movement",
            "Observed remote access tooling commonly used for pivoting.",
        ),
        (
            ("wget", "curl", "chmod", "bash", " sh", "python", "perl", "php "),
            "Payload Execution",
            "Execution",
            "Downloaded, prepared, or executed a payload/interpreter command.",
        ),
        (
            ("nmap", "ping", "whoami", "uname", " id", "ifconfig", "ip addr", "netstat", "ss -", "pwd", "ls "),
            "Reconnaissance",
            "Reconnaissance",
            "Attacker is collecting host, network, or account context.",
        ),
    ]

    for indicators, attack_type, phase, explanation in rules:
        if any(indicator in command_l for indicator in indicators):
            score = PHASE_SEVERITY[phase]
            if risk_l == "CRITICAL":
                score = max(score, 88)
            elif risk_l == "HIGH":
                score = max(score, 72)
            return ClassifiedEvent(
                attack_type=attack_type,
                attack_phase=phase,
                severity=severity_from_score(score),
                risk_score=score,
                explanation=explanation,
            )

    if "login.success" in eventid_l or login_success is True:
        score = 78
        return ClassifiedEvent(
            attack_type="Successful Unauthorized Login",
            attack_phase="Initial Access",
            severity=severity_from_score(score),
            risk_score=score,
            explanation="A login succeeded against the honeypot, indicating credential discovery or weak credential use.",
        )

    if "login.failed" in eventid_l or "login" in eventid_l:
        score = 38
        return ClassifiedEvent(
            attack_type="Brute Force Login Attempt",
            attack_phase="Initial Access",
            severity=severity_from_score(score),
            risk_score=score,
            explanation="Repeated authentication behavior consistent with brute force or credential stuffing.",
        )

    if risk_l == "CRITICAL":
        score = 86
    elif risk_l == "HIGH":
        score = 68
    elif risk_l == "MEDIUM":
        score = 45
    else:
        score = 18

    return ClassifiedEvent(
        attack_type="Suspicious Activity" if score >= 31 else "Low-Risk Interaction",
        attack_phase="Initial Access" if score >= 31 else "Reconnaissance",
        severity=severity_from_score(score),
        risk_score=score,
        explanation="Risk inferred from available event metadata.",
    )
