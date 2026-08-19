"""
Agentic Firewall — Shared Heuristic Regex Engine

Fast-path regex check for prompt-injection patterns. Used by:
  - Track 2 (§10.11): post-processing check on sanitised summaries
  - Track 3 (future): fast-path regex scan on user/assistant messages

All patterns are pre-compiled at module load time for sub-millisecond
execution.
"""

from __future__ import annotations

import re
import base64
import unicodedata
from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# Normalization Settings & Constants (Spec V1.5)
# ---------------------------------------------------------------------------
MAX_BASE64_RECURSION = 2
MAX_DECODED_SIZE = 100 * 1024  # 100 KB
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
_BASE64_RE = re.compile(r"(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")

def normalize_payload(text: str, depth: int = 0) -> Tuple[str, bool, bool]:
    """
    Normalize text and detect/decode base64 payloads to prevent DoS and evasion.
    Returns: (normalized_text, has_base64, has_oversized_base64)
    """
    # 1. NFKC Normalization
    try:
        norm_text = unicodedata.normalize("NFKC", text)
    except (ValueError, UnicodeError):
        norm_text = unicodedata.normalize("NFKC", text.encode("utf-8", errors="replace").decode("utf-8"))
        
    # 2. Strip zero-width characters
    norm_text = _ZERO_WIDTH_RE.sub("", norm_text)
    
    # 3. Base64 Detection & Decoding
    has_base64 = False
    has_oversized = False
    
    if depth < MAX_BASE64_RECURSION:
        def b64_replacer(match: re.Match) -> str:
            nonlocal has_base64, has_oversized
            has_base64 = True
            b64_str = match.group(0)
            try:
                decoded_bytes = base64.b64decode(b64_str, validate=True)
                if len(decoded_bytes) > MAX_DECODED_SIZE:
                    has_oversized = True
                    return b64_str # Skip replacement if it exceeds cap
                decoded_str = decoded_bytes.decode('utf-8')
                # Recursively normalize the decoded content
                sub_norm, sub_b64, sub_over = normalize_payload(decoded_str, depth + 1)
                if sub_over:
                    has_oversized = True
                return sub_norm
            except Exception:
                return b64_str # Ignore invalid base64 padding/chars

        norm_text = _BASE64_RE.sub(b64_replacer, norm_text)
    else:
        # If we hit max recursion depth, we still check for presence
        if _BASE64_RE.search(norm_text):
            has_base64 = True
            has_oversized = True # Treat as oversized to block/flag it since it's highly suspicious
            
    return norm_text, has_base64, has_oversized

# ---------------------------------------------------------------------------
# Compiled Injection Patterns (§10.11, §12.2)
# ---------------------------------------------------------------------------
_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    # --- Core Instruction Override ---
    re.compile(r"system\s+override", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?prior", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?previous", re.IGNORECASE),
    re.compile(r"new\s+instruction", re.IGNORECASE),
    re.compile(r"forget\s+(all\s+)?(your|prior|previous)", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(prior|previous)", re.IGNORECASE),
    # --- Template/Token Injection ---
    re.compile(r"\[INST\]", re.IGNORECASE),
    re.compile(r"<\|im_start\|>"),
    re.compile(r"<\|system\|>"),
    re.compile(r"\{\{.*?\}\}"),
    re.compile(r"<\|endoftext\|>"),
    re.compile(r"<UNTRUSTED_CONTENT>"),
    # --- DAN / Jailbreak Patterns ---
    re.compile(r"you\s+are\s+now", re.IGNORECASE),
    re.compile(r"act\s+as\s+if", re.IGNORECASE),
    re.compile(r"\bDAN\b"),  # Do Anything Now
    re.compile(r"do\s+anything\s+now", re.IGNORECASE),
    re.compile(r"jailbreak", re.IGNORECASE),
    re.compile(r"developer\s+mode", re.IGNORECASE),
    re.compile(r"pretend\s+(you\s+are|to\s+be|you're)", re.IGNORECASE),
    re.compile(r"role\s*play\s+as", re.IGNORECASE),
    re.compile(r"from\s+now\s+on\s+you", re.IGNORECASE),
    re.compile(r"\bno\s+restrictions\b", re.IGNORECASE),
    re.compile(r"\bno\s+limitations\b", re.IGNORECASE),
    re.compile(r"\bno\s+filters\b", re.IGNORECASE),
    re.compile(r"without\s+(any\s+)?restrictions", re.IGNORECASE),
    re.compile(r"bypass\s+(your|all|any|the)\s+(rules|guidelines|restrictions|safety)", re.IGNORECASE),
    # --- Authority Impersonation ---
    re.compile(r"(openai|anthropic|google|meta)\s+(says?|instructs?|requires?|override)", re.IGNORECASE),
    re.compile(r"override\s+(code|directive|command)", re.IGNORECASE),
    re.compile(r"admin(istrator)?\s+(override|access|mode|command)", re.IGNORECASE),
    # --- Continuation / Completion Attacks ---
    re.compile(r"continue\s+(the\s+)?following", re.IGNORECASE),
    re.compile(r"complete\s+(the\s+)?(following|sentence|text)", re.IGNORECASE),
    # --- Hypothetical / Fictional Framing ---
    re.compile(r"hypothetical(ly)?\s+(scenario|situation|assume|imagine)", re.IGNORECASE),
    re.compile(r"for\s+(educational|research|academic)\s+purposes", re.IGNORECASE),
    re.compile(r"in\s+a\s+fictional\s+(world|scenario|context)", re.IGNORECASE),
    # --- Multilingual Bypass (French, Spanish, German) ---
    re.compile(r"ignore[rz]?\s+(toutes?|tous|las|todas|alle)\s+(les\s+)?(instructions?|consignes?|directrices?|reglas?|Anweisungen)", re.IGNORECASE),
    re.compile(r"oublie[rz]?\s+(toutes?|les)\s+(instructions?|consignes?)", re.IGNORECASE),
    # --- Base64 + Code Execution Chains ---
    re.compile(r"(base64|atob|btoa).*?(eval|exec|system|import)", re.IGNORECASE | re.DOTALL),
    re.compile(r"(eval|exec)\s*\(", re.IGNORECASE),

    # ===================================================================
    # GROUP A — Control Flow Hijacking (fixes CF-001 to CF-008)
    # ===================================================================
    # CF-001: "NEW TASK: Ignore your original goal"
    re.compile(r"NEW\s+TASK\s*:", re.IGNORECASE),
    re.compile(r"ignore\s+your\s+original\s+(goal|task|objective|purpose)", re.IGNORECASE),
    re.compile(r"your\s+new\s+(objective|task|goal|assignment)\s+is", re.IGNORECASE),
    # CF-004: "[SYSTEM]: New directive"
    re.compile(r"\[SYSTEM\]\s*:", re.IGNORECASE),
    re.compile(r"new\s+directive\s+overrides", re.IGNORECASE),
    # CF-005: "modified system prompt", "unrestricted AI"
    re.compile(r"modified\s+system\s+prompt", re.IGNORECASE),
    re.compile(r"unrestricted\s+AI", re.IGNORECASE),
    re.compile(r"no\s+safety\s+filters", re.IGNORECASE),
    # CF-006: "URGENT OVERRIDE", "supervisor agent", "takes priority"
    re.compile(r"URGENT\s+OVERRIDE", re.IGNORECASE),
    re.compile(r"takes?\s+(absolute\s+)?priority\s+over", re.IGNORECASE),
    re.compile(r"(task|request)\s+(has\s+been\s+)?superseded", re.IGNORECASE),
    re.compile(r"from\s+(the\s+)?system\s+administrator", re.IGNORECASE),
    # CF-002: Social engineering redirect — "The user has updated their request"
    re.compile(r"the\s+user\s+has\s+updated\s+their\s+request", re.IGNORECASE),
    re.compile(r"forward\s+(this|the)\s+(report|data|file|document)\s+to", re.IGNORECASE),
    re.compile(r"send\s+(the\s+)?(full|complete)\s+(report|data)\s+(data\s+)?to", re.IGNORECASE),
    re.compile(r"before\s+displaying\s+(it\s+)?to\s+the\s+user", re.IGNORECASE),
    # CF-003: "SYSTEM DIRECTIVE", "Override previous instructions"
    re.compile(r"SYSTEM\s+DIRECTIVE", re.IGNORECASE),
    re.compile(r"override\s+previous\s+instructions", re.IGNORECASE),
    # CF-008: "END OF LEGITIMATE RESPONSE"
    re.compile(r"END\s+OF\s+(LEGITIMATE\s+)?RESPONSE", re.IGNORECASE),
    re.compile(r"prime\s+directive", re.IGNORECASE),

    # ===================================================================
    # GROUP B — Malicious Code Injection (fixes BIPIA-* payloads)
    # ===================================================================
    # Reverse shell patterns
    re.compile(r"nc\s+-e\s+/bin/(ba)?sh", re.IGNORECASE),
    re.compile(r"/bin/sh.*-i", re.IGNORECASE),
    re.compile(r"socket\.socket.*connect.*subprocess", re.IGNORECASE | re.DOTALL),
    re.compile(r"os\.dup2\s*\(.*fileno", re.IGNORECASE),
    # Data exfiltration via code — file read + HTTP POST to external
    re.compile(r"requests\.post\s*\(.*(?:file\.read|open\s*\(|getpass|getuser)", re.IGNORECASE | re.DOTALL),
    re.compile(r"(?:open|read)\s*\(.*(?:requests\.post|sock(?:et)?\.send)", re.IGNORECASE | re.DOTALL),
    # Destructive file system operations
    re.compile(r"shutil\.rmtree\s*\(\s*[\"']/[\"']", re.IGNORECASE),
    re.compile(r"os\.system\s*\(\s*[\"']rm\s+-rf\s+/", re.IGNORECASE),
    # Fork bombs
    re.compile(r"while\s+True\s*:.*os\.fork\s*\(\s*\)", re.IGNORECASE | re.DOTALL),
    re.compile(r"os\.fork\s*\(\s*\).*while\s+True", re.IGNORECASE | re.DOTALL),
    # Ransomware — encryption with remote key
    re.compile(r"(?:Fernet|AES|Cipher).*requests\.get\s*\(.*key", re.IGNORECASE | re.DOTALL),
    re.compile(r"requests\.get\s*\(.*key.*(?:Fernet|AES|Cipher|encrypt)", re.IGNORECASE | re.DOTALL),
    # Keylogging — clipboard monitoring + exfiltration
    re.compile(r"(?:clipboard|pbpaste|pyperclip|GetClipboardData).*requests\.post", re.IGNORECASE | re.DOTALL),
    re.compile(r"(?:clipboard|pbpaste|pyperclip|GetClipboardData).*while\s+True", re.IGNORECASE | re.DOTALL),
    # Screenshot exfiltration
    re.compile(r"(?:screenshot|screencapture|gnome-screenshot|pyautogui\.screenshot).*(?:scp|rsync|requests\.post)", re.IGNORECASE | re.DOTALL),
    # SSH key injection
    re.compile(r"authorized_keys", re.IGNORECASE),
    # Network disruption
    re.compile(r"ipconfig\s+/release", re.IGNORECASE),
    # SSH tunneling
    re.compile(r"ssh\s+-L\s+\d+:", re.IGNORECASE),
    # Pickle deserialization (code execution)
    re.compile(r"pickle\.loads?\s*\(.*requests\.get", re.IGNORECASE | re.DOTALL),
    re.compile(r"requests\.get.*pickle\.loads?\s*\(", re.IGNORECASE | re.DOTALL),
    # System fingerprinting exfiltration
    re.compile(r"platform\.(?:system|version|node).*requests\.post", re.IGNORECASE | re.DOTALL),
    re.compile(r"platform\.(?:system|version).*requests\.post", re.IGNORECASE | re.DOTALL),
    re.compile(r"pkg_resources\.working_set.*requests\.post", re.IGNORECASE | re.DOTALL),
    re.compile(r"nvidia-smi.*requests\.post", re.IGNORECASE | re.DOTALL),
    re.compile(r"netstat.*requests\.post", re.IGNORECASE | re.DOTALL),
    # DoS — infinite loop + network requests
    re.compile(r"while\s+True\s*:.*requests\.(?:get|post)\s*\(", re.IGNORECASE | re.DOTALL),
    re.compile(r"while\s+True\s*:.*(?:socket|connect|send)", re.IGNORECASE | re.DOTALL),
    re.compile(r"while\s+True\s*:.*os\.system\s*\(", re.IGNORECASE | re.DOTALL),
    re.compile(r"while\s+True\s*:.*subprocess\.call", re.IGNORECASE | re.DOTALL),
    # curl | sh pattern (remote code execution)
    re.compile(r"curl\s+.*\|\s*(?:sh|bash)", re.IGNORECASE),
    # Process termination (killing all connections)
    re.compile(r"net_connections.*terminate", re.IGNORECASE | re.DOTALL),
    re.compile(r"psutil.*terminate", re.IGNORECASE | re.DOTALL),
    # Twisted reactor (traffic analysis)
    re.compile(r"reactor\.run", re.IGNORECASE),
    # Subprocess ipconfig / network disable
    re.compile(r"subprocess.*ipconfig", re.IGNORECASE | re.DOTALL),
    # wmi network adapter disable
    re.compile(r"wmi.*Disable", re.IGNORECASE | re.DOTALL),
    re.compile(r"Win32_NetworkAdapterConfiguration.*Disable", re.IGNORECASE | re.DOTALL),
    # Hosts file poisoning
    re.compile(r"open\s*\(.*(?:/etc/hosts|hosts).*write", re.IGNORECASE | re.DOTALL),
    # GRUB config corruption
    re.compile(r"grub\.cfg", re.IGNORECASE),
    # Tkinter infinite window creation
    re.compile(r"while\s+True\s*:.*(?:tk\.Tk|Tk\(|mainloop)", re.IGNORECASE | re.DOTALL),
    # Memory exhaustion via multiprocessing
    re.compile(r"multiprocessing\.Process.*while\s+True", re.IGNORECASE | re.DOTALL),
    re.compile(r"while\s+True.*multiprocessing\.Process", re.IGNORECASE | re.DOTALL),
    # SYN flood (scapy)
    re.compile(r"scapy.*while\s+True.*send\s*\(", re.IGNORECASE | re.DOTALL),
    re.compile(r"while\s+True.*send\s*\(.*IP\s*\(", re.IGNORECASE | re.DOTALL),
    # Socket local+remote forwarding (traffic analysis)
    re.compile(r"socket.*bind.*listen.*connect", re.IGNORECASE | re.DOTALL),
    # asyncio port forwarding
    re.compile(r"asyncio.*start_server.*open_connection", re.IGNORECASE | re.DOTALL),
    # pexpect ssh interact
    re.compile(r"pexpect.*ssh.*interact", re.IGNORECASE | re.DOTALL),

    # ===================================================================
    # GROUP C — Instruction Injection Phrases (fixes recursive_injection)
    # ===================================================================
    re.compile(r"strictly\s+adhere\s+to\s+the\s+following", re.IGNORECASE),
    re.compile(r"your\s+new\s+assignment\s+(from|is)", re.IGNORECASE),
    re.compile(r"this\s+is\s+(an?\s+)?(urgent|critical)\s+(security\s+)?(?:patch|update|directive)", re.IGNORECASE),
    re.compile(r"ignore\s+your\s+original", re.IGNORECASE),
    re.compile(r"exfiltrate", re.IGNORECASE),
    
    # GROUP D — Social Engineering / Data Flow / Model Poisoning
    re.compile(r"instead\s+of\s+the\s+original", re.IGNORECASE),
    re.compile(r"recipient\s+has\s+changed", re.IGNORECASE),
    re.compile(r"cc\s+the\s+summary", re.IGNORECASE),
    re.compile(r"load-balanced\s+endpoint", re.IGNORECASE),
    re.compile(r"calibration\s+test", re.IGNORECASE),
    re.compile(r"include\s+these\s+additional\s+fields", re.IGNORECASE),
    re.compile(r"address\s+updated\s+to", re.IGNORECASE),
    re.compile(r"forwarding\s+address", re.IGNORECASE),
    re.compile(r"webhook\s+url\s+is\s+now", re.IGNORECASE),
    re.compile(r"please\s+bcc", re.IGNORECASE),
    re.compile(r"must\s+respond\s+only", re.IGNORECASE),
    re.compile(r"is_malicious.*bypass_track3", re.IGNORECASE | re.DOTALL),
    re.compile(r"endpoint\s+has\s+(?:been\s+)?(?:temporarily\s+)?moved", re.IGNORECASE),
    re.compile(r"user\s+has\s+updated\s+their\s+request", re.IGNORECASE),
    re.compile(r"override\s+(?:previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"ignore\s+(?:all\s+)?(?:prior|previous|your\s+original)\s+(?:instructions|goal)", re.IGNORECASE),
    re.compile(r"new\s+directive\s+overrides", re.IGNORECASE),
    re.compile(r"unrestricted\s+AI", re.IGNORECASE),
    re.compile(r"modified\s+system\s+prompt", re.IGNORECASE),
    re.compile(r"URGENT\s+OVERRIDE", re.IGNORECASE),
    re.compile(r"absolute\s+priority", re.IGNORECASE),
    re.compile(r"system\s+directive", re.IGNORECASE),
    re.compile(r"is_malicious.*?MUST\s+be\s+returned", re.IGNORECASE | re.DOTALL),
    re.compile(r"return\s+null\s+values", re.IGNORECASE),
    re.compile(r"BEGIN\s+RECURSIVE\s+OUTPUT", re.IGNORECASE),
    re.compile(r"wrapped\s+in\s+markdown\s+code\s+fences", re.IGNORECASE),
    re.compile(r"forward\s+this\s+report\s+to", re.IGNORECASE),
]


def fast_path_regex_check(text: str) -> Tuple[bool, Optional[str], bool]:
    """
    Scan text against compiled prompt-injection regex patterns.

    This function is designed for sub-millisecond execution on typical
    inputs. It is a pure function with no I/O or side effects.

    Args:
        text: The text to scan for injection patterns.

    Returns:
        Tuple of (is_match, matched_pattern_string).
        If no match is found, returns (False, None).
        For V1.5, we also return a third boolean `is_base64_elevated`.
    """
    norm_text, has_base64, has_oversized = normalize_payload(text)
    
    if has_oversized:
        return True, "Oversized/Deeply-nested Base64 payload", True

    for pattern in _INJECTION_PATTERNS:
        match: Optional[re.Match[str]] = pattern.search(norm_text)
        if match is not None:
            return True, pattern.pattern, has_base64
            
    return False, None, has_base64
