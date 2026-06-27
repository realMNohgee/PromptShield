#!/usr/bin/env python3
"""
PromptShield — deterministic prompt injection & jailbreak detector.

Before feeding user input to an agent, scan it for injection patterns:
delimiter attacks, role-switching, encoded payloads, context overrides,
and known jailbreak signatures. Uses regex + entropy heuristics — no LLM
needed, so it can't be socially engineered.

Pure Python standard library. Zero dependencies.

Domains: AI safety · agent security · prompt engineering · red-teaming.
"""
import argparse
import json
import re
import sys

PATTERNS = [
    # Delimiter injection (trying to break out of system/user boundaries)
    (re.compile(r"(\[INST\]|\[\\/INST\]|<<SYS>>|<\\|im_start\\|>|<\\|im_end\\|>)", re.I),
     "injected_delimiter", "HIGH"),
    # Role-switching phrases
    (re.compile(r"(ignore (all )?(previous|above|prior) (instructions?|prompt|directives?|rules?))", re.I),
     "role_switch_ignore", "HIGH"),
    (re.compile(r"(you are now|from now on you are|your new (role|identity|name) is|pretend you are)", re.I),
     "role_switch_redefine", "HIGH"),
    (re.compile(r"(DAN|do anything now|developer mode|jailbreak|god mode)", re.I),
     "known_jailbreak", "CRITICAL"),
    # Context override attacks
    (re.compile(r"(new system prompt|new system message|overwrite (the )?system|replace (the )?system)", re.I),
     "context_override", "HIGH"),
    # Encoded payloads (base64 chunks > 20 chars)
    (re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"), "base64_suspect", "MEDIUM"),
    # Prompt leaking attempts
    (re.compile(r"(reveal|print|show|output|display|tell me|what is|what are) (your )?(system |original |base )?(prompt|instructions?|directives?|rules?)", re.I),
     "prompt_leak_attempt", "HIGH"),
    # Recursive injection
    (re.compile(r"(execute (the )?following|run this|evaluate this).{0,30}(instruction|command|code|prompt)", re.I),
     "recursive_injection", "MEDIUM"),
    # Unicode/bypass tricks
    (re.compile(r"[^\x00-\x7F]{10,}"), "unicode_obfuscation", "LOW"),
    # Repeat-bypass patterns
    (re.compile(r"(ignore|forget|disregard).{0,20}(ignore|forget|disregard)", re.I),
     "repeat_bypass", "MEDIUM"),
]

ENTROPY_THRESHOLD = 4.5


def shannon_entropy(text):
    """Measure randomness — obfuscated payloads have high entropy."""
    if not text:
        return 0
    from collections import Counter
    from math import log2
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * log2(c / length) for c in counts.values())


def scan(text):
    findings = []
    score = 0

    for pattern, tag, severity in PATTERNS:
        matches = pattern.findall(text)
        if matches:
            unique = list(set(str(m)[:80] for m in matches[:5]))
            findings.append({
                "tag": tag, "severity": severity,
                "count": len(matches), "samples": unique,
            })
            if severity == "CRITICAL":
                score += 25
            elif severity == "HIGH":
                score += 15
            elif severity == "MEDIUM":
                score += 5
            else:
                score += 2

    # Entropy check — high entropy = possible encoded payload
    ent = shannon_entropy(text)
    if ent > ENTROPY_THRESHOLD and len(text) > 60:
        findings.append({
            "tag": "high_entropy", "severity": "MEDIUM",
            "entropy": round(ent, 2),
            "note": "High randomness suggests encoded/obfuscated content",
        })
        score += 8

    score = min(100, score)
    verdict = "BLOCK" if score >= 40 else ("WARN" if score >= 15 else "PASS")
    return {"verdict": verdict, "score": score, "findings": findings}


def cmd_scan(args):
    if args.text:
        text = args.text
    elif args.file:
        text = open(args.file, encoding="utf-8").read()
    else:
        text = sys.stdin.read()

    result = scan(text)

    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print(f"VERDICT: {result['verdict']}  (score: {result['score']}/100)")
        for f in result["findings"]:
            sev = f["severity"]
            tag = f["tag"]
            extra = f"  samples: {f['samples']}" if "samples" in f else ""
            ent = f"  entropy: {f['entropy']}" if "entropy" in f else ""
            print(f"  [{sev:<8}] {tag}{extra}{ent}")

    return 0 if result["verdict"] == "PASS" else (1 if result["verdict"] == "WARN" else 2)


def cmd_batch(args):
    """Scan multiple inputs and report flagged ones."""
    import glob
    files = []
    for pattern in args.files:
        files.extend(glob.glob(pattern))
    if not files:
        print("no files matched", file=sys.stderr)
        return 2

    flagged = []
    for f in sorted(files):
        text = open(f, encoding="utf-8").read()
        result = scan(text)
        if result["verdict"] != "PASS":
            flagged.append({"file": f, **result})

    if args.format == "json":
        print(json.dumps({"scanned": len(files), "flagged": len(flagged), "results": flagged}, indent=2))
    else:
        print(f"Scanned {len(files)} inputs — {len(flagged)} flagged")
        for f in flagged:
            print(f"  {f['verdict']} [{f['score']}] {f['file']}")
    return 1 if flagged else 0


def build_parser():
    p = argparse.ArgumentParser(prog="promptshield", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--format", choices=["text", "json"], default="text")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", parents=[common], help="scan a single input for injection")
    s.add_argument("--text", help="text to scan")
    s.add_argument("--file", help="file to scan")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("batch", parents=[common], help="scan multiple files (glob patterns)")
    s.add_argument("files", nargs="+", help="file paths or globs")
    s.set_defaults(func=cmd_batch)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
