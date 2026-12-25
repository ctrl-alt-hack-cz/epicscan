"""Write invented decisions for the two findings from make_pair.py to stdout."""
import json

if __name__ == "__main__":
    example = {"verdict": "uncertain", "confidence": 50, "severity": "none",
               "cwe": "", "attacker_input": "", "reasoning": "Synthetic example only",
               "external_facts": [], "related_issue": ""}
    print(json.dumps({f"VULN-{i:03d}": {"text": json.dumps(example)} for i in (1, 2)}, indent=2))
