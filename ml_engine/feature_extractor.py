import math
import ast
import re
from collections import Counter
from typing import Dict, Any

def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon entropy to distinguish real keys from placeholders like DUMMY_KEY_123."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())

def calculate_code_complexity(code_snippet: str) -> int:
    """Computes cyclomatic-style branching complexity via Python AST (with regex fallback)."""
    try:
        tree = ast.parse(code_snippet)
        complexity = 1
        for node in ast.walk(tree):
            if isinstance(node, (ast.If, ast.For, ast.While, ast.Try, ast.With, ast.ExceptHandler)):
                complexity += 1
        return complexity
    except SyntaxError:
        # Fallback for non-Python snippets (JS, YAML, Dockerfile, etc.)
        keywords = re.findall(r'\b(if|else|for|while|catch|case|&&|\|\|)\b', code_snippet)
        return 1 + len(keywords)

def extract_path_features(file_path: str) -> Dict[str, int]:
    """Extracts structural context from the file path."""
    path_lower = file_path.lower().replace("\\", "/")
    return {
        "is_test_file": int(any(k in path_lower for k in ["/test", "test_", "_test.", "/mock", "/fixture"])),
        "is_doc_or_example": int(any(k in path_lower for k in ["/docs", "/example", "/sample", ".md", ".txt"])),
        "is_src_file": int(any(k in path_lower for k in ["/src/", "/app/", "/core/", "/api/", "/lib/"])),
        "path_depth": path_lower.count("/")
    }

def extract_features(finding: Dict[str, Any]) -> Dict[str, float]:
    """
    Converts a raw scanner finding dict into a flat numerical feature vector.
    Expected finding keys: 'matched_string', 'code_snippet', 'file_path', 'scanner_confidence', 'severity'
    """
    secret_or_match = finding.get("matched_string", "")
    snippet = finding.get("code_snippet", "")
    file_path = finding.get("file_path", "")

    confidence_map = {"LOW": 0.25, "MEDIUM": 0.5, "HIGH": 0.85, "CRITICAL": 1.0}
    raw_conf = str(finding.get("scanner_confidence", "MEDIUM")).upper()
    scanner_conf_score = confidence_map.get(raw_conf, 0.5)

    path_feats = extract_path_features(file_path)

    return {
        "shannon_entropy": calculate_shannon_entropy(secret_or_match),
        "match_length": len(secret_or_match),
        "has_placeholder_word": int(bool(re.search(r'(dummy|test|example|fake|sample|placeholder|changeme|12345)', secret_or_match, re.I))),
        "code_complexity": calculate_code_complexity(snippet),
        "snippet_line_count": len(snippet.splitlines()),
        "scanner_confidence": scanner_conf_score,
        **path_feats
    }