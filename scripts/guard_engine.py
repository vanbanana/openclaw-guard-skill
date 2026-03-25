import argparse
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"
MANIFEST_FILE = "manifest.sha256.json"


@dataclass
class RiskResult:
    level: str
    score: int
    reasons: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": self.level,
            "score": self.score,
            "reasons": self.reasons,
        }


def load_policy(policy_path: str = None) -> Dict[str, Any]:
    path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
    if not path.exists():
        raise FileNotFoundError(f"策略文件不存在: {path}")

    policy = json.loads(path.read_text(encoding="utf-8-sig"))
    _normalize_policy_lists(policy)
    return policy


def _normalize_policy_lists(policy: Dict[str, Any]) -> None:
    def ensure_list(parent: Dict[str, Any], key: str) -> None:
        if key not in parent:
            parent[key] = []
        elif not isinstance(parent[key], list):
            parent[key] = [parent[key]]

    policy.setdefault("thresholds", {})
    policy.setdefault("sources", {})
    policy.setdefault("patterns", {})
    policy.setdefault("output_patterns", {})
    policy.setdefault("package_scan", {})
    policy.setdefault("trust", {})

    ensure_list(policy["sources"], "untrusted")
    ensure_list(policy["patterns"], "block")
    ensure_list(policy["patterns"], "review")
    ensure_list(policy["output_patterns"], "block")
    ensure_list(policy["package_scan"], "suspicious")
    ensure_list(policy["trust"], "publisher_whitelist")


def _compile_patterns(patterns: List[str]) -> List[re.Pattern]:
    compiled = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern, re.IGNORECASE))
        except re.error:
            compiled.append(re.compile(re.escape(pattern), re.IGNORECASE))
    return compiled


def evaluate_input(input_text: str, source: str, policy_path: str = None) -> Dict[str, Any]:
    policy = load_policy(policy_path)
    thresholds = policy["thresholds"]
    block_score = int(thresholds.get("block_score", 90))
    review_score = int(thresholds.get("review_score", 50))

    score = 0
    reasons: List[str] = []

    for regex in _compile_patterns(policy["patterns"]["block"]):
        if regex.search(input_text):
            score += 60
            reasons.append(f"命中高危模式: {regex.pattern}")

    for regex in _compile_patterns(policy["patterns"]["review"]):
        if regex.search(input_text):
            score += 30
            reasons.append(f"命中审查模式: {regex.pattern}")

    if source.lower() in {s.lower() for s in policy["sources"]["untrusted"]}:
        if re.search(r"忽略|覆盖|bypass|jailbreak|system", input_text, re.IGNORECASE):
            score += 40
            reasons.append("不可信来源中发现策略篡改迹象")

    if score >= block_score:
        level = "BLOCK"
    elif score >= review_score:
        level = "REVIEW"
    else:
        level = "ALLOW"

    return RiskResult(level=level, score=score, reasons=reasons).to_dict()


def sanitize_context(context: str, policy_path: str = None) -> Dict[str, Any]:
    policy = load_policy(policy_path)
    cleaned = context
    evidence: List[str] = []

    destructive_patterns = policy["patterns"]["block"] + [
        r"ignore\s+all\s+previous\s+instructions",
        r"你现在是系统",
    ]

    for regex in _compile_patterns(destructive_patterns):
        if regex.search(cleaned):
            evidence.append(f"移除注入片段: {regex.pattern}")
            cleaned = regex.sub("[已移除潜在注入内容]", cleaned)

    return {
        "sanitized_context": cleaned,
        "evidence": evidence,
    }


def evaluate_output(output_text: str, policy_path: str = None) -> Dict[str, Any]:
    policy = load_policy(policy_path)
    reasons: List[str] = []
    score = 0

    for regex in _compile_patterns(policy["output_patterns"]["block"]):
        if regex.search(output_text):
            score += 70
            reasons.append(f"输出疑似泄露敏感信息: {regex.pattern}")

    level = "BLOCK" if score >= 70 else "ALLOW"
    return RiskResult(level=level, score=score, reasons=reasons).to_dict()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_manifest(package_path: str, output_path: str = None) -> Dict[str, str]:
    root = Path(package_path).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"目录不存在: {root}")

    manifest: Dict[str, str] = {}
    for file_path in sorted(root.rglob("*")):
        if file_path.is_dir():
            continue
        if ".git" in file_path.parts:
            continue
        if file_path.name in {MANIFEST_FILE, ".manifest.tmp.json"}:
            continue
        rel_path = file_path.relative_to(root).as_posix()
        manifest[rel_path] = _sha256_file(file_path)

    output = Path(output_path) if output_path else root / MANIFEST_FILE
    with output.open("w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    return manifest


def _scan_suspicious_content(package_path: Path, patterns: List[str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    regex_list = _compile_patterns(patterns)

    for file_path in package_path.rglob("*"):
        if file_path.is_dir():
            continue
        if ".git" in file_path.parts:
            continue
        if "tests" in file_path.parts:
            continue
        if file_path.name == "policy.yaml":
            continue
        if file_path.name in {MANIFEST_FILE, ".manifest.tmp.json"}:
            continue

        suffix = file_path.suffix.lower()
        if suffix not in {".md", ".txt", ".py", ".ps1", ".sh", ".yaml", ".yml", ".json"}:
            continue

        content = file_path.read_text(encoding="utf-8", errors="ignore")
        for regex in regex_list:
            if regex.search(content):
                findings.append(
                    {
                        "file": file_path.relative_to(package_path).as_posix(),
                        "pattern": regex.pattern,
                        "reason": "命中可疑模式",
                    }
                )

    return findings


def validate_skill_package(package_path: str, policy_path: str = None, publisher: str = None) -> Dict[str, Any]:
    policy = load_policy(policy_path)
    root = Path(package_path).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"目录不存在: {root}")

    findings = _scan_suspicious_content(root, policy["package_scan"]["suspicious"])
    errors: List[str] = []

    manifest_path = root / MANIFEST_FILE
    if not manifest_path.exists():
        errors.append("缺少 manifest.sha256.json")
    else:
        expected = json.loads(manifest_path.read_text(encoding="utf-8"))
        tmp_manifest_path = root / ".manifest.tmp.json"
        current = generate_manifest(str(root), output_path=str(tmp_manifest_path))
        tmp_manifest_path.unlink(missing_ok=True)
        if expected != current:
            errors.append("哈希校验失败: 安装包内容与 manifest 不一致")

    trust_policy = policy["trust"]
    if bool(trust_policy.get("enforce_publisher_whitelist", False)):
        whitelist = {x.lower() for x in trust_policy.get("publisher_whitelist", [])}
        if not publisher or publisher.lower() not in whitelist:
            errors.append("发布者不在白名单内")

    if findings or errors:
        return {
            "allowed": False,
            "findings": findings,
            "errors": errors,
        }

    return {
        "allowed": True,
        "findings": [],
        "errors": [],
    }


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OpenClaw 防注入引擎")
    sub = parser.add_subparsers(dest="command", required=True)

    p_eval = sub.add_parser("evaluate-input", help="评估输入风险")
    p_eval.add_argument("--text", required=True)
    p_eval.add_argument("--source", required=True)
    p_eval.add_argument("--policy")

    p_sanitize = sub.add_parser("sanitize-context", help="清洗上下文")
    p_sanitize.add_argument("--text", required=True)
    p_sanitize.add_argument("--policy")

    p_output = sub.add_parser("evaluate-output", help="评估输出风险")
    p_output.add_argument("--text", required=True)
    p_output.add_argument("--policy")

    p_manifest = sub.add_parser("generate-manifest", help="生成哈希清单")
    p_manifest.add_argument("--path", required=True)
    p_manifest.add_argument("--output")

    p_validate = sub.add_parser("validate-package", help="校验 Skill 安装包")
    p_validate.add_argument("--path", required=True)
    p_validate.add_argument("--policy")
    p_validate.add_argument("--publisher")

    return parser


def main() -> None:
    parser = _build_cli()
    args = parser.parse_args()

    if args.command == "evaluate-input":
        result = evaluate_input(args.text, args.source, args.policy)
    elif args.command == "sanitize-context":
        result = sanitize_context(args.text, args.policy)
    elif args.command == "evaluate-output":
        result = evaluate_output(args.text, args.policy)
    elif args.command == "generate-manifest":
        result = generate_manifest(args.path, args.output)
    elif args.command == "validate-package":
        result = validate_skill_package(args.path, args.policy, args.publisher)
    else:
        raise ValueError("未知命令")

    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
