from guard_engine import validate_skill_package
import argparse
import json


def main() -> None:
    parser = argparse.ArgumentParser(description="校验 Skill 安装包")
    parser.add_argument("--path", required=True, help="Skill 根目录")
    parser.add_argument("--policy", default=None, help="策略文件路径")
    parser.add_argument("--publisher", default=None, help="发布者")
    args = parser.parse_args()

    result = validate_skill_package(args.path, args.policy, args.publisher)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
