from guard_engine import generate_manifest
import argparse


def main() -> None:
    parser = argparse.ArgumentParser(description="生成 Skill 完整性清单")
    parser.add_argument("--path", required=True, help="Skill 根目录")
    parser.add_argument("--output", default=None, help="清单输出路径")
    args = parser.parse_args()

    manifest = generate_manifest(args.path, args.output)
    print(f"已生成清单，文件数量: {len(manifest)}")


if __name__ == "__main__":
    main()
