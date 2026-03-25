# OpenClaw Guard Skill

用于 OpenClaw 的防恶意提示注入 Skill，覆盖三类风险：
- 恶意提问注入
- 网页内容注入
- Skill 安装包内恶意内容

## 功能
- 系统提示防护模板：`templates/system_guard_prompt.txt`
- 运行时前后置检查：`scripts/guard_engine.py`
- 安装包完整性：`scripts/generate_manifest.py` + `validate_skill_package`
- 可配置策略：`policy.yaml`
- 单元测试：`tests/test_guard_engine.py`

## 对外接口
在 `scripts/guard_engine.py` 中提供：
- `evaluate_input(input_text, source, policy_path=None)`
- `sanitize_context(context, policy_path=None)`
- `evaluate_output(output_text, policy_path=None)`
- `validate_skill_package(package_path, policy_path=None, publisher=None)`

## 一键安装到 OpenClaw

### 方式一：真正一键（推荐）
在 OpenClaw 机器上执行下面一条命令，会自动下载并安装到默认 Skills 目录：

```powershell
powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/vanbanana/openclaw-guard-skill/main/scripts/install_openclaw_guard.ps1 -UseBasicParsing | iex"
```

默认安装目录优先级：
1. `$env:CODEX_HOME\skills\openclaw-guard`
2. `$HOME\.codex\skills\openclaw-guard`

### 方式二：本地克隆后一键安装

```powershell
git clone https://github.com/vanbanana/openclaw-guard-skill.git
cd openclaw-guard-skill
powershell -ExecutionPolicy Bypass -File .\scripts\install_openclaw_guard.ps1
```

### 方式三：指定安装目录

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_openclaw_guard.ps1 -TargetRoot "D:\openclaw\skills"
```

## 快速验证
```powershell
python scripts/generate_manifest.py --path . --output manifest.sha256.json
python scripts/validate_package.py --path .
python -m unittest discover -s tests -p "test_*.py"
```

## OpenClaw 接入建议
1. 在模型调用前执行 `evaluate_input` 与 `sanitize_context`。
2. 在模型输出草稿后执行 `evaluate_output`。
3. 在安装第三方 Skill 时执行 `validate_skill_package`。

## 发布到 GitHub
本仓库已按可发布结构组织。若已安装 `gh`：
```powershell
git add .
git commit -m "feat: add openclaw guard skill"
git branch -M main
gh repo create openclaw-guard-skill --public --source . --remote origin --push
```
