param(
    [string]$Repo = "https://github.com/vanbanana/openclaw-guard-skill.git",
    [string]$SkillName = "openclaw-guard",
    [string]$TargetRoot = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($TargetRoot)) {
    if ($env:CODEX_HOME) {
        $TargetRoot = Join-Path $env:CODEX_HOME "skills"
    } else {
        $TargetRoot = Join-Path $HOME ".codex\skills"
    }
}

$targetPath = Join-Path $TargetRoot $SkillName
$tempPath = Join-Path ([System.IO.Path]::GetTempPath()) ("openclaw-guard-" + [guid]::NewGuid().ToString("N"))

Write-Host "目标路径: $targetPath"
New-Item -ItemType Directory -Force -Path $TargetRoot | Out-Null

if (Test-Path $targetPath) {
    Remove-Item -Recurse -Force $targetPath
}

try {
    git clone --depth 1 $Repo $tempPath | Out-Null
    Copy-Item -Recurse -Force (Join-Path $tempPath "*") $targetPath
    Write-Host "安装完成: $targetPath"
    Write-Host "可检查文件: $(Join-Path $targetPath 'SKILL.md')"
} finally {
    if (Test-Path $tempPath) {
        Remove-Item -Recurse -Force $tempPath
    }
}
