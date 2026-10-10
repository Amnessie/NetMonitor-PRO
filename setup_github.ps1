# NetMonitor PRO - GitHub Setup Script
# Run this once from the project folder to create the repo and push everything.
# Requirements: Git (https://git-scm.com) and GitHub CLI (https://cli.github.com)

$ErrorActionPreference = "Stop"
$repoName   = "NetMonitor-PRO"
$repoDesc   = "Full-featured LAN security monitor and presence detector for ESP8266. Scans your network, names every device, watches who's home, learns what's normal, and alerts you on Telegram."
$visibility = "public"   # or "private"

Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  NetMonitor PRO - GitHub Setup" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""

# ── Check Git ────────────────────────────────────────────────
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Host "Git not found. Download it from https://git-scm.com and re-run this script." -ForegroundColor Red
    exit 1
}

# ── Check GitHub CLI ─────────────────────────────────────────
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Write-Host "GitHub CLI (gh) not found." -ForegroundColor Yellow
    Write-Host "Install it from https://cli.github.com, then run: gh auth login" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Alternatively, create the repo manually on github.com and run:" -ForegroundColor Yellow
    Write-Host "  git init" -ForegroundColor White
    Write-Host "  git add ." -ForegroundColor White
    Write-Host "  git commit -m `"Initial release: NetMonitor PRO v18`"" -ForegroundColor White
    Write-Host "  git remote add origin https://github.com/YOUR_USERNAME/$repoName.git" -ForegroundColor White
    Write-Host "  git push -u origin main" -ForegroundColor White
    exit 1
}

# ── Check gh auth ────────────────────────────────────────────
$authStatus = gh auth status 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "Not logged in to GitHub CLI. Running: gh auth login" -ForegroundColor Yellow
    gh auth login
}

# ── Init git repo ────────────────────────────────────────────
if (-not (Test-Path ".git")) {
    Write-Host "Initialising git repository..." -ForegroundColor Green
    git init
    git checkout -b main
} else {
    Write-Host "Git repository already exists." -ForegroundColor Green
}

# ── Stage and commit ─────────────────────────────────────────
Write-Host "Staging files..." -ForegroundColor Green
git add .
git status

Write-Host ""
$msg = Read-Host "Commit message [Initial release: NetMonitor PRO v18]"
if ([string]::IsNullOrWhiteSpace($msg)) { $msg = "Initial release: NetMonitor PRO v18" }
git commit -m $msg

# ── Create GitHub repo and push ──────────────────────────────
Write-Host ""
Write-Host "Creating GitHub repository '$repoName'..." -ForegroundColor Green
gh repo create $repoName --description $repoDesc --$visibility --source=. --remote=origin --push

Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  Done!" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Cyan
$username = gh api user --jq .login
Write-Host "Your repo: https://github.com/$username/$repoName" -ForegroundColor White
Write-Host ""
Write-Host "Recommended next steps:" -ForegroundColor Yellow
Write-Host "  1. Add a screenshot to the repo (drag a .png into the README on github.com)" -ForegroundColor White
Write-Host "  2. Add topics on GitHub: esp8266, arduino, network-monitor, home-security, telegram-bot" -ForegroundColor White
Write-Host "  3. Go to Settings → About → Website and paste your repo URL" -ForegroundColor White
