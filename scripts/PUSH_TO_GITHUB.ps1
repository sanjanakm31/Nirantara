[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https://github\.com/[^/]+/[^/]+(?:\.git)?$')]
    [string]$RepositoryUrl
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $ProjectRoot

function Invoke-Git {
    param([string[]]$Arguments)
    & git @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Git command failed: git $($Arguments -join ' ')" }
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw 'Git is not installed. Install Git for Windows, reopen PowerShell, and run this script again.'
}

if (-not (Test-Path (Join-Path $ProjectRoot '.git'))) {
    Invoke-Git @('init')
}

$alreadyTracked = @(& git ls-files | Where-Object {
    ($_ -match '(^|/)\.env[^/]*$' -and $_ -notmatch '(^|/)\.env(\.db)?\.example$') -or
    $_ -match '(^|/)\.venv/' -or
    $_ -match '(^|/)data/.*\.(db|sqlite|sqlite3)$' -or
    $_ -match '(^|/)backups?/' -or
    $_ -match '\.(dump|backup)$'
})
if ($alreadyTracked.Count -gt 0) {
    throw "Git already tracks protected local files. Remove them from repository history before pushing: $($alreadyTracked -join ', ')"
}

$remote = (& git remote get-url origin 2>$null)
if ($LASTEXITCODE -eq 0 -and $remote) {
    Invoke-Git @('remote', 'set-url', 'origin', $RepositoryUrl)
} else {
    Invoke-Git @('remote', 'add', 'origin', $RepositoryUrl)
}

Invoke-Git @('add', '-A')

$staged = @(& git diff --cached --name-only)
$unsafe = @($staged | Where-Object {
    ($_ -match '(^|/)\.env[^/]*$' -and $_ -notmatch '(^|/)\.env(\.db)?\.example$') -or
    $_ -match '(^|/)\.venv/' -or
    $_ -match '(^|/)__pycache__/' -or
    $_ -match '(^|/)data/.*\.(db|sqlite|sqlite3)$' -or
    $_ -match '(^|/)backups?/' -or
    $_ -match '\.(dump|backup)$'
})
if ($unsafe.Count -gt 0) {
    & git reset -- $unsafe | Out-Null
    throw "Protected local files were excluded from the commit: $($unsafe -join ', '). Review .gitignore before pushing."
}

& git diff --cached --quiet
$hasChanges = ($LASTEXITCODE -ne 0)
if ($hasChanges) {
    Invoke-Git @('commit', '-m', 'Release NIRANTARA portfolio demo')
} else {
    Write-Host 'No new changes to commit.' -ForegroundColor Yellow
}

Invoke-Git @('branch', '-M', 'main')
Invoke-Git @('push', '-u', 'origin', 'main')
Write-Host ''
Write-Host 'NIRANTARA source pushed to GitHub successfully.' -ForegroundColor Green
Write-Host 'Next: open Render Dashboard > New > Blueprint and select this repository.' -ForegroundColor Cyan
