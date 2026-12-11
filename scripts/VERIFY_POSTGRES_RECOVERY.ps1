$ErrorActionPreference = "Stop"
$Project = Split-Path $PSScriptRoot -Parent
Set-Location $Project
$Python = Join-Path $Project ".venv\Scripts\python.exe"
$EnvFile = Join-Path $Project ".env.db"
$Container = "nirantara-postgres"

if (!(Test-Path $Python)) { throw "Project virtual environment is missing." }
if (!(Test-Path $EnvFile)) { throw "Private .env.db is missing." }
$State = docker inspect $Container --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}'
if ($LASTEXITCODE -ne 0 -or $State -notmatch '^running\|healthy$') {
    throw "PostgreSQL container is not healthy: $State"
}

Write-Host "[1/3] Creating and hashing a PostgreSQL logical backup..." -ForegroundColor Cyan
& (Join-Path $PSScriptRoot "backup_postgres.ps1")
if ($LASTEXITCODE -ne 0) { throw "PostgreSQL backup failed." }

$BackupRoot = Join-Path (Split-Path $Project -Parent) "NIRANTARA_POSTGRES_BACKUPS"
$LatestBackup = Get-ChildItem -LiteralPath $BackupRoot -Filter "nirantara_*.dump" -File |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if (!$LatestBackup) { throw "Backup script did not produce a .dump archive." }

Write-Host "[2/3] Restoring the backup into an isolated temporary database..." -ForegroundColor Cyan
& (Join-Path $PSScriptRoot "restore_rehearsal.ps1") -BackupFile $LatestBackup.FullName
if ($LASTEXITCODE -ne 0) { throw "Restore rehearsal failed." }

Write-Host "[3/3] Running a read-only retention audit..." -ForegroundColor Cyan
$OrganizationId = docker exec $Container psql -X -A -t -v ON_ERROR_STOP=1 -U nirantara_bootstrap -d nirantara -c "SELECT id FROM app.organizations ORDER BY created_at LIMIT 1"
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($OrganizationId)) {
    throw "Could not identify an organization for the retention dry-run."
}
$Report = Join-Path $BackupRoot "retention_audit_$((Get-Date).ToString('yyyyMMdd_HHmmss')).json"
& $Python (Join-Path $Project "scripts\retention_audit.py") --organization-id $OrganizationId.Trim() --output $Report
if ($LASTEXITCODE -ne 0) { throw "Retention dry-run failed." }

Write-Host "RECOVERY VERIFICATION COMPLETED" -ForegroundColor Green
Write-Host "Logical backup: $($LatestBackup.FullName)"
Write-Host "Restore rehearsal: passed"
Write-Host "Retention audit: read-only; no deletion is performed"
Write-Host "Retention report: $Report"
Write-Host "NOTE: Local pg_dump/restore verification is not managed point-in-time recovery."
