$ErrorActionPreference = "Stop"
$Project = Split-Path $PSScriptRoot -Parent
Set-Location $Project

$Python = Join-Path $Project ".venv\Scripts\python.exe"
if (!(Test-Path $Python)) {
    throw "Project virtual environment not found at .venv\Scripts\python.exe. Keep the existing NIRANTARA environment; do not delete it."
}
if (!(Test-Path (Join-Path $Project ".env.db"))) {
    throw ".env.db is missing. It must contain the private PostgreSQL bootstrap and role credentials. Do not upload it."
}
if (!(Test-Path (Join-Path $Project "data\nirantara.db"))) {
    throw "The current SQLite database was not found. No migration was attempted."
}

$AppListener = Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue
if ($AppListener) {
    throw "NIRANTARA appears to be running on port 8765. Stop its terminal with CTRL+C, then rerun this script so the final SQLite backup is consistent."
}

$ContainerState = docker inspect nirantara-postgres --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}'
if ($LASTEXITCODE -ne 0 -or $ContainerState -notmatch '^running\|healthy$') {
    throw "PostgreSQL container is not healthy: $ContainerState"
}

# Create and persist the HMAC key used to sign transaction-local tenant context.
# The runtime database role cannot read this key from PostgreSQL; only the app process
# receives it from the private environment file.
$DbSettings = Get-Content -LiteralPath (Join-Path $Project ".env.db") -Raw | ConvertFrom-StringData
$TenantSecret = [string]$DbSettings["NIRANTARA_TENANT_CONTEXT_SECRET"]
if ([string]::IsNullOrWhiteSpace($TenantSecret)) {
    $SecretBytes = New-Object byte[] 64
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $Rng.GetBytes($SecretBytes) } finally { $Rng.Dispose() }
    $TenantSecret = [Convert]::ToBase64String($SecretBytes).TrimEnd('=').Replace('+','-').Replace('/','_')
    $Utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::AppendAllText((Join-Path $Project ".env.db"), "`r`nNIRANTARA_TENANT_CONTEXT_SECRET=$TenantSecret`r`n", $Utf8)
    Write-Host "Generated and stored a private signed-tenant-context key in .env.db." -ForegroundColor Green
}
if ($TenantSecret.Length -lt 64) { throw "NIRANTARA_TENANT_CONTEXT_SECRET must be at least 64 characters." }

# Install pgcrypto using the database bootstrap identity. The Alembic migration
# itself runs as nirantara_owner and cannot create privileged extensions.
$DbName = [string]$DbSettings["POSTGRES_DB"]
$BootstrapUser = [string]$DbSettings["POSTGRES_USER"]
if ([string]::IsNullOrWhiteSpace($DbName)) { $DbName = "nirantara" }
if ([string]::IsNullOrWhiteSpace($BootstrapUser)) { $BootstrapUser = "nirantara_bootstrap" }
docker exec nirantara-postgres psql -X -v ON_ERROR_STOP=1 -U $BootstrapUser -d $DbName -c "CREATE EXTENSION IF NOT EXISTS pgcrypto;"
if ($LASTEXITCODE -ne 0) { throw "Could not install pgcrypto. No migration was attempted." }

# Create a fresh cutover backup now, not from an earlier development snapshot.
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$BackupDir = Join-Path (Split-Path $Project -Parent) "NIRANTARA_BACKUP_PRE_CUTOVER_$Stamp"
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
$BackupDatabase = Join-Path $BackupDir "nirantara_pre_postgres.sqlite"
$env:NR_SQLITE_SOURCE = Join-Path $Project "data\nirantara.db"
$env:NR_SQLITE_BACKUP = $BackupDatabase

@'
import os, sqlite3
source = sqlite3.connect(os.environ["NR_SQLITE_SOURCE"], timeout=20)
dest = sqlite3.connect(os.environ["NR_SQLITE_BACKUP"])
try:
    source.backup(dest)
    integrity = dest.execute("PRAGMA integrity_check").fetchone()[0]
    violations = dest.execute("PRAGMA foreign_key_check").fetchall()
    if integrity != "ok" or violations:
        raise RuntimeError(f"SQLite backup validation failed: integrity={integrity}, foreign_key_violations={len(violations)}")
    print("FRESH SQLITE BACKUP VERIFIED")
    print("Tables:")
    for (name,) in dest.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"):
        safe = '"' + name.replace('"', '""') + '"'
        count = dest.execute(f"SELECT COUNT(*) FROM {safe}").fetchone()[0]
        print(f"  {name}: {count}")
finally:
    source.close()
    dest.close()
'@ | & $Python -
if ($LASTEXITCODE -ne 0) { throw "Fresh SQLite backup failed. PostgreSQL has not been modified." }
Get-FileHash $BackupDatabase -Algorithm SHA256 | Format-List | Out-String | Set-Content "$BackupDatabase.sha256.txt" -Encoding ASCII
foreach ($Folder in @("evidence", "quarantine")) {
    $SourceFolder = Join-Path $Project "data\$Folder"
    if (Test-Path $SourceFolder) {
        Copy-Item -LiteralPath $SourceFolder -Destination $BackupDir -Recurse -Force
    }
}
Write-Host "Fresh cutover backup: $BackupDatabase" -ForegroundColor Green

Write-Host "Installing application and test dependencies..." -ForegroundColor Cyan
& $Python -m pip install --disable-pip-version-check -r requirements-dev.txt
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed. No database migration was attempted." }

Write-Host "Running the existing SQLite-backed API and database adapter tests..." -ForegroundColor Cyan
$PreviousBackend = $env:NIRANTARA_DB_BACKEND
$env:NIRANTARA_DB_BACKEND = "sqlite"
& $Python -m pytest -q
$TestExit = $LASTEXITCODE
if ($null -eq $PreviousBackend) { Remove-Item Env:NIRANTARA_DB_BACKEND -ErrorAction SilentlyContinue } else { $env:NIRANTARA_DB_BACKEND = $PreviousBackend }
if ($TestExit -ne 0) { throw "Pre-migration application tests failed. PostgreSQL schema was not changed." }

Write-Host "Applying version-controlled Alembic schema..." -ForegroundColor Cyan
& $Python -m alembic -c alembic.ini upgrade head
if ($LASTEXITCODE -ne 0) { throw "Alembic migration failed. SQLite remains unchanged; inspect the error before retrying." }

Write-Host "Importing verified SQLite data into PostgreSQL..." -ForegroundColor Cyan
& $Python scripts\migrate_sqlite_to_postgres.py --source $BackupDatabase --report (Join-Path $BackupDir "postgres_migration_report.json")
if ($LASTEXITCODE -ne 0) { throw "Data import failed or was rolled back. Do not change the application database setting." }

Write-Host "Testing two-tenant Row-Level Security, composite foreign keys and least privilege..." -ForegroundColor Cyan
& $Python scripts\verify_tenant_isolation.py
if ($LASTEXITCODE -ne 0) { throw "Tenant-isolation test failed. Keep NIRANTARA on SQLite until reviewed." }

Write-Host "Confirming Alembic revision..." -ForegroundColor Cyan
& $Python -m alembic -c alembic.ini current
if ($LASTEXITCODE -ne 0) { throw "Could not read the current Alembic revision." }

Write-Host "`nDATABASE SCHEMA AND DATA MIGRATION COMPLETED." -ForegroundColor Green
Write-Host "SQLite source and fresh pre-cutover backup were not modified."
Write-Host "PostgreSQL is migrated, but do not cut over until API tests and restore rehearsal pass."
Write-Host "Migration report: $(Join-Path $BackupDir 'postgres_migration_report.json')"
