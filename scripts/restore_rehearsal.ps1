param(
    [Parameter(Mandatory=$true)][string]$BackupFile,
    [string]$Container = "nirantara-postgres",
    [switch]$KeepRestoreDatabase
)
$ErrorActionPreference = "Stop"
$Project = Split-Path $PSScriptRoot -Parent
$Python = Join-Path $Project ".venv\Scripts\python.exe"
$BackupFile = (Resolve-Path -LiteralPath $BackupFile).Path
$EnvFile = Join-Path $Project ".env.db"
if (!(Test-Path $EnvFile)) { throw "Private .env.db is missing." }
if (!(Test-Path $Python)) { throw "Project Python environment is missing." }

$DbSettings = Get-Content -LiteralPath $EnvFile -Raw | ConvertFrom-StringData
$AppPassword = [string]$DbSettings["NIRANTARA_APP_PASSWORD"]
if ([string]::IsNullOrWhiteSpace($AppPassword)) { throw "NIRANTARA_APP_PASSWORD is missing." }

$Base = "nr_restore_" + (Get-Date -Format "MMddHHmmss")
$RestoreDb = $Base.Substring(0, [Math]::Min(60, $Base.Length))
$ContainerPath = "/tmp/$RestoreDb.dump"
$OldDatabaseName = $env:POSTGRES_DB
$env:POSTGRES_DB = $RestoreDb

$State = docker inspect $Container --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}'
if ($LASTEXITCODE -ne 0 -or $State -notmatch '^running\|healthy$') {
    $env:POSTGRES_DB = $OldDatabaseName
    throw "PostgreSQL container is not healthy: $State"
}

$Created = $false
try {
    docker cp $BackupFile "${Container}:$ContainerPath"
    if ($LASTEXITCODE -ne 0) { throw "Could not copy backup into container." }

    # Recreate ownership semantics: restored application objects must belong to the
    # non-login schema owner, not the bootstrap superuser.
    docker exec $Container psql -X -v ON_ERROR_STOP=1 -U nirantara_bootstrap -d postgres -c "CREATE DATABASE $RestoreDb OWNER nirantara_owner"
    if ($LASTEXITCODE -ne 0) { throw "Could not create isolated restore database." }
    $Created = $true
    docker exec $Container psql -X -v ON_ERROR_STOP=1 -U nirantara_bootstrap -d postgres -c "REVOKE ALL ON DATABASE $RestoreDb FROM PUBLIC; GRANT CONNECT ON DATABASE $RestoreDb TO nirantara_owner, nirantara_migrator, nirantara_app;"
    if ($LASTEXITCODE -ne 0) { throw "Could not configure restore-database connection grants." }

    docker exec $Container psql -X -v ON_ERROR_STOP=1 -U nirantara_bootstrap -d $RestoreDb -c "CREATE EXTENSION IF NOT EXISTS postgis; CREATE EXTENSION IF NOT EXISTS postgis_topology; CREATE EXTENSION IF NOT EXISTS pgcrypto;"
    if ($LASTEXITCODE -ne 0) { throw "Could not prepare PostGIS extensions in restore database." }

    docker exec $Container pg_restore --no-owner --role=nirantara_owner --exit-on-error -U nirantara_bootstrap -d $RestoreDb $ContainerPath
    if ($LASTEXITCODE -ne 0) { throw "pg_restore failed." }

    $Check = docker exec $Container psql -X -A -t -v ON_ERROR_STOP=1 -U nirantara_bootstrap -d $RestoreDb -c "SELECT current_database() || '|' || (SELECT extversion FROM pg_extension WHERE extname='postgis') || '|' || (SELECT count(*) FROM app.organizations) || '|' || (SELECT count(*) FROM app.incidents) || '|' || (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='app' AND c.relkind='r' AND c.relname NOT IN ('alembic_version','tenant_context_secrets') AND c.relrowsecurity AND c.relforcerowsecurity) || '|' || (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='app.incidents'::regclass)"
    if ($LASTEXITCODE -ne 0) { throw "Restored database structural validation failed." }

    $parts = $Check.Trim().Split('|')
    if ($parts.Count -ne 6 -or [int]$parts[4] -ne 17 -or $parts[5] -ne "nirantara_owner") {
        throw "Restored schema validation failed. Expected 17 FORCE-RLS tables owned by nirantara_owner. Result: $Check"
    }

    # Run the same two-tenant RLS/composite-FK/security test suite against the restored DB.
    & $Python (Join-Path $Project "scripts\verify_tenant_isolation.py")
    if ($LASTEXITCODE -ne 0) { throw "Tenant isolation verification failed on restored database." }

    Write-Host "RESTORE REHEARSAL PASSED" -ForegroundColor Green
    Write-Host "Database|PostGIS|Organizations|Incidents|Forced RLS tables|Incident table owner"
    Write-Host $Check
    if ($KeepRestoreDatabase) {
        Write-Host "Restore database retained: $RestoreDb"
    }
}
finally {
    docker exec $Container rm -f $ContainerPath 2>$null | Out-Null
    if ($Created -and !$KeepRestoreDatabase) {
        docker exec $Container psql -X -v ON_ERROR_STOP=1 -U nirantara_bootstrap -d postgres -c "DROP DATABASE IF EXISTS $RestoreDb WITH (FORCE)" 2>$null | Out-Null
    }
    if ($null -eq $OldDatabaseName) {
        Remove-Item Env:POSTGRES_DB -ErrorAction SilentlyContinue
    } else {
        $env:POSTGRES_DB = $OldDatabaseName
    }
}
