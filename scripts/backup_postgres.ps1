param(
    [string]$Container = "nirantara-postgres",
    [string]$BackupRoot = ""
)
$ErrorActionPreference = "Stop"
$Project = Split-Path $PSScriptRoot -Parent
if ([string]::IsNullOrWhiteSpace($BackupRoot)) {
    $BackupRoot = Join-Path (Split-Path $Project -Parent) "NIRANTARA_POSTGRES_BACKUPS"
}
New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Name = "nirantara_$Stamp.dump"
$ContainerPath = "/tmp/$Name"
$LocalPath = Join-Path $BackupRoot $Name

$State = docker inspect $Container --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}'
if ($LASTEXITCODE -ne 0 -or $State -notmatch '^running\|healthy$') {
    throw "PostgreSQL container is not healthy: $State"
}

docker exec $Container sh -c "pg_dump -U \`$POSTGRES_USER -d \`$POSTGRES_DB -Fc -f '$ContainerPath' && pg_restore --list '$ContainerPath' >/dev/null"
if ($LASTEXITCODE -ne 0) { throw "pg_dump or archive-list verification failed." }
docker cp "${Container}:$ContainerPath" $LocalPath
if ($LASTEXITCODE -ne 0) { throw "Could not copy backup from container." }
docker exec $Container rm -f $ContainerPath | Out-Null

# Evidence/quarantine files are separate from PostgreSQL and must be backed up too.
$DataRoot = Join-Path $Project "data"
foreach ($Folder in @("evidence", "quarantine")) {
    $Source = Join-Path $DataRoot $Folder
    if (Test-Path $Source) {
        Copy-Item -LiteralPath $Source -Destination (Join-Path $BackupRoot "${Stamp}_$Folder") -Recurse -Force
    }
}

$Hash = Get-FileHash -LiteralPath $LocalPath -Algorithm SHA256
$Hash | Format-List | Out-String | Set-Content -LiteralPath "$LocalPath.sha256.txt" -Encoding ASCII
Write-Host "VERIFIED POSTGRESQL BACKUP CREATED" -ForegroundColor Green
Write-Host "File: $LocalPath"
Write-Host "SHA256: $($Hash.Hash)"
Write-Host "Note: This is a local logical backup, not managed PITR."
