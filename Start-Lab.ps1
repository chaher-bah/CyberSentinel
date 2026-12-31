param([ValidateSet('start','status','evaluate','wait','test','stop')][string]$Action='start')
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Docker Desktop est requis.' }
docker info --format '{{.ServerVersion}}'
if ($LASTEXITCODE -ne 0) { throw 'Démarrer Docker Desktop puis relancer cette commande.' }
switch ($Action) {
    'start' { docker compose up --build -d; if ($LASTEXITCODE -eq 0) { Write-Host 'Ouvrir http://127.0.0.1:8501 et http://127.0.0.1:8502 pour CampusDocs.' } }
    'status' { docker compose ps; docker compose exec -T lab python -m lab.control status }
    'evaluate' { docker compose exec -T lab python -m lab.control evaluate }
    'wait' { docker compose exec -T lab python -m lab.control wait }
    'test' { docker compose exec -T lab python -m unittest discover -s tests -v }
    'stop' { docker compose down }
}
if ($LASTEXITCODE -ne 0) { throw "Commande terminée avec le code $LASTEXITCODE" }
