$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw 'Install Docker with Compose and start its engine.'
    }
    docker compose version
    if ($LASTEXITCODE -ne 0) { throw 'Install the Docker Compose plugin.' }
    docker compose up --build --wait
    if ($LASTEXITCODE -ne 0) {
        throw 'Check docker compose ps -a. For a busy port, see Stop, restart or diagnose in README.md.'
    }
    docker compose exec -T auth python /quickstart/local.py links
    if ($LASTEXITCODE -ne 0) { throw 'Check the auth service with docker compose ps.' }
}
finally {
    Pop-Location
}
