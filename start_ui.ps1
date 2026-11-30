$ErrorActionPreference = 'Stop'
$guardianPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $guardianPython)) {
    throw 'Set up .venv using README.md first, then run this launcher again.'
}
Push-Location -LiteralPath $PSScriptRoot
try {
    & $guardianPython -m iot_guardian_ui @args
}
finally {
    Pop-Location
}
