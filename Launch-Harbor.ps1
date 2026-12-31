$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $root 'src\Harbor.Desktop\bin\Release\net10.0-windows\Harbor.Desktop.exe'

if (-not (Test-Path $exe)) {
    Write-Host 'Building Harbor.UI...'
    Push-Location (Join-Path $root 'src\Harbor.UI')
    npm run build
    if ($LASTEXITCODE -ne 0) { throw 'Harbor.UI build failed.' }
    Pop-Location

    Write-Host 'Building Harbor.sln (Release)...'
    dotnet build (Join-Path $root 'Harbor.sln') -c Release
    if ($LASTEXITCODE -ne 0) { throw 'Harbor.sln build failed.' }
}

Start-Process -FilePath $exe
