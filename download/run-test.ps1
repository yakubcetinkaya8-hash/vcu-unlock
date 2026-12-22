$ErrorActionPreference = "Stop"
Write-Host "shared folder:" (Get-ChildItem $PSScriptRoot | Select-Object -ExpandProperty Name)
$gw = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 1).NextHop
Write-Host "host ip (gateway):" $gw
$exe = Join-Path $PSScriptRoot "nyxride.exe"
Write-Host "starting $exe $gw 4444"
& $exe $gw 4444
Write-Host "exit code:" $LASTEXITCODE
