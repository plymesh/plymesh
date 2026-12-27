# Installs packages on this computer, uses them, and removes them again:
# test-package.ps1 <client> <control>
# Only for computers that nobody needs, such as those of the CI. Has to be run as administrator.
param([Parameter(Mandatory)][string]$Client, [Parameter(Mandatory)][string]$Control)
$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
function Get-SystemPath { (Get-Item $key).GetValue('Path', $null, 'DoNotExpandEnvironmentNames') }
function Install {
    foreach ($file in $Control, $Client) {
        $setup = Start-Process $file '/S' -PassThru -Wait
        if ($setup.ExitCode -ne 0) { throw "the installer ends with $($setup.ExitCode)" }
    }
}
function Wait-Interface {
    foreach ($i in 1..40) {
        if ((plymesh-client network list) -match 'interface Plymesh test') { return }
        Start-Sleep -Milliseconds 500
    }
    plymesh-client network list
    Get-Content "$env:ProgramFiles\Plymesh\data\client.log"
    throw 'there is no interface'
}
$before = Get-SystemPath

Install
# As in a new terminal.
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
plymesh-client --version
plymesh-control --version
plymesh-control network create test
$code = plymesh-control key create test
plymesh-client network join $code --computer this
Wait-Interface
plymesh-client network list
plymesh-client doctor
if ($LASTEXITCODE -ne 0) { throw 'doctor has found something' }

# A new version keeps everything.
Install
Wait-Interface
if (-not ((plymesh-control member list) -match 'this')) { throw 'the member is gone' }

foreach ($directory in "$env:ProgramFiles\Plymesh", "$env:ProgramFiles\Plymesh Control") {
    Start-Process "$directory\uninstall.exe" '/S' -Wait
    # It continues as another program.
    foreach ($i in 1..40) { if (Test-Path "$directory\uninstall.exe") { Start-Sleep -Milliseconds 500 } }
    $left = @(Get-ChildItem $directory).Name
    if ("$left" -ne 'data') { throw "something is left: $left" }
}
if ((Get-SystemPath) -ne $before) { throw 'PATH is not the same' }
if (Get-Service plymesh-client, plymesh-control -ErrorAction SilentlyContinue) { throw 'the service is still there' }
if (Get-NetAdapter -IncludeHidden | Where-Object Name -Like 'Plymesh*') { throw 'the interface is still there' }
'everything works'
