param([ValidateSet('Check','Register','Unregister')][string]$Action='Check')
$ErrorActionPreference='Stop'
function Assert-ServerSignature([string]$Root,[string]$Name,[string]$Digest,[byte[]]$Signature) {
    if ($Signature.Length -ne 3309) {throw 'Invalid server update signature'}
    $binary=Join-Path $Root 'pulchra-server.exe'
    Assert-UpdatePath $binary
    & $binary --verify-update $Name $Digest ([Convert]::ToBase64String($Signature))
    if ($LASTEXITCODE -ne 0) {throw 'Invalid server update signature'}
}

function Assert-UpdatePath([string]$Path) {
    if ((Get-Item -Force -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Updater refuses redirected installation paths'
    }
}
function Get-InstalledVersion([string]$Root) {
    $file=Join-Path $Root 'installed-version'
    Assert-UpdatePath $file
    $value=[IO.File]::ReadAllText($file).Trim()
    if ($value -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {throw 'Invalid installed server version'}
    return [version]$value
}
function Invoke-ServerUpdate([string]$Root) {
    Assert-UpdatePath $Root
    if (!(Test-Path -LiteralPath (Join-Path $Root 'installer-v1'))) {throw 'Server is not installed'}
    $lockPath=Join-Path $Root 'update.lock'
    if (Test-Path -LiteralPath $lockPath) {Assert-UpdatePath $lockPath}
    try {$lock=[IO.File]::Open($lockPath,'OpenOrCreate','ReadWrite','None')} catch [IO.IOException] {return}
    $download=Join-Path $Root 'update-download.exe'
    try {
        $current=Get-InstalledVersion $Root
        $headers=@{'User-Agent'='PulchraServer-Updater';Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
        [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
        $release=Invoke-RestMethod -Uri 'https://api.github.com/repos/bs199pm/pulchra-server/releases/latest' -Headers $headers -TimeoutSec 60 -UseBasicParsing
        if ($release.draft -ne $false -or $release.prerelease -ne $false) {return}
        if ($release.tag_name -notmatch '^v((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))$') {throw 'Unexpected stable release tag'}
        $version=$Matches[1]
        if ([version]$version -le $current) {return}
        $name="pulchra-server-$version-windows-x86_64-setup.exe"
        $assets=@($release.assets | Where-Object name -eq $name)
        if ($assets.Count -ne 1 -or $assets[0].state -ne 'uploaded') {throw 'Stable release installer is not ready'}
        $asset=$assets[0]
        $url="https://github.com/bs199pm/pulchra-server/releases/download/v$version/$name"
        if ($asset.browser_download_url -cne $url -or $asset.digest -notmatch '^sha256:([a-fA-F0-9]{64})$') {
            throw 'Stable installer URL or SHA-256 is invalid'
        }
        $expected=$Matches[1]
        if ($asset.size -le 0 -or $asset.size -gt 2147483648) {throw 'Invalid installer size'}
        $signature=Invoke-WebRequest -Uri ($url+'.sig') -Headers $headers -TimeoutSec 60 -UseBasicParsing
        Assert-ServerSignature $Root $name $expected $signature.RawContentStream.ToArray()
        if (Test-Path -LiteralPath $download) {Assert-UpdatePath $download;Remove-Item -LiteralPath $download -Force}
        Invoke-WebRequest -Uri $url -Headers @{'User-Agent'='PulchraServer-Updater'} -OutFile $download -TimeoutSec 1800 -UseBasicParsing
        Assert-UpdatePath $download
        if ((Get-Item -LiteralPath $download).Length -ne $asset.size -or (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ine $expected) {
            throw 'Downloaded installer failed SHA-256 or size verification'
        }
        # Recheck after downloading in case a manual upgrade completed meanwhile.
        if ([version]$version -le (Get-InstalledVersion $Root)) {return}
        # Start-Process -Wait waits for the entire process tree, including the
        # newly started server. Wait only for the installer itself.
        $process=Start-Process -FilePath $download -ArgumentList '/S' -WindowStyle Hidden -PassThru
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) {throw "Server installer failed (exit $($process.ExitCode)); inspect the server log"}
        if ((Get-InstalledVersion $Root) -lt [version]$version) {throw 'Installer did not complete the new version'}
        Write-Output "Installed Pulchra Server $version"
    } finally {
        if (Test-Path -LiteralPath $download) {Assert-UpdatePath $download;Remove-Item -LiteralPath $download -Force}
        $lock.Dispose()
    }
}
function Get-UpdateTaskName {
    return 'PulchraServerUpdate-'+[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}
function Register-ServerUpdates([string]$Root) {
    $user=[Security.Principal.WindowsIdentity]::GetCurrent().Name
    $powershell=Join-Path $PSHOME 'powershell.exe'
    $arguments='-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "'+(Join-Path $Root 'update-server.ps1')+'" Check'
    $action=New-ScheduledTaskAction -Execute $powershell -Argument $arguments -WorkingDirectory $Root
    $trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
    $principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2)
    Register-ScheduledTask -TaskName (Get-UpdateTaskName) -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Install newer stable Pulchra Server releases from bs199pm/pulchra-server.' -Force | Out-Null
}
function Unregister-ServerUpdates {
    $task=Get-ScheduledTask -TaskName (Get-UpdateTaskName) -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -InputObject $task
        Unregister-ScheduledTask -InputObject $task -Confirm:$false
    }
}
if ($MyInvocation.InvocationName -ne '.') {
    $root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'PulchraServer'
    try {
        if ($PSScriptRoot -ne $root -or !(Test-Path -LiteralPath "$root\installer-v1")) {throw 'Unexpected updater installation location'}
        Assert-UpdatePath $root
        switch ($Action) {
            Register {Register-ServerUpdates $root}
            Unregister {Unregister-ServerUpdates}
            Check {Invoke-ServerUpdate $root}
        }
    } catch {
        $message=$_.Exception.Message
        if (Test-Path -LiteralPath $root) {
            $log=Join-Path $root 'update.log'
            if (Test-Path -LiteralPath $log) {
                Assert-UpdatePath $log
                if ((Get-Item -LiteralPath $log).Length -gt 1048576) {Remove-Item -LiteralPath $log -Force}
            }
            Add-Content -LiteralPath $log -Value ((Get-Date -Format o)+' '+$message)
        }
        [Console]::Error.WriteLine($message)
        exit 1
    }
}
