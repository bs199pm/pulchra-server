param([Parameter(Mandatory)][ValidateSet('Start','Stop','Erase')][string]$Action)
$ErrorActionPreference='Stop'
$root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'PulchraServer'
if ($PSScriptRoot -ne $root -or !(Test-Path -LiteralPath "$root\installer-v1")) { throw 'Unexpected installation location' }
$data=Join-Path $root 'data'
$bin=Join-Path $root 'postgres\bin'
$cluster=Join-Path $data 'pgdata'
$configFile=Join-Path $data 'server.json'
$exe=Join-Path $root 'pulchra-server.exe'
$utf8=New-Object Text.UTF8Encoding($false)
function Reject-Link($path) {
    if ((Get-Item -Force -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected redirected path: $path" }
}
function Stop-Local {
    Get-Process -Name pulchra-server -ErrorAction SilentlyContinue | Where-Object Path -eq $exe | ForEach-Object {
        $_.Kill()
        if (!$_.WaitForExit(15000)) { throw 'Server did not stop' }
    }
    if (Test-Path -LiteralPath "$cluster\postmaster.pid") {
        & "$bin\pg_ctl.exe" status -D $cluster *> $null
        if ($LASTEXITCODE -eq 0) {
            & "$bin\pg_ctl.exe" stop -w -t 45 -m fast -D $cluster
            if ($LASTEXITCODE) {throw 'Database did not stop'}
        } elseif ($LASTEXITCODE -ne 3) {throw 'Could not check database process'}
    }
}
function Free-Port([int]$preferred) {
    $socket=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$preferred)
    try {$socket.Start();return $socket.LocalEndpoint.Port} finally {$socket.Stop()}
}
function Secret {
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try {$rng.GetBytes($bytes)} finally {$rng.Dispose()}
    return [BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
}
function Write-New($file,$value) {
    [IO.File]::WriteAllText("$file.new",$value,$utf8)
    [IO.File]::Move("$file.new",$file)
}
function Start-Local {
    if (!(Test-Path -LiteralPath $data)) { New-Item -ItemType Directory -Path $data | Out-Null }
    Reject-Link $data
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe $data /inheritance:r /grant:r "*${sid}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE) {throw 'Cannot protect server data'}
    if (!(Test-Path -LiteralPath $configFile)) {
        $apiPort=8080
        try {$apiPort=Free-Port $apiPort} catch {$apiPort=Free-Port 0}
        do {$dbPort=Free-Port 0} while($dbPort -eq $apiPort)
        $settings=@{bind="127.0.0.1:$apiPort";public_origin="http://127.0.0.1:$apiPort";network_id=(Secret);
          blob_dir="$data\blobs";database_url="postgresql://pulchra:$(Secret)@127.0.0.1:$dbPort/pulchra";
          allow_loopback_http=$true;media=@{bind="127.0.0.1:$apiPort";advertised_address="127.0.0.1:$apiPort"}}
        Write-New $configFile ($settings | ConvertTo-Json)
    }
    $cfg=Get-Content -Raw -LiteralPath $configFile | ConvertFrom-Json
    $db=[uri]$cfg.database_url
    $adminFile=Join-Path $data 'cluster-password'
    if (!(Test-Path -LiteralPath $adminFile)) {Write-New $adminFile (Secret)}
    if (!(Test-Path -LiteralPath $cluster)) {
        $stage=Join-Path $data 'initializing'
        if(Test-Path -LiteralPath $stage){throw 'Incomplete database initialization. Uninstall to clear this new deployment.'}
        & "$bin\initdb.exe" -D $stage -U cluster_admin --auth=scram-sha-256 --encoding=UTF8 --locale=C "--pwfile=$adminFile" | Out-Null
        if ($LASTEXITCODE) {throw 'PostgreSQL initialization failed'}
        [IO.File]::AppendAllText("$stage\postgresql.conf",("`nlisten_addresses = '127.0.0.1'`nport = "+$db.Port+"`n"),$utf8)
        [IO.Directory]::Move($stage,$cluster)
    }
    & "$bin\pg_ctl.exe" status -D $cluster *> $null
    if ($LASTEXITCODE -ne 0) {
        & "$bin\pg_ctl.exe" start -w -t 45 -D $cluster -l "$data\postgres.log"
        if ($LASTEXITCODE) {throw 'PostgreSQL could not start'}
    }
    if (!(Test-Path -LiteralPath "$data\provisioned")) {
        $env:PGPASSWORD=[IO.File]::ReadAllText($adminFile)
        try {
            $password=$db.UserInfo.Split(':')[1]
            if ($password -notmatch '^[0-9a-f]{64}$') {throw 'Invalid generated password'}
            $sql=@"
SELECT 'CREATE ROLE pulchra LOGIN PASSWORD ''$password''' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='pulchra') \gexec
SELECT 'CREATE DATABASE pulchra OWNER pulchra' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='pulchra') \gexec
"@
            $sql | & "$bin\psql.exe" -X -w -v ON_ERROR_STOP=1 -U cluster_admin -h 127.0.0.1 -p $db.Port -d postgres | Out-Null
            if ($LASTEXITCODE) {throw 'Application database setup failed'}
        } finally {Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue}
        Write-New "$data\provisioned" '1'
    }
    $existing=@(Get-Process -Name pulchra-server -ErrorAction SilentlyContinue | Where-Object Path -eq $exe)
    if (!$existing.Count) {
        & $exe --migrate --config $configFile
        if ($LASTEXITCODE) {throw 'Database migration failed'}
        $process=Start-Process -FilePath $exe -ArgumentList ('--config "'+$configFile+'"') -WorkingDirectory $root -WindowStyle Hidden -PassThru -RedirectStandardError "$data\server.log"
    } else {$process=$existing[0]}
    for ($i=0;$i -lt 40;$i++) {
        if ($process.HasExited) {throw 'Server exited. See data\server.log.'}
        try {$ready=Invoke-RestMethod -Uri ("http://"+$cfg.bind+"/health/ready") -TimeoutSec 2 -UseBasicParsing} catch {$ready=$null}
        if ($ready.database -eq 'available' -and $ready.blobStorage -eq 'writable') {
            [IO.File]::WriteAllText("$root\Server address.txt",$cfg.public_origin,$utf8)
            return
        }
        Start-Sleep -Milliseconds 250
    }
    throw 'Server did not become ready'
}
$lock=$null
try {
    Reject-Link $root
    $lock=[IO.File]::Open("$root\lifecycle.lock",'OpenOrCreate','ReadWrite','None')
    if ($Action -eq 'Start') {Start-Local}
    else {
        if(Test-Path -LiteralPath $data){Reject-Link $data}
        Stop-Local
        if ($Action -eq 'Erase' -and (Test-Path -LiteralPath $data)) {
            if ([IO.Path]::GetFullPath($data) -ne (Join-Path $PSScriptRoot 'data')) {throw 'Invalid uninstall target'}
            $dirs=[Collections.Generic.Stack[string]]::new()
            $dirs.Push($data)
            while ($dirs.Count) {
                foreach ($entry in Get-ChildItem -LiteralPath $dirs.Pop() -Force) {
                    Reject-Link $entry.FullName
                    if($entry.PSIsContainer){$dirs.Push($entry.FullName)}
                }
            }
            Remove-Item -LiteralPath $data -Recurse -Force
        }
    }
} catch { [Console]::Error.WriteLine($_.Exception.Message);exit 1 }
finally {if($lock){$lock.Dispose()}}
