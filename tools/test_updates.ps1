param([string]$Binary)
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\packaging\update-server.ps1'
if (!(Test-Path -LiteralPath $source)) {throw 'Acceptance blocked: installed server has no automatic updater'}
. $source
$root=Join-Path ([IO.Path]::GetTempPath()) ('pulchra-update-test-'+[guid]::NewGuid())
New-Item -ItemType Directory -Path $root | Out-Null
function Assert($condition,$message) {if (!$condition) {throw $message}}
try {
    [IO.File]::WriteAllText("$root\installer-v1",'fixture')
    [IO.File]::WriteAllText("$root\installed-version",'0.1.9')
    $script:payload=[Text.Encoding]::UTF8.GetBytes('verified installer fixture')
    $sha=[Security.Cryptography.SHA256]::Create()
    try {$digest=[BitConverter]::ToString($sha.ComputeHash($script:payload)).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
    $script:release=[pscustomobject]@{tag_name='v0.1.10';draft=$false;prerelease=$false;assets=@(
        [pscustomobject]@{name='pulchra-server-0.1.10-windows-x86_64-setup.exe';state='uploaded';size=$script:payload.Length;
            digest="sha256:$digest";browser_download_url='https://github.com/bs199pm/pulchra-server/releases/download/v0.1.10/pulchra-server-0.1.10-windows-x86_64-setup.exe'},
        [pscustomobject]@{name='pulchra-server-0.1.10-linux-x86_64.tar.gz';state='uploaded'})}
    $script:installs=0
    if (!$Binary) {
        $guard=Join-Path $PSScriptRoot 'cargo_guard.py'
        $Binary=python $guard path --relative 'x86_64-pc-windows-msvc/release/pulchra-server.exe'
        if (!(Test-Path -LiteralPath $Binary)) {$Binary=python $guard path --relative 'release/pulchra-server.exe'}
    }
    Copy-Item -LiteralPath $Binary -Destination "$root\pulchra-server.exe"
    $fixture=Join-Path $PSScriptRoot 'update-fixture-key.mjs'
    node $fixture init $root
    $file=Join-Path $root $script:release.assets[0].name
    [IO.File]::WriteAllBytes($file,$script:payload)
    $signature=[Convert]::FromBase64String((node $fixture sign $root $file))
    $script:servedSignature=$null
    $script:offline=$false
    $script:installerExit=0
    function Invoke-RestMethod {param($Uri,$Headers,$TimeoutSec,[switch]$UseBasicParsing) Assert ($Uri -eq 'https://api.github.com/repos/bs199pm/pulchra-server/releases/latest') 'Wrong GitHub repository';if($script:offline){throw 'Network unavailable'};return $script:release}
    function Invoke-WebRequest {param($Uri,$Headers,$OutFile,$TimeoutSec,[switch]$UseBasicParsing)
        if ($Uri.EndsWith('.sig')) {
            if (!$script:servedSignature) {throw 'Signature unavailable'}
            return [pscustomobject]@{RawContentStream=[IO.MemoryStream]::new($script:servedSignature)}
        }
        Assert ($Uri.EndsWith('-windows-x86_64-setup.exe')) 'Windows selected another platform'
        [IO.File]::WriteAllBytes($OutFile,$script:payload)
    }
    function Start-Process {param($FilePath,$ArgumentList,$WindowStyle,[switch]$Wait,[switch]$PassThru)
        Assert ($ArgumentList -eq '/S') 'Updater must install silently'
        Assert ($WindowStyle -eq 'Hidden') 'Installer must be hidden'
        $script:installs++
        if (!$script:installerExit) {[IO.File]::WriteAllText("$root\installed-version",'0.1.10')}
        $process=[pscustomobject]@{ExitCode=$script:installerExit}
        $process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {}
        return $process
    }
    foreach ($invalid in @('missing','wrong')) {
        if ($invalid -eq 'wrong') {$script:servedSignature=New-Object byte[] 3309}
        $rejected=$false
        try {Invoke-ServerUpdate $root} catch {$rejected=$true}
        Assert ($rejected -and $script:installs -eq 0) 'Unsigned or incorrectly signed installer accepted'
    }
    $script:servedSignature=$signature
    Invoke-ServerUpdate $root
    Assert ($script:installs -eq 1) 'New stable release was not installed'
    Invoke-ServerUpdate $root
    Assert ($script:installs -eq 1) 'Same release was installed again'
    [IO.File]::WriteAllText("$root\installed-version",'0.1.11')
    Invoke-ServerUpdate $root
    Assert ($script:installs -eq 1) 'Updater downgraded the server'
    [IO.File]::WriteAllText("$root\installed-version",'0.1.9')
    $script:release.prerelease=$true
    Invoke-ServerUpdate $root
    Assert ($script:installs -eq 1) 'Prerelease was installed'
    $script:release.prerelease=$false
    $script:payload=[Text.Encoding]::UTF8.GetBytes('tampered installer fixture')
    $rejected=$false
    try {Invoke-ServerUpdate $root} catch {$rejected=$true}
    Assert $rejected 'Corrupt download was accepted'
    Assert ($script:installs -eq 1) 'Corrupt download launched an installer'
    $script:payload=[Text.Encoding]::UTF8.GetBytes('verified installer fixture')
    $script:release.assets[0].digest=$null
    $rejected=$false
    try {Invoke-ServerUpdate $root} catch {$rejected=$true}
    Assert $rejected 'Missing SHA-256 was accepted'
    $script:release.assets[0].digest="sha256:$digest"
    $script:offline=$true
    $rejected=$false
    try {Invoke-ServerUpdate $root} catch {$rejected=$true}
    Assert $rejected 'Network failure was not reported'
    Assert ($script:installs -eq 1) 'Network failure launched installer'
    $script:offline=$false
    $lock=[IO.File]::Open("$root\update.lock",'OpenOrCreate','ReadWrite','None')
    try {Invoke-ServerUpdate $root} finally {$lock.Dispose()}
    Assert ($script:installs -eq 1) 'Concurrent updater launched installer'
    $script:installerExit=1
    $rejected=$false
    try {Invoke-ServerUpdate $root} catch {$rejected=$true}
    Assert $rejected 'Failed installer was reported successful'
    Assert ((Get-InstalledVersion $root) -eq [version]'0.1.9') 'Failed install advanced version'
    Assert (!(Test-Path -LiteralPath "$root\update-download.exe")) 'Staged download was not cleaned'
    'Updater checks passed: stable upgrade, repeat/downgrade/prerelease skip, integrity checks, offline retry, concurrency, installer failure.'
} finally {
    if ([IO.Path]::GetFullPath($root).StartsWith([IO.Path]::GetTempPath()) -and (Split-Path -Leaf $root).StartsWith('pulchra-update-test-')) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
