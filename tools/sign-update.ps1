param([switch]$CopyBackupPassphrase,[Parameter(ValueFromRemainingArguments=$true)][string[]]$Packages)
$ErrorActionPreference='Stop'
$previousDirectory=$env:PULCHRA_SERVER_SIGNING_DIRECTORY
$previousPassphrase=$env:PULCHRA_SERVER_UPDATE_PASSPHRASE
try {
    if (!$previousDirectory) {
        $env:PULCHRA_SERVER_SIGNING_DIRECTORY=Join-Path $env:LOCALAPPDATA 'PulchraServerRelease'
    }
    if (!$previousPassphrase) {
        $cache=Join-Path $env:PULCHRA_SERVER_SIGNING_DIRECTORY 'local-passphrase.dpapi'
        $secure=ConvertTo-SecureString ([IO.File]::ReadAllText($cache).Trim())
        $env:PULCHRA_SERVER_UPDATE_PASSPHRASE=[Net.NetworkCredential]::new('',$secure).Password
    }
    if ($CopyBackupPassphrase) {Set-Clipboard -Value $env:PULCHRA_SERVER_UPDATE_PASSPHRASE; return}
    node (Join-Path $PSScriptRoot 'sign-update.mjs') sign @Packages
    exit $LASTEXITCODE
} finally {
    $env:PULCHRA_SERVER_UPDATE_PASSPHRASE=$previousPassphrase
    $env:PULCHRA_SERVER_SIGNING_DIRECTORY=$previousDirectory
}
