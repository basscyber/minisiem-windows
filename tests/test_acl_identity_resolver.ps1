$ErrorActionPreference = "Stop"
$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) "scripts/resolve_acl_identities.ps1"
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$json = & $scriptPath -Sid $currentSid
$result = $json | ConvertFrom-Json
if ($result.ReadOnly -ne $true) {
    throw "Resolver did not declare read-only behavior."
}
if ($result.Results.Count -ne 1 -or $result.Results[0].SID -ne $currentSid) {
    throw "Resolver did not return the requested current-user SID."
}
if ($result.Results[0].ResolutionStatus -ne "Resolved") {
    throw "Current-user SID did not resolve to a Windows account."
}
if ([string]::IsNullOrWhiteSpace($result.Results[0].ResolvedAccount)) {
    throw "Resolved account name is empty."
}
Write-Host "PASS: read-only SID resolver maps the current user SID to an account."
