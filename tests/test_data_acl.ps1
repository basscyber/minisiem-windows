$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
$verifier = Join-Path $PSScriptRoot "..\scripts\verify_data_acl.ps1"
$tempRoot = if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) { $env:TEMP } else { $env:RUNNER_TEMP }
if ([string]::IsNullOrWhiteSpace($tempRoot)) {
    throw "Neither RUNNER_TEMP nor TEMP is available for the ACL test fixture."
}
$root = Join-Path $tempRoot ("MiniSIEM-AclFixture-" + [guid]::NewGuid().ToString("N"))
$inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$propagation = [System.Security.AccessControl.PropagationFlags]::None
$allow = [System.Security.AccessControl.AccessControlType]::Allow
$full = [System.Security.AccessControl.FileSystemRights]::FullControl

try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $acl = Get-Acl -LiteralPath $root
    $acl.SetAccessRuleProtection($true, $false)

    foreach ($existing in @($acl.Access)) {
        [void]$acl.RemoveAccessRuleSpecific($existing)
    }

    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $trustedSids = @(
        $currentSid,
        [System.Security.Principal.SecurityIdentifier]::new("S-1-5-18"),
        [System.Security.Principal.SecurityIdentifier]::new("S-1-5-32-544")
    )
    foreach ($sid in $trustedSids) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, $full, $inherit, $propagation, $allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    $acl.SetOwner($currentSid)
    Set-Acl -LiteralPath $root -AclObject $acl
    $nested = Join-Path $root "nested"
    New-Item -ItemType Directory -Path $nested | Out-Null
    Set-Content -LiteralPath (Join-Path $nested "fixture.txt") -Value "acl test"

    $output = (& pwsh -NoProfile -File $verifier -Path $root | Out-String)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        throw "Verifier rejected a restricted user/SYSTEM/Administrators ACL fixture: $output"
    }
    $summary = $output | ConvertFrom-Json
    if ($summary.Result -ne "PASS") {
        throw "Verifier did not report PASS for the restricted ACL fixture."
    }
    if (-not $summary.AccessEvaluation -or -not $summary.ModifyCheck) {
        throw "Verifier output omitted its effective-access limitations."
    }

    # A broad principal must be rejected even when the granted right is read-only.
    & icacls.exe $root /grant "*S-1-5-11:(OI)(CI)(RX)" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls could not add the Authenticated Users fixture ACE."
    }

    $output = (& pwsh -NoProfile -File $verifier -Path $root | Out-String)
    $exitCode = $LASTEXITCODE
    if ($exitCode -eq 0) {
        throw "Verifier failed to reject Authenticated Users access."
    }
    $summary = $output | ConvertFrom-Json
    if ($summary.Result -ne "FAIL" -or $summary.BroadAllowRules.Count -lt 1) {
        throw "Verifier did not report the broad ACE in its failure summary."
    }

    # A recognized Windows principal that is not on the explicit approved list
    # must also fail closed (Power Users is not one of the broad-principal cases).
    $knownUnapprovedSid = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-32-547")
    $acl = Get-Acl -LiteralPath $root
    $knownUnapprovedRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $knownUnapprovedSid,
        [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
        $inherit,
        $propagation,
        $allow
    )
    [void]$acl.AddAccessRule($knownUnapprovedRule)
    [System.IO.FileSystemAclExtensions]::SetAccessControl(
        [System.IO.DirectoryInfo]::new($root),
        $acl
    )
    $output = (& pwsh -NoProfile -File $verifier -Path $root | Out-String)
    $exitCode = $LASTEXITCODE
    if ($exitCode -eq 0) {
        throw "Verifier accepted a recognized but unapproved principal."
    }
    $summary = $output | ConvertFrom-Json
    $knownUnapproved = @($summary.UnapprovedAllowRules | Where-Object {
        $_.Sid -eq $knownUnapprovedSid.Value
    })
    if ($summary.Result -ne "FAIL" -or $knownUnapproved.Count -lt 1) {
        throw "Verifier did not report the recognized but unapproved Power Users SID."
    }

    # An otherwise unapproved SID must fail closed, including on descendants
    # where the ACE is inherited.
    $unknownSid = [System.Security.Principal.SecurityIdentifier]::new(
        "S-1-5-21-1111111111-2222222222-3333333333-4444"
    )
    # icacls requires an unresolved SID to map to an account name. Use the
    # .NET DACL API directly so the fixture can contain a syntactically valid,
    # intentionally unmapped SID without requiring account creation.
    $acl = Get-Acl -LiteralPath $root
    $unknownRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $unknownSid,
        [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
        $inherit,
        $propagation,
        $allow
    )
    [void]$acl.AddAccessRule($unknownRule)
    [System.IO.FileSystemAclExtensions]::SetAccessControl(
        [System.IO.DirectoryInfo]::new($root),
        $acl
    )

    $output = (& pwsh -NoProfile -File $verifier -Path $root | Out-String)
    $exitCode = $LASTEXITCODE
    if ($exitCode -eq 0) {
        throw "Verifier failed to reject an unapproved allow ACE."
    }
    $summary = $output | ConvertFrom-Json
    if ($summary.Result -ne "FAIL" -or $summary.UnapprovedAllowRules.Count -lt 1) {
        throw "Verifier did not report the unapproved ACE in its failure summary."
    }
    $inheritedUnknown = @($summary.UnapprovedAllowRules | Where-Object {
        $_.Sid -eq $unknownSid.Value -and $_.Inherited
    })
    if ($inheritedUnknown.Count -lt 1) {
        throw "Verifier did not detect the unapproved inherited ACE on descendants."
    }
    if ($summary.Failures -notcontains "Unapproved allow ACEs found.") {
        throw "Verifier omitted the unapproved-ACE failure reason."
    }
}
finally {
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}

exit 0
