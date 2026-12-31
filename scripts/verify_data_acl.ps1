[CmdletBinding()]
param(
    [Parameter()]
    [string]$Path = $(if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "MiniSIEM" } else { "" })
)

$ErrorActionPreference = "Stop"

try {
    if ([string]::IsNullOrWhiteSpace($Path)) {
        [Console]::Error.WriteLine("LOCALAPPDATA is not set; provide -Path explicitly.")
        exit 2
    }

    $resolvedPath = [System.IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $resolvedPath -PathType Container)) {
        [Console]::Error.WriteLine("Data directory does not exist; ACL cannot be verified: $resolvedPath")
        exit 2
    }

    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $allowedOwners = @($currentSid, "S-1-5-18", "S-1-5-32-544")
    $broadPrincipals = @(
        "S-1-1-0",       # Everyone
        "S-1-5-11",      # Authenticated Users
        "S-1-5-32-545",  # BUILTIN\Users
        "S-1-5-4",       # INTERACTIVE
        "S-1-5-2",       # NETWORK
        "S-1-5-7",       # ANONYMOUS LOGON
        "S-1-5-32-546"   # BUILTIN\Guests
    )
    $approvedPrincipals = @(
        $currentSid,
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-3-0", # CREATOR OWNER
        "S-1-3-1"  # CREATOR GROUP
    )

    # Walk the tree manually so reparse points are reported, never followed.
    $items = [System.Collections.Generic.List[object]]::new()
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $rootItem = Get-Item -LiteralPath $resolvedPath -Force
    [void]$items.Add($rootItem)
    $pending.Push($resolvedPath)
    $reparsePoints = @()

    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($child in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
            [void]$items.Add($child)
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $reparsePoints += $child.FullName
                continue
            }
            if ($child.PSIsContainer) {
                $pending.Push($child.FullName)
            }
        }
    }

    $broadAllowRules = @()
    $unapprovedAllowRules = @()
    $untrustedOwners = @()
    $missingModify = @()
    $modifyMask = [int][System.Security.AccessControl.FileSystemRights]::Modify

    foreach ($item in $items) {
        $acl = Get-Acl -LiteralPath $item.FullName
        $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($ownerSid -notin $allowedOwners) {
            $untrustedOwners += [pscustomobject]@{ Path = $item.FullName; Sid = $ownerSid }
        }

        $rules = $acl.GetAccessRules(
            $true,
            $true,
            [System.Security.Principal.SecurityIdentifier]
        )
        $currentUserModifyAllowAcePresent = $false

        foreach ($rule in $rules) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                continue
            }

            $sid = $rule.IdentityReference.Value
            if ($sid -eq $currentSid -and
                (([int]$rule.FileSystemRights -band $modifyMask) -eq $modifyMask)) {
                $currentUserModifyAllowAcePresent = $true
            }

            $entry = [pscustomobject]@{
                Path = $item.FullName
                Sid = $sid
                Rights = [string]$rule.FileSystemRights
                Inherited = [bool]$rule.IsInherited
            }

            if ($sid -in $broadPrincipals) {
                $broadAllowRules += $entry
            }
            elseif ($sid -notin $approvedPrincipals) {
                $unapprovedAllowRules += $entry
            }
        }

        if (-not $currentUserModifyAllowAcePresent) {
            $missingModify += $item.FullName
        }
    }

    $failures = @()
    if ($broadAllowRules.Count -gt 0) { $failures += "Broad allow ACEs found." }
    if ($unapprovedAllowRules.Count -gt 0) { $failures += "Unapproved allow ACEs found." }
    if ($untrustedOwners.Count -gt 0) { $failures += "Untrusted owner found." }
    if ($missingModify.Count -gt 0) { $failures += "Current user Modify allow ACE is missing on one or more paths." }
    if ($reparsePoints.Count -gt 0) { $failures += "Reparse points exist inside the data directory." }

    $summary = [pscustomobject]@{
        RootPath = $resolvedPath
        CheckedItemCount = $items.Count
        CurrentUserSid = $currentSid
        AccessEvaluation = "ACE inspection only; this is not a Windows effective-access calculation and does not resolve group membership or the combined effect of Allow and Deny ACEs."
        ModifyCheck = "Checks for a single Allow ACE containing the Modify mask for the current user SID; it does not prove effective Modify access."
        BroadAllowRules = $broadAllowRules
        UnapprovedAllowRules = $unapprovedAllowRules
        UntrustedOwners = $untrustedOwners
        MissingModify = $missingModify
        ReparsePoints = $reparsePoints
        Failures = $failures
        Result = if ($failures.Count -eq 0) { "PASS" } else { "FAIL" }
    }

    $summary | ConvertTo-Json -Depth 6 | Write-Output
    if ($summary.Result -ne "PASS") { exit 1 }
    exit 0
}
catch {
    [Console]::Error.WriteLine("ACL verification failed: " + $_.Exception.Message)
    exit 3
}
