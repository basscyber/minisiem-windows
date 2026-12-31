[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Sid
)

$ErrorActionPreference = "Stop"

$profiles = @()
$profileQueryWarning = $null
try {
    $profiles = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop)
}
catch {
    $profileQueryWarning = "Win32_UserProfile query failed: $($_.Exception.Message)"
}

$localUsers = @()
$localUserQueryWarning = $null
if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
    try {
        $localUsers = @(Get-LocalUser -ErrorAction Stop)
    }
    catch {
        $localUserQueryWarning = "Get-LocalUser query failed: $($_.Exception.Message)"
    }
}
else {
    $localUserQueryWarning = "Get-LocalUser cmdlet is unavailable."
}

$localGroups = @()
$localGroupQueryWarning = $null
if (Get-Command Get-LocalGroup -ErrorAction SilentlyContinue) {
    try {
        $localGroups = @(Get-LocalGroup -ErrorAction Stop)
    }
    catch {
        $localGroupQueryWarning = "Get-LocalGroup query failed: $($_.Exception.Message)"
    }
}
else {
    $localGroupQueryWarning = "Get-LocalGroup cmdlet is unavailable."
}

$results = foreach ($value in ($Sid | Select-Object -Unique)) {
    $sidText = $value.Trim()
    $sidObject = $null
    $accountName = $null
    $resolutionStatus = "Unresolved"
    $notes = [System.Collections.Generic.List[string]]::new()

    try {
        $sidObject = [System.Security.Principal.SecurityIdentifier]::new($sidText)
        try {
            $accountName = $sidObject.Translate(
                [System.Security.Principal.NTAccount]
            ).Value
            $resolutionStatus = "Resolved"
        }
        catch {
            $notes.Add("SID-to-account translation failed on this computer.")
        }
    }
    catch {
        $notes.Add("Input is not a valid SID: $($_.Exception.Message)")
    }

    $profile = $profiles | Where-Object { $_.SID -eq $sidText } | Select-Object -First 1
    $localUser = $localUsers | Where-Object {
        $_.SID -and $_.SID.Value -eq $sidText
    } | Select-Object -First 1

    $matchingGroups = [System.Collections.Generic.List[string]]::new()
    $groupEnumerationWarnings = [System.Collections.Generic.List[string]]::new()
    foreach ($group in $localGroups) {
        try {
            $members = @(Get-LocalGroupMember -Group $group.Name -ErrorAction Stop)
            if ($members | Where-Object { $_.SID -and $_.SID.Value -eq $sidText }) {
                $matchingGroups.Add($group.Name)
            }
        }
        catch {
            $groupEnumerationWarnings.Add(
                "Could not enumerate local group '$($group.Name)': $($_.Exception.Message)"
            )
        }
    }

    if ($profileQueryWarning) { $notes.Add($profileQueryWarning) }
    if ($localUserQueryWarning) { $notes.Add($localUserQueryWarning) }
    if ($localGroupQueryWarning) { $notes.Add($localGroupQueryWarning) }
    foreach ($warning in $groupEnumerationWarnings) { $notes.Add($warning) }
    if ($profile) {
        $notes.Add("A local Windows user profile exists for this SID.")
    }
    if ($localUser) {
        $notes.Add("The SID matches a local account record.")
    }
    if ($matchingGroups.Count -gt 0) {
        $notes.Add("Direct local group membership was found; nested group membership is not expanded.")
    }

    [PSCustomObject]@{
        SID = $sidText
        ResolutionStatus = $resolutionStatus
        ResolvedAccount = $accountName
        LocalAccountName = if ($localUser) { $localUser.Name } else { $null }
        LocalAccountEnabled = if ($localUser) { [bool]$localUser.Enabled } else { $null }
        ProfilePath = if ($profile) { $profile.LocalPath } else { $null }
        ProfileLoaded = if ($profile) { [bool]$profile.Loaded } else { $null }
        SpecialProfile = if ($profile) { [bool]$profile.Special } else { $null }
        DirectLocalGroups = @($matchingGroups)
        Notes = @($notes)
    }
}

[PSCustomObject]@{
    ReadOnly = $true
    ComputerName = $env:COMPUTERNAME
    CheckedAtUtc = [DateTime]::UtcNow.ToString("o")
    Results = @($results)
} | ConvertTo-Json -Depth 7
