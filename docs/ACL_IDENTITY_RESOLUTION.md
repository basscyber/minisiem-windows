# Local ACL SID identity resolution

`scripts/resolve_acl_identities.ps1` is a read-only Windows helper for investigating SIDs reported by `scripts/verify_data_acl.ps1`. It attempts to map each SID to:

- A translated Windows account name, when the local computer or a reachable domain can resolve it.
- A local account record.
- A local Windows user profile (profile path and loaded/special flags).
- Direct membership in local groups.

It does not change ACLs, create or remove accounts, modify group membership, load or unload profiles, or touch Mini-SIEM databases.

## Usage

Run from the repository root in PowerShell, passing each SID explicitly:

```powershell
pwsh -NoProfile -File .\scripts\resolve_acl_identities.ps1 -Sid "S-1-5-21-1111111111-2222222222-3333333333-4444"
```

The output includes the computer name and profile path. Redact those fields before sharing it.

## When a SID does not resolve

An unresolved SID is not proof of compromise, nor proof that its access-control entry is harmless. Common explanations include deleted accounts, unreachable domains, and synthetic SIDs that never belonged to an account.

Some application sandboxes create synthetic capability SIDs and grant them access to writable folders. For example, the Codex sandbox on Windows can record such SIDs in `%USERPROFILE%\.codex\cap_sid`. Search the state files of locally installed sandboxing tools for the exact SID before drawing a conclusion.

Also check whether the entry is inherited. An entry granted on a parent such as `%LOCALAPPDATA%` propagates to the Mini-SIEM data directory even if no tool targeted it directly.

## Limitations

The helper enumerates direct local group membership only. It does not expand nested domain groups, calculate effective access, or establish whether a principal previously accessed the files.
