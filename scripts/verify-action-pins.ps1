<#
.SYNOPSIS
    Fails when a workflow uses an action that is not pinned to a full commit SHA.

.DESCRIPTION
    Scans every *.yml and *.yaml file in the workflow directory; GitHub runs both. Each "uses:"
    reference must end in a 40-character commit SHA. Local "./" references are allowed.

.PARAMETER WorkflowDirectory
    Directory to scan. Defaults to .github/workflows in the repository root.
#>
[CmdletBinding()]
param(
    [string]$WorkflowDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) '.github/workflows')
)

$ErrorActionPreference = 'Stop'

$workflowFiles = @(Get-ChildItem -LiteralPath $WorkflowDirectory -File |
    Where-Object { $_.Extension -in '.yml', '.yaml' })
if ($workflowFiles.Count -eq 0) {
    throw "No workflow files found under '$WorkflowDirectory'."
}

$unpinned = $workflowFiles |
    Select-String -Pattern '(?:^\s*-?\s*|[\{\s,])[''"]?uses[''"]?\s*:\s*[''"]?([^\s''",\}]+)' |
    Where-Object { $_.Matches[0].Groups[1].Value -cnotmatch '^(\./|[^@\s]+@[0-9a-f]{40}$)' }

if ($unpinned) {
    $unpinned | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
    throw "Workflow actions must be pinned to a full commit SHA."
}

Write-Host "Every workflow action is pinned to a commit SHA."
