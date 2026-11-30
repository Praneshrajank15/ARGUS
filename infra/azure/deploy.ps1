<#
.SYNOPSIS
    Zero-Burn ($0.00/mo) Azure Always Free operator deployment script for argus-verify v2.0.
.DESCRIPTION
    - PowerShell 5.1 / 7+ compatible, zero local Node/npm/swa dependency.
    - Installs standalone Bicep CLI automatically if absent and validates main.bicep.
    - Exports static Dual-Surface UI via `argus demo --export-ui` and verifies <= 20 KB SWA config.
    - Passes optional secrets (`ARGUS_API_TOKEN`, `ARGUS_SIGNING_KEY_PEM`, `ARGUS_LOG_KEY_PEM`)
      strictly via an owner-ACL-restricted temporary ARM parameter JSON file deleted in `finally`
      (ZERO secret material on command-line argv or console logs).
    - Supports `-DryRun` / `-WhatIf` preview mode and runs `scripts/verify_deployment.py` post-deploy.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [string]$ResourceGroup = 'rg-argus-verify-free',

    [Parameter(Mandatory = $false)]
    [string]$Location = 'eastus2',

    [Parameter(Mandatory = $false)]
    [ValidateSet('centralus', 'eastus2', 'eastasia', 'westeurope', 'westus2')]
    [string]$SwaLocation = 'eastus2',

    [Parameter(Mandatory = $false)]
    [string]$NamePrefix = 'argus-verify',

    [Parameter(Mandatory = $false)]
    [string]$ContainerImage = 'ghcr.io/praneshrajank15/argus-verify:latest',

    [Parameter(Mandatory = $false)]
    [string[]]$BudgetAlertEmails = @(),

    [Parameter(Mandatory = $false)]
    [bool]$DeployContainerApp = $true,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [switch]$SkipPostDeployVerify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$BicepFile = Join-Path $PSScriptRoot 'main.bicep'
$PythonExe = Join-Path $RepoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $PythonExe)) {
    $PythonExe = 'python'
}

if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    throw 'Azure CLI (`az`) was not found on PATH. Install Azure CLI first.'
}

# 1. Ensure standalone Bicep CLI is installed (zero Node/npm) and compile AST
$null = & az bicep version 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host '[argus-deploy] Installing standalone Azure Bicep CLI...'
    & az bicep install
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to install Azure Bicep CLI.'
    }
}

Write-Host '[argus-deploy] Compiling infra/azure/main.bicep (AST validation)...'
$null = & az bicep build --file $BicepFile --stdout
if ($LASTEXITCODE -ne 0) {
    throw 'Bicep compilation failed for infra/azure/main.bicep.'
}

# 2. Export zero-CDN static Glass Proof Inspector bundle & verify SWA 20 KB ceiling
$SwaDistDir = Join-Path ([System.IO.Path]::GetTempPath()) ("argus_swa_dist_" + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
$TempParamsFile = Join-Path ([System.IO.Path]::GetTempPath()) ("argus_arm_params_" + [System.Guid]::NewGuid().ToString('N') + '.json')

try {
    Write-Host "[argus-deploy] Exporting static Dual-Surface UI to $SwaDistDir ..."
    $null = & $PythonExe -B -m argus_verify.cli demo --export-ui $SwaDistDir --format json
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to export static Dual-Surface UI via argus demo --export-ui.'
    }
    $SwaConfigPath = Join-Path $SwaDistDir 'staticwebapp.config.json'
    if (-not (Test-Path -LiteralPath $SwaConfigPath)) {
        throw "Missing staticwebapp.config.json at $SwaConfigPath"
    }
    $SwaBytes = (Get-Item -LiteralPath $SwaConfigPath).Length
    if ($SwaBytes -gt 20480) {
        throw "staticwebapp.config.json exceeds Azure SWA 20,480-byte ceiling ($SwaBytes bytes)."
    }
    Write-Host "[argus-deploy] Verified staticwebapp.config.json ($SwaBytes bytes <= 20,480)."

    # 3. Assemble ARM parameter JSON in an owner-ACL-restricted temp file (ZERO secrets in argv!)
    $ApiToken = if ($env:ARGUS_API_TOKEN) { $env:ARGUS_API_TOKEN.Trim() } else { '' }
    $SigningKeyPem = if ($env:ARGUS_SIGNING_KEY_PEM) { $env:ARGUS_SIGNING_KEY_PEM.Trim() } else { '' }
    $LogKeyPem = if ($env:ARGUS_LOG_KEY_PEM) { $env:ARGUS_LOG_KEY_PEM.Trim() } else { '' }
    $GhcrUser = if ($env:GHCR_USERNAME) { $env:GHCR_USERNAME.Trim() } else { '' }
    $GhcrPass = if ($env:GHCR_PULL_TOKEN) { $env:GHCR_PULL_TOKEN.Trim() } else { '' }

    $ArmParams = [ordered]@{
        '$schema'        = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'
        contentVersion   = '1.0.0.0'
        parameters       = [ordered]@{
            namePrefix           = @{ value = $NamePrefix }
            location             = @{ value = $Location }
            swaLocation          = @{ value = $SwaLocation }
            deployContainerApp   = @{ value = $DeployContainerApp }
            containerImage       = @{ value = $ContainerImage }
            ghcrUsername         = @{ value = $GhcrUser }
            ghcrPassword         = @{ value = $GhcrPass }
            forwardedAllowIps    = @{ value = '127.0.0.1' }
            argusApiToken        = @{ value = $ApiToken }
            argusSigningKeyPem   = @{ value = $SigningKeyPem }
            argusLogKeyPem       = @{ value = $LogKeyPem }
            budgetAlertEmails    = @{ value = @($BudgetAlertEmails) }
            enableCosmosFreeTier = @{ value = $false }
        }
    }

    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($TempParamsFile, (($ArmParams | ConvertTo-Json -Depth 6) + "`n"), $Utf8NoBom)
    $IsWinHost = ((Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue) -eq $true) -or ($env:OS -eq 'Windows_NT')
    if ($IsWinHost) {
        $CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $null = & icacls.exe $TempParamsFile /inheritance:r /grant:r "${CurrentUser}:(R,W)" 2>&1
    }

    if ($DryRun -or $WhatIfPreference) {
        Write-Host "[argus-deploy] DryRun/WhatIf mode enabled; validating against resource group '$ResourceGroup'..."
        $null = & az account show -o none 2>$null
        if ($LASTEXITCODE -eq 0) {
            $RgExists = & az group exists --name $ResourceGroup -o tsv
            if ($RgExists -eq 'true') {
                & az deployment group what-if `
                    --resource-group $ResourceGroup `
                    --template-file $BicepFile `
                    --parameters "@$TempParamsFile"
            } else {
                Write-Host "[argus-deploy] Resource group '$ResourceGroup' does not exist yet; Bicep AST + IaC + SWA export passed."
            }
        } else {
            Write-Host "[argus-deploy] No active Azure CLI session; offline Bicep AST + IaC + SWA export DryRun passed."
        }
        return
    }

    if (-not $PSCmdlet.ShouldProcess($ResourceGroup, 'Provision Azure Always Free Container App + Static Web App')) {
        return
    }

    # 4. Ensure required free providers are registered on fresh Azure subscriptions
    foreach ($Ns in @('Microsoft.App', 'Microsoft.Web')) {
        $State = & az provider show --namespace $Ns --query registrationState -o tsv 2>$null
        if ($State -ne 'Registered') {
            Write-Host "[argus-deploy] Registering resource provider $Ns ..."
            $null = & az provider register --namespace $Ns --wait
        }
    }

    Write-Host "[argus-deploy] Ensuring resource group '$ResourceGroup' in '$Location'..."
    $null = & az group create --name $ResourceGroup --location $Location -o none
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create resource group $ResourceGroup."
    }

    Write-Host '[argus-deploy] Deploying infra/azure/main.bicep ($0.00/mo Always Free)...'
    $DeployJson = & az deployment group create `
        --resource-group $ResourceGroup `
        --template-file $BicepFile `
        --parameters "@$TempParamsFile" `
        --query properties.outputs `
        -o json
    if ($LASTEXITCODE -ne 0) {
        throw 'Azure deployment failed.'
    }

    $Outputs = $DeployJson | ConvertFrom-Json
    $SidecarUrl = $Outputs.sidecarHttpsUrl.value
    $SwaUrl = $Outputs.swaHttpsUrl.value
    Write-Host "[argus-deploy] Sidecar HTTPS URL : $SidecarUrl"
    Write-Host "[argus-deploy] SWA HTTPS URL     : $SwaUrl"
    Write-Host "[argus-deploy] Static bundle dir : $SwaDistDir (upload via GitHub Actions Azure/static-web-apps-deploy@v1 with skip_app_build: true)"

    if (-not $SkipPostDeployVerify) {
        Write-Host "[argus-deploy] Running scripts/verify_deployment.py against $SidecarUrl ..."
        $VerifyArgs = @('-B', (Join-Path $RepoRoot 'scripts\verify_deployment.py'), '--url', $SidecarUrl, '--mode', 'sidecar')
        if ($ApiToken) {
            $VerifyArgs += @('--api-token-env', 'ARGUS_API_TOKEN')
        }
        & $PythonExe @VerifyArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Post-deploy verification failed against $SidecarUrl."
        }
    }
}
finally {
    if (Test-Path -LiteralPath $TempParamsFile) {
        Remove-Item -LiteralPath $TempParamsFile -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $SwaDistDir) {
        Remove-Item -LiteralPath $SwaDistDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
