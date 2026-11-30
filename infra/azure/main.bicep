// =============================================================================
// argus-verify v2.0 — Zero-Burn ($0.00/mo Post-Trial) Azure Always Free IaC
//
// FinOps Guarantees (Machine-Audited by scripts/verify_deployment.py):
//   1. ZERO Azure Container Registry (Basic ACR costs ~$5/mo post-trial) ->
//      pulls immutable OCI images directly from ghcr.io.
//   2. ZERO Log Analytics Workspace -> omit appLogsConfiguration entirely on
//      managedEnvironments@2024-03-01 (live ARM preflight rejects literal
//      destination:'none' with InvalidRequestParameterWithDetails; omitting
//      appLogsConfiguration disables log ingestion at $0.00/mo).
//   3. Single-Revision Scale-to-Zero -> activeRevisionsMode = 'Single',
//      minReplicas = 0, maxReplicas = 1 on Consumption (0.25 vCPU / 0.5 GiB =>
//      200 active compute hours/mo inside the 180k vCPU-s / 360k GiB-s grant).
//   4. Azure Static Web Apps Free SKU in a validated SWA control-plane region.
//   5. Conditional $1.00/mo Microsoft.Consumption/budgets alert when emails are
//      supplied; optional Cosmos DB Free Tier strictly opt-in (false by default)
//      and hard-capped at 1,000 RU/s.
// =============================================================================

targetScope = 'resourceGroup'

@minLength(3)
@maxLength(20)
@description('Lowercase alphanumeric/hyphen prefix for Azure resource names.')
param namePrefix string = 'argus-verify'

@description('Primary Azure region for Container Apps Managed Environment & optional Cosmos DB.')
param location string = resourceGroup().location

@allowed([
  'centralus'
  'eastus2'
  'eastasia'
  'westeurope'
  'westus2'
])
@description('Azure Static Web Apps control-plane region (restricted to Azure SWA supported regions).')
param swaLocation string = 'eastus2'

@description('OCI container image reference (public or private GHCR @sha256-pinned release image; zero ACR).')
param containerImage string = 'ghcr.io/praneshrajank15/argus-verify:latest'

@description('Optional GHCR username when pulling a private ghcr.io container package (zero ACR; leave empty for public images).')
param ghcrUsername string = ''

@secure()
@description('Optional scoped read:packages GHCR token for private ghcr.io images (stored in Container App secrets; zero ACR).')
param ghcrPassword string = ''

@description('Optional trusted proxy IP/CIDR allowlist for Uvicorn --forwarded-allow-ips (defaults to loopback).')
param forwardedAllowIps string = '127.0.0.1'

@secure()
@description('Optional bearer token for ARGUS_API_TOKEN (leave empty for public read-only showcase sidecar).')
param argusApiToken string = ''

@secure()
@description('Optional persistent Ed25519 private PEM for ARGUS_SIGNING_KEY_PEM across scale-to-zero cold starts.')
param argusSigningKeyPem string = ''

@secure()
@description('Optional separate Ed25519 private PEM for ARGUS_LOG_KEY_PEM (defaults to compiler key when omitted).')
param argusLogKeyPem string = ''

@description('Optional notification emails to arm the $1.00/mo Azure Consumption budget alert (leave empty for CI/what-if).')
param budgetAlertEmails array = []

@description('First day of current UTC month in ISO-8601 format for Microsoft.Consumption/budgets.')
param budgetStartDate string = '${utcNow('yyyy-MM')}-01T00:00:00Z'

@description('Deploy the Container App sidecar (set false to pre-provision SWA + Environment + Budget before attaching a private GHCR pull token).')
param deployContainerApp bool = true

@description('Opt-in only (Azure permits strictly 1 enableFreeTier Cosmos DB account per subscription).')
param enableCosmosFreeTier bool = false

var suffix = take(uniqueString(resourceGroup().id), 6)
var envName = toLower('${namePrefix}-env-${suffix}')
var appName = toLower('${namePrefix}-api-${suffix}')
var swaName = toLower('${namePrefix}-ui-${suffix}')
var cosmosName = toLower('${namePrefix}-db-${suffix}')

var containerSecrets = concat(
  !empty(argusApiToken) ? [
    {
      name: 'argus-api-token'
      value: argusApiToken
    }
  ] : [],
  !empty(argusSigningKeyPem) ? [
    {
      name: 'argus-signing-key-pem'
      value: argusSigningKeyPem
    }
  ] : [],
  !empty(argusLogKeyPem) ? [
    {
      name: 'argus-log-key-pem'
      value: argusLogKeyPem
    }
  ] : [],
  !empty(ghcrPassword) ? [
    {
      name: 'ghcr-pull-token'
      value: ghcrPassword
    }
  ] : []
)

var containerRegistries = !empty(ghcrPassword) && !empty(ghcrUsername) ? [
  {
    server: 'ghcr.io'
    username: ghcrUsername
    passwordSecretRef: 'ghcr-pull-token'
  }
] : []

var baseEnv = [
  {
    name: 'PORT'
    value: '8000'
  }
  {
    name: 'PYTHONHASHSEED'
    value: '0'
  }
  {
    name: 'HOME'
    value: '/tmp'
  }
  {
    name: 'TMPDIR'
    value: '/tmp'
  }
  {
    name: 'ARGUS_FORWARDED_ALLOW_IPS'
    value: forwardedAllowIps
  }
]

var secretEnv = concat(
  !empty(argusApiToken) ? [
    {
      name: 'ARGUS_API_TOKEN'
      secretRef: 'argus-api-token'
    }
  ] : [],
  !empty(argusSigningKeyPem) ? [
    {
      name: 'ARGUS_SIGNING_KEY_PEM'
      secretRef: 'argus-signing-key-pem'
    }
  ] : [],
  !empty(argusLogKeyPem) ? [
    {
      name: 'ARGUS_LOG_KEY_PEM'
      secretRef: 'argus-log-key-pem'
    }
  ] : []
)

// 1. Azure Static Web Apps — Free SKU ($0.00/mo, 100 GB/mo bandwidth, global TLS)
resource staticWebApp 'Microsoft.Web/staticSites@2023-12-01' = {
  name: swaName
  location: swaLocation
  sku: {
    name: 'Free'
    tier: 'Free'
  }
  properties: {
    stagingEnvironmentPolicy: 'Disabled'
    allowConfigFileUpdates: true
    enterpriseGradeCdnStatus: 'Disabled'
  }
}

// 2. Azure Container Apps Managed Environment — Consumption only, ZERO Log Analytics
//    (appLogsConfiguration intentionally omitted: live ARM 2024-03-01 rejects literal 'none'
//    and defaults cleanly to disabled logging with zero Log Analytics workspace when omitted).
resource containerAppEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: envName
  location: location
  properties: {
    zoneRedundant: false
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
  }
}

// 3. Azure Container App — Single Revision, Scale-to-Zero (minReplicas: 0, maxReplicas: 1)
resource containerApp 'Microsoft.App/containerApps@2024-03-01' = if (deployContainerApp) {
  name: appName
  location: location
  properties: {
    managedEnvironmentId: containerAppEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8000
        allowInsecure: false
        transport: 'auto'
      }
      registries: containerRegistries
      secrets: containerSecrets
    }
    template: {
      containers: [
        {
          name: 'argus-verify'
          image: containerImage
          env: concat(baseEnv, secretEnv)
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          probes: [
            {
              type: 'Startup'
              httpGet: {
                path: '/health'
                port: 8000
                scheme: 'HTTP'
              }
              initialDelaySeconds: 2
              periodSeconds: 5
              failureThreshold: 12
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/health'
                port: 8000
                scheme: 'HTTP'
              }
              initialDelaySeconds: 3
              periodSeconds: 10
              failureThreshold: 3
            }
            {
              type: 'Liveness'
              httpGet: {
                path: '/health'
                port: 8000
                scheme: 'HTTP'
              }
              initialDelaySeconds: 15
              periodSeconds: 30
              failureThreshold: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 1
        rules: [
          {
            name: 'http-concurrency'
            http: {
              metadata: {
                concurrentRequests: '10'
              }
            }
          }
        ]
      }
    }
  }
}

// 4. Conditional $1.00/mo Cost Management Budget Alert (armed when emails are provided)
resource costBudget 'Microsoft.Consumption/budgets@2023-05-01' = if (!empty(budgetAlertEmails)) {
  name: '${namePrefix}-monthly-1usd-guard'
  properties: {
    category: 'Cost'
    amount: 1
    timeGrain: 'Monthly'
    timePeriod: {
      startDate: budgetStartDate
    }
    notifications: {
      Actual_GreaterThan_80_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 80
        thresholdType: 'Actual'
        contactEmails: budgetAlertEmails
      }
      Actual_GreaterThan_100_Percent: {
        enabled: true
        operator: 'GreaterThanOrEqualTo'
        threshold: 100
        thresholdType: 'Actual'
        contactEmails: budgetAlertEmails
      }
      Forecasted_GreaterThan_90_Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 90
        thresholdType: 'Forecasted'
        contactEmails: budgetAlertEmails
      }
    }
  }
}

// 5. Optional Cosmos DB Free Tier (strictly opt-in, hard-capped at 1,000 RU/s)
resource cosmosAccount 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' = if (enableCosmosFreeTier) {
  name: cosmosName
  location: location
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    enableFreeTier: true
    enableAutomaticFailover: false
    enableMultipleWriteLocations: false
    consistencyPolicy: {
      defaultConsistencyLevel: 'Session'
    }
    locations: [
      {
        locationName: location
        failoverPriority: 0
        isZoneRedundant: false
      }
    ]
    capacity: {
      totalThroughputLimit: 1000
    }
  }
}

@description('Deployed Azure Container App name (empty when deployContainerApp is false).')
output containerAppName string = deployContainerApp ? containerApp.name : ''

@description('Deployed Azure Container App FQDN (empty when deployContainerApp is false).')
output sidecarFqdn string = deployContainerApp ? (containerApp.?properties.configuration.ingress.fqdn ?? '') : ''

@description('Deployed Azure Container App HTTPS URL (empty when deployContainerApp is false).')
output sidecarHttpsUrl string = deployContainerApp ? 'https://${containerApp.?properties.configuration.ingress.fqdn ?? ''}' : ''

@description('Deployed Azure Static Web App name.')
output staticWebAppName string = staticWebApp.name

@description('Deployed Azure Static Web App default hostname.')
output swaDefaultHostname string = staticWebApp.properties.defaultHostname

@description('Deployed Azure Static Web App HTTPS URL.')
output swaHttpsUrl string = 'https://${staticWebApp.properties.defaultHostname}'
