var e={version:`1.1.168`,note:"Build catalog for the SOC view. Every recipe is read-only guidance: KQL to run, a workbook to draw, or an automation to build yourself. Nothing here mutates a tenant. Time windows use `let lookback = …; now() - lookback` so the window is a visible knob. Each rule states whether it is custom (no built-in equivalent) or extends a built-in, and which finding in this assessment it relates to.",relevanceSources:{"Cloud/XDR/Hunting":`Defender advanced hunting (Device*, Identity*, Alert* tables)`,"Cloud/XDR/SocIncidents":`Defender incident queue`,"Cloud/Entra/DirectoryRoles":`Entra ID directory roles (AuditLogs)`,"Cloud/IdentityGraph":`Identity attack-path graph`,"IdentityProtection/RiskyUsers":`Entra ID Protection (SigninLogs risk)`,"RoleManagement/PIM":`Privileged Identity Management`,"OnPrem/ActiveDirectory":`On-prem Active Directory (domain controllers)`,"Cloud/Defender":`Defender for Cloud / Azure activity`,"Estate/AzureAssets":`Azure resources (Key Vault, subscriptions)`,"Cloud/Defender/TVM":`Defender for Endpoint devices`,"Cloud/Entra/AppCredentials":`Entra ID application credentials`,SecureScore:`Microsoft Secure Score`,"Cloud/DefenderForCloud/SecureScore":`Defender for Cloud secure score`,"Cloud/RegulatoryCompliance":`Defender for Cloud regulatory compliance`,"Purview/ComplianceManager":`Purview Compliance Manager`,"Cloud/XDR/Incidents":`Defender XDR incidents`},rules:[{id:`new-global-admin`,title:`New Global Administrator added`,coverage:`extends-builtin`,builtinReference:`Sentinel rule template: User assigned new privileged role — this version isolates Global Administrator and separates PIM from standing`,what:`Fires when a principal is added to the Global Administrator role outside PIM. Standing GA is the broadest takeover position in the tenant; every addition deserves a named approver.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Entra/DirectoryRoles`],assessmentLink:{finding:`IDENT-standing-global-admins`,source:`Cloud/Entra/DirectoryRoles`,view:`workbench`,label:`Workbench: standing Global Administrators`},severity:`high`,tactic:`PrivilegeEscalation`,technique:`T1098.003`,techniques:[`T1098.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AuditLogs
| where TimeGenerated > now() - lookback
| where Category == "RoleManagement"
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)")
| mv-expand TargetResources
| extend RoleName = tostring(parse_json(tostring(TargetResources.modifiedProperties))[1].newValue)
| where RoleName has "Global Administrator"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| extend Target = tostring(TargetResources.userPrincipalName)
| project TimeGenerated, OperationName, Actor, Target, Result, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`},{entityType:`Account`,identifier:`FullName`,column:`Target`}],tuning:`Exclude the PIM activation operation if activations are reviewed elsewhere; keep permanent additions. Add a watchlist of approved break-glass accounts and alert on anything else.`,falsePositives:`Planned onboarding of a new administrator; a PIM activation that your process already approves. Both still deserve a ticket reference in the incident.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: New Global Administrator added", severity High, MITRE tactic PrivilegeEscalation and technique T1098.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName); Account ← Target (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > new-global-admin.json <<'JSON'
{
  "display-name": "RR Tier0: New Global Administrator added",
  "description": "Fires when a principal is added to the Global Administrator role outside PIM. Standing GA is the broadest takeover position in the tenant; every addition deserves a named approver.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    },
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Target"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id new-global-admin --scheduled "$(cat new-global-admin.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`pim-activation-off-hours`,title:`PIM activation outside working hours`,coverage:`custom`,builtinReference:null,what:`A privileged role activated at night or at the weekend by a human account. Legitimate on-call work exists; the rule asks for the justification to be read, not for the activation to be blocked.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`RoleManagement/PIM`],assessmentLink:{finding:`ENTRA-PIM-*`,source:`RoleManagement/PIM`,view:`workbench`,label:`Workbench: PIM findings`},severity:`medium`,tactic:`PrivilegeEscalation`,technique:`T1078.004`,techniques:[`T1078.004`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let workStart = 7; let workEnd = 19; // local hours, adjust to the team's time zone offset below
let tzOffsetHours = 0;
AuditLogs
| where TimeGenerated > now() - lookback
| where OperationName == "Add member to role completed (PIM activation)"
| extend LocalTime = TimeGenerated + totimespan(strcat(tzOffsetHours, "h"))
| extend Hour = hourofday(LocalTime), Day = dayofweek(LocalTime)
| where Hour < workStart or Hour >= workEnd or Day == 0d or Day == 6d
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| mv-expand TargetResources
| extend RoleName = tostring(parse_json(tostring(TargetResources.modifiedProperties))[1].newValue)
| extend Justification = tostring(parse_json(tostring(AdditionalDetails))[0].value)
| project TimeGenerated, LocalTime, Actor, RoleName, Justification, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`}],tuning:`Set tzOffsetHours for the SOC's time zone. Lower severity for roles below Tier 0 (Global Reader, Helpdesk Administrator). Suppress named on-call accounts during their rota by joining a watchlist.`,falsePositives:`On-call engineers; automation accounts that activate roles on a schedule (move those to a service principal with a standing, scoped role instead).`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR PIM activation outside working hours", severity Medium, MITRE tactic PrivilegeEscalation and technique T1078.004. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > pim-activation-off-hours.json <<'JSON'
{
  "display-name": "RR PIM activation outside working hours",
  "description": "A privileged role activated at night or at the weekend by a human account. Legitimate on-call work exists; the rule asks for the justification to be read, not for the activation to be blocked.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1078"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id pim-activation-off-hours --scheduled "$(cat pim-activation-off-hours.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`tier0-app-credential-added`,title:`Credential added to a Tier 0 application`,coverage:`extends-builtin`,builtinReference:`Sentinel rule template: Credential added after admin consented to application — this version scopes to the Tier 0 applications from the attack-path graph`,what:`A new secret or certificate on an app registration that already holds a Tier 0 Graph role (for example RoleManagement.ReadWrite.Directory or Directory.ReadWrite.All). A new credential is a new way in; the attack-path graph shows which apps those are.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`,`Identity attack-path graph (Tier 0 applications)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/IdentityGraph`],assessmentLink:{finding:`IDPATH-*`,source:`Cloud/IdentityGraph`,view:`attack-paths`,label:`Attack paths: Tier 0 applications`},severity:`high`,tactic:`Persistence`,technique:`T1098.001`,techniques:[`T1098.001`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
// Paste the Tier 0 application display names from Attack paths > Tier 0 targets (or keep them in a watchlist).
let tier0Apps = dynamic(["Replace-With-Tier0-App-Name"]);
AuditLogs
| where TimeGenerated > now() - lookback
| where OperationName in ("Update application – Certificates and secrets management ", "Update application - Certificates and secrets management", "Add service principal credentials")
| mv-expand TargetResources
| extend AppName = tostring(TargetResources.displayName)
| where AppName in~ (tier0Apps)
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| project TimeGenerated, OperationName, AppName, Actor, Result, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`}],tuning:`Keep the Tier 0 list in a watchlist refreshed from the attack-path export after each assessment. Add the planned-rotation ticket number as an incident comment rather than excluding the rotation account.`,falsePositives:`Scheduled credential rotation by the platform team; a certificate renewal pipeline. Both should show a known actor and a change record.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: Credential added to a Tier 0 application", severity High, MITRE tactic Persistence and technique T1098.001. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > tier0-app-credential-added.json <<'JSON'
{
  "display-name": "RR Tier0: Credential added to a Tier 0 application",
  "description": "A new secret or certificate on an app registration that already holds a Tier 0 Graph role (for example RoleManagement.ReadWrite.Directory or Directory.ReadWrite.All). A new credential is a new way in; the attack-path graph shows which apps those are.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Persistence"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id tier0-app-credential-added --scheduled "$(cat tier0-app-credential-added.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`tgs-request-burst`,title:`Burst of Kerberos service-ticket requests from one account (Defender for Identity)`,coverage:`extends-builtin`,builtinReference:`Defender for Identity: Suspected Kerberoasting attack — this version exposes the threshold and the service list`,what:`One account requests service tickets for many distinct services in a short window, the shape of service-account password cracking. Defender for Identity sees the Kerberos traffic on the domain controllers.`,dataSources:[`IdentityLogonEvents (Defender for Identity sensor on every DC)`],table:`IdentityLogonEvents`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`OnPrem/ActiveDirectory`,`Cloud/XDR/Hunting`],assessmentLink:{finding:`ONPREM-KERB-001`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: accounts with SPNs`},severity:`high`,tactic:`CredentialAccess`,technique:`T1558.003`,techniques:[`T1558.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let distinctServices = 15;
IdentityLogonEvents
| where Timestamp > now() - lookback
| where Protocol == "Kerberos" and ActionType == "LogonSuccess"
| where isnotempty(TargetDeviceName)
| summarize Services = dcount(TargetDeviceName), Requests = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by AccountUpn, AccountName, DeviceName, bin(Timestamp, 10m)
| where Services >= distinctServices
| order by Services desc`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`AccountUpn`},{entityType:`Host`,identifier:`HostName`,column:`DeviceName`}],tuning:`Raise distinctServices for monitoring or backup accounts that legitimately touch many hosts; list them in a watchlist. Confirm the sensor covers every DC first (Coverage > On-prem Active Directory).`,falsePositives:`Vulnerability scanners with domain credentials, backup agents, monitoring collectors. Each should be a known account on a known host.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR Burst of Kerberos service-ticket requests from one account (Defender for Identity)", frequency every hour, severity High, category CredentialAccess, technique T1558.003.`,`Impacted entities: Account ← AccountUpn; Host ← DeviceName.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR Burst of Kerberos service-ticket requests from one account (Defender for Identity)","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"1H"},"detectionAction":{"alertTemplate":{"title":"RR Burst of Kerberos service-ticket requests from one account (Defender for Identity)","description":"One account requests service tickets for many distinct services in a short window, the shape of service-account password cracking. Defender for Identity sees the Kerberos traffic on the domain controllers.","severity":"high","category":"CredentialAccess","recommendedActions":"Raise distinctServices for monitoring or backup accounts that legitimately touch many hosts; list them in a watchlist. Confirm the sensor covers every DC first (Coverage > On-prem Active Directory).","mitreTechniques":["T1558.003"],"impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedUserAsset","identifier":"initiatingProcessAccountObjectId"},{"@odata.type":"#microsoft.graph.security.impactedDeviceAsset","identifier":"deviceId"}]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`laps-password-read-spike`,title:`LAPS password attribute read spike`,coverage:`custom`,builtinReference:null,what:`One principal reads the local administrator password attribute of many computers in a short period. One read is a helpdesk ticket; forty reads is a collection run.`,dataSources:[`SecurityEvent 4662 on domain controllers (requires the SACL on the LAPS attribute)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-LAPS-001`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: LAPS findings`},severity:`high`,tactic:`CredentialAccess`,technique:`T1555`,techniques:[`T1555`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let threshold = 10;
// Schema GUIDs differ per forest. Read them once on a DC (read-only):
//   Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(|(name=ms-Mcs-AdmPwd)(name=msLAPS-Password)(name=msLAPS-EncryptedPassword))' -Properties schemaIDGUID | % { [guid]$_.schemaIDGUID }
let lapsAttributeGuids = dynamic(["00000000-0000-0000-0000-000000000000"]);
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 4662 and ObjectType has "computer"
| where Properties has_any (lapsAttributeGuids)
| summarize Computers = dcount(ObjectName), Reads = count() by SubjectUserName, SubjectDomainName, bin(TimeGenerated, 15m)
| where Computers >= threshold
| order by Computers desc`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`}],tuning:`Exclude the LAPS management service account and the password-rotation job; keep helpdesk accounts in scope with a higher threshold.`,falsePositives:`Imaging or deployment jobs that read many passwords legitimately. They should run from one known host under one known account.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR LAPS password attribute read spike", severity High, MITRE tactic CredentialAccess and technique T1555. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← SubjectUserName (Name).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > laps-password-read-spike.json <<'JSON'
{
  "display-name": "RR LAPS password attribute read spike",
  "description": "One principal reads the local administrator password attribute of many computers in a short period. One read is a helpdesk ticket; forty reads is a collection run.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "CredentialAccess"
  ],
  "techniques": [
    "T1555"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id laps-password-read-spike --scheduled "$(cat laps-password-read-spike.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`risky-signin-mfa-fatigue`,title:`Risky sign-in followed by repeated MFA denials (MFA fatigue)`,coverage:`extends-builtin`,builtinReference:`Sentinel rule template: MFA rejected by user — this version requires the risk signal first`,what:`A sign-in that Entra ID Protection rated risky, followed within minutes by several MFA prompts the user declined or ignored. The pattern of someone pushing prompts until the user taps approve.`,dataSources:[`SigninLogs (Entra ID diagnostic setting)`],table:`SigninLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`IdentityProtection/RiskyUsers`],assessmentLink:{finding:`ENTRA-RISK-*`,source:`IdentityProtection/RiskyUsers`,view:`workbench`,label:`Workbench: risky user findings`},severity:`high`,tactic:`InitialAccess`,technique:`T1621`,techniques:[`T1621`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let denials = 3;
let risky = SigninLogs
| where TimeGenerated > now() - lookback
| where RiskLevelDuringSignIn in ("medium", "high")
| project RiskTime = TimeGenerated, UserPrincipalName, IPAddress, RiskLevelDuringSignIn;
SigninLogs
| where TimeGenerated > now() - lookback
| where ResultType in ("500121", "50074") or ResultDescription has_any ("MFA denied", "user declined", "Authentication failed during strong authentication request")
| summarize Denials = count(), FirstDenial = min(TimeGenerated), LastDenial = max(TimeGenerated), IPs = make_set(IPAddress, 5) by UserPrincipalName
| where Denials >= denials
| join kind=inner risky on UserPrincipalName
| where RiskTime between ((FirstDenial - 30m) .. LastDenial)
| project UserPrincipalName, Denials, FirstDenial, LastDenial, IPs, RiskLevelDuringSignIn`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`UserPrincipalName`},{entityType:`IP`,identifier:`Address`,column:`IPs`}],tuning:`Number matching in the Authenticator app removes most of this class; after it is enforced, lower the threshold to 2. Exclude test accounts used by the identity team.`,falsePositives:`A user who repeatedly fails their own MFA on a new phone. Risk level plus a foreign IP separates that from the attack.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Risky sign-in followed by repeated MFA denials (MFA fatigue)", severity High, MITRE tactic InitialAccess and technique T1621. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← UserPrincipalName (FullName); IP ← IPs (Address).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > risky-signin-mfa-fatigue.json <<'JSON'
{
  "display-name": "RR Risky sign-in followed by repeated MFA denials (MFA fatigue)",
  "description": "A sign-in that Entra ID Protection rated risky, followed within minutes by several MFA prompts the user declined or ignored. The pattern of someone pushing prompts until the user taps approve.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "InitialAccess"
  ],
  "techniques": [
    "T1621"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "UserPrincipalName"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "IPs"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id risky-signin-mfa-fatigue --scheduled "$(cat risky-signin-mfa-fatigue.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`defender-av-disabled`,title:`Defender antivirus real-time protection disabled on a device`,coverage:`extends-builtin`,builtinReference:`Defender for Endpoint: Antivirus protection turned off — this version fires on the registry write itself`,what:`A registry change or configuration-assessment drop that turns off real-time protection or tamper protection on a device Defender manages.`,dataSources:[`DeviceRegistryEvents`,`DeviceTvmSecureConfigurationAssessment`],table:`DeviceRegistryEvents`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`Cloud/XDR/Hunting`],assessmentLink:{finding:`MDE-TVM-*`,source:`Cloud/Defender/TVM`,view:`workbench`,label:`Workbench: Defender vulnerability findings`},severity:`high`,tactic:`DefenseEvasion`,technique:`T1562.001`,techniques:[`T1562.001`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
DeviceRegistryEvents
| where Timestamp > now() - lookback
| where RegistryKey has @"Windows Defender"
| where RegistryValueName in ("DisableAntiSpyware", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "TamperProtection")
| where (RegistryValueName == "TamperProtection" and RegistryValueData == "0") or (RegistryValueName != "TamperProtection" and RegistryValueData == "1")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine`,entityMappings:[{entityType:`Host`,identifier:`HostName`,column:`DeviceName`},{entityType:`Account`,identifier:`Name`,column:`InitiatingProcessAccountName`}],tuning:`If tamper protection is enforced tenant-wide this should never fire; treat every hit as a device to look at. Exclude a named imaging process only with a change record.`,falsePositives:`Third-party endpoint protection installers that switch Defender to passive mode on purpose; an imaging task sequence. Both show a known initiating process.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR Defender antivirus real-time protection disabled on a device", frequency every hour, severity High, category DefenseEvasion, technique T1562.001.`,`Impacted entities: Host ← DeviceName; Account ← InitiatingProcessAccountName.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR Defender antivirus real-time protection disabled on a device","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"1H"},"detectionAction":{"alertTemplate":{"title":"RR Defender antivirus real-time protection disabled on a device","description":"A registry change or configuration-assessment drop that turns off real-time protection or tamper protection on a device Defender manages.","severity":"high","category":"DefenseEvasion","recommendedActions":"If tamper protection is enforced tenant-wide this should never fire; treat every hit as a device to look at. Exclude a named imaging process only with a change record.","mitreTechniques":["T1562.001"],"impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedDeviceAsset","identifier":"deviceId"},{"@odata.type":"#microsoft.graph.security.impactedUserAsset","identifier":"initiatingProcessAccountObjectId"}]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`suspicious-service-on-dc`,title:`New service installed on a domain controller`,coverage:`extends-builtin`,builtinReference:`Defender for Endpoint: Suspicious service launched — this version is scoped to domain controllers with no other condition`,what:`A service created on a device Defender classifies as a domain controller. DCs change rarely; a new service binary is either a planned change or persistence.`,dataSources:[`DeviceEvents`,`DeviceInfo`,`DeviceNetworkEvents (lsass listeners on 88/389 resolve domain controllers the inventory does not tag)`],table:`DeviceEvents`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`Cloud/XDR/Hunting`,`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-EVT-7045`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: service installation events`},severity:`high`,tactic:`Persistence`,technique:`T1543.003`,techniques:[`T1543.003`],queryFrequency:`PT1H`,queryPeriod:`P7D`,triggerThreshold:0,kql:`let lookback = 1h;
let dcNames = dynamic([]); // Test this rule fills this with the on-prem collector's domain controllers
let dcs = union isfuzzy=true
    (DeviceInfo | where Timestamp > now() - 7d | where DeviceType == "DomainController" | distinct DeviceId),
    (DeviceNetworkEvents | where Timestamp > now() - 7d | where ActionType == "ListeningConnectionCreated" and InitiatingProcessFileName =~ "lsass.exe" and LocalPort in (88, 389) | distinct DeviceId),
    (DeviceInfo | where Timestamp > now() - 7d | where array_length(dcNames) > 0 | extend host = tolower(tostring(split(DeviceName, ".")[0])) | where host in (dcNames) | distinct DeviceId)
  | distinct DeviceId;
DeviceEvents
| where Timestamp > now() - lookback
| where ActionType == "ServiceInstalled"
| where DeviceId in (dcs)
| extend ServiceName = tostring(parse_json(AdditionalFields).ServiceName), ServicePath = tostring(parse_json(AdditionalFields).ServiceBinaryPath)
| project Timestamp, DeviceName, ServiceName, ServicePath, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine`,entityMappings:[{entityType:`Host`,identifier:`HostName`,column:`DeviceName`},{entityType:`Account`,identifier:`Name`,column:`InitiatingProcessAccountName`}],tuning:`Allow-list the backup agent, monitoring agent and the Defender for Identity sensor updater by ServicePath, never by ServiceName alone.`,falsePositives:`Agent upgrades (backup, monitoring, the identity sensor itself). Match on the signed binary path.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR New service installed on a domain controller", frequency every hour, severity High, category Persistence, technique T1543.003.`,`Impacted entities: Host ← DeviceName; Account ← InitiatingProcessAccountName.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR New service installed on a domain controller","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"1H"},"detectionAction":{"alertTemplate":{"title":"RR New service installed on a domain controller","description":"A service created on a device Defender classifies as a domain controller. DCs change rarely; a new service binary is either a planned change or persistence.","severity":"high","category":"Persistence","recommendedActions":"Allow-list the backup agent, monitoring agent and the Defender for Identity sensor updater by ServicePath, never by ServiceName alone.","mitreTechniques":["T1543.003"],"impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedDeviceAsset","identifier":"deviceId"},{"@odata.type":"#microsoft.graph.security.impactedUserAsset","identifier":"initiatingProcessAccountObjectId"}]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`replication-from-non-dc`,title:`Directory replication requested from a non-domain-controller`,coverage:`extends-builtin`,builtinReference:`Defender for Identity: Suspected DCSync attack (replication of directory services) — this version keeps the raw event visible when the alert is tuned out`,what:`A host that is not a DC asks a DC to replicate directory data, the way password hashes are pulled without touching the database file. Defender for Identity raises its own alert; this rule catches the raw event so a tuned-out alert is still visible.`,dataSources:[`IdentityDirectoryEvents (Defender for Identity)`,`DeviceInfo`,`DeviceNetworkEvents (lsass listeners on 88/389 resolve domain controllers the inventory does not tag)`],table:`IdentityDirectoryEvents`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`OnPrem/ActiveDirectory`,`Cloud/XDR/Hunting`],assessmentLink:{finding:`ONPREM-ACL-DCSYNC-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: principals with replication rights`},severity:`high`,tactic:`CredentialAccess`,technique:`T1003.006`,techniques:[`T1003.006`],queryFrequency:`PT1H`,queryPeriod:`P7D`,triggerThreshold:0,kql:`let lookback = 1h;
let dcNames = dynamic([]); // Test this rule fills this with the on-prem collector's domain controllers
let dcs = union isfuzzy=true
    (DeviceInfo | where Timestamp > now() - 7d | where DeviceType == "DomainController" | distinct DeviceName),
    (DeviceNetworkEvents | where Timestamp > now() - 7d | where ActionType == "ListeningConnectionCreated" and InitiatingProcessFileName =~ "lsass.exe" and LocalPort in (88, 389) | distinct DeviceName),
    (DeviceInfo | where Timestamp > now() - 7d | where array_length(dcNames) > 0 | extend host = tolower(tostring(split(DeviceName, ".")[0])) | where host in (dcNames) | distinct DeviceName)
  | distinct tolower(DeviceName);
IdentityDirectoryEvents
| where Timestamp > now() - lookback
| where ActionType == "Directory Services replication"
| where tolower(DeviceName) !in (dcs)
| project Timestamp, DeviceName, AccountUpn, AccountName, DestinationDeviceName, Protocol, ReportId`,entityMappings:[{entityType:`Host`,identifier:`HostName`,column:`DeviceName`},{entityType:`Account`,identifier:`FullName`,column:`AccountUpn`}],tuning:`Add Entra Connect / cloud-sync servers to the allow-list by host name; they replicate legitimately.`,falsePositives:`Entra Connect servers, Azure AD password-protection proxies, some identity-management appliances.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR Directory replication requested from a non-domain-controller", frequency every hour, severity High, category CredentialAccess, technique T1003.006.`,`Impacted entities: Host ← DeviceName; Account ← AccountUpn.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR Directory replication requested from a non-domain-controller","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"1H"},"detectionAction":{"alertTemplate":{"title":"RR Directory replication requested from a non-domain-controller","description":"A host that is not a DC asks a DC to replicate directory data, the way password hashes are pulled without touching the database file. Defender for Identity raises its own alert; this rule catches the raw event so a tuned-out alert is still visible.","severity":"high","category":"CredentialAccess","recommendedActions":"Add Entra Connect / cloud-sync servers to the allow-list by host name; they replicate legitimately.","mitreTechniques":["T1003.006"],"impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedDeviceAsset","identifier":"deviceId"},{"@odata.type":"#microsoft.graph.security.impactedUserAsset","identifier":"initiatingProcessAccountObjectId"}]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`mass-file-access`,title:`Mass file access or download by one account`,coverage:`extends-builtin`,builtinReference:`Defender for Cloud Apps: Mass download by a single user — this version uses a per-user 14-day baseline`,what:`One account opens or downloads far more files than its 14-day norm, in SharePoint/OneDrive or on a device. The collection phase before exfiltration.`,dataSources:[`CloudAppEvents (Defender for Cloud Apps / Office 365 connector)`,`DeviceFileEvents`],table:`CloudAppEvents`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`Cloud/XDR/Hunting`],assessmentLink:{finding:`XDR-ALERT-*`,source:`Cloud/XDR/Hunting`,view:`workbench`,label:`Workbench: XDR alert findings`},severity:`medium`,tactic:`Collection`,technique:`T1530`,techniques:[`T1530`],queryFrequency:`PT1H`,queryPeriod:`P14D`,triggerThreshold:0,kql:`let lookback = 1h;
let baselineDays = 14d;
let minFiles = 200;
let baseline = CloudAppEvents
| where Timestamp between ((now() - baselineDays) .. (now() - lookback))
| where ActionType in ("FileDownloaded", "FileAccessed", "FileSyncDownloadedFull")
| summarize Files = dcount(ObjectName) by AccountObjectId, bin(Timestamp, 1h)
| summarize BaselineHourly = percentile(Files, 95) by AccountObjectId;
CloudAppEvents
| where Timestamp > now() - lookback
| where ActionType in ("FileDownloaded", "FileAccessed", "FileSyncDownloadedFull")
| summarize Files = dcount(ObjectName), Sites = dcount(tostring(parse_json(RawEventData).SiteUrl)) by AccountObjectId, AccountDisplayName
| join kind=leftouter baseline on AccountObjectId
| where Files >= minFiles and Files > 5 * coalesce(BaselineHourly, 1)
| project AccountDisplayName, Files, Sites, BaselineHourly`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`AccountDisplayName`}],tuning:`Raise minFiles for migration accounts and e-discovery; exclude the backup service principal. Keep the 5x baseline multiplier; lowering it below 3x produces noise.`,falsePositives:`Tenant migrations, legal hold exports, a user re-syncing a laptop. Each has a ticket or a known service account.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR Mass file access or download by one account", frequency every hour, severity Medium, category Collection, technique T1530.`,`Impacted entities: Account ← AccountDisplayName.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR Mass file access or download by one account","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"1H"},"detectionAction":{"alertTemplate":{"title":"RR Mass file access or download by one account","description":"One account opens or downloads far more files than its 14-day norm, in SharePoint/OneDrive or on a device. The collection phase before exfiltration.","severity":"medium","category":"Collection","recommendedActions":"Raise minFiles for migration accounts and e-discovery; exclude the backup service principal. Keep the 5x baseline multiplier; lowering it below 3x produces noise.","mitreTechniques":["T1530"],"impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedUserAsset","identifier":"initiatingProcessAccountObjectId"}]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`keyvault-secret-list-anomaly`,title:`Key Vault secret enumeration or read anomaly`,coverage:`extends-builtin`,builtinReference:`Defender for Key Vault: Unusual volume of operations — this version names the caller and separates list from get`,what:`A caller lists or reads secrets across more vaults or more secrets than it did over the previous two weeks. Listing is the tell: applications read the one secret they need; people and tools enumerate.`,dataSources:[`AzureDiagnostics (Key Vault AuditEvent logs)`],table:`AzureDiagnostics`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Estate/AzureAssets`],assessmentLink:{finding:`MDC-*`,source:`Cloud/Defender`,view:`workbench`,label:`Workbench: Defender for Cloud assessments (Key Vault logging)`},severity:`medium`,tactic:`CredentialAccess`,technique:`T1555.006`,techniques:[`T1555.006`],queryFrequency:`PT1H`,queryPeriod:`P14D`,triggerThreshold:0,kql:`let lookback = 1h;
let baselineDays = 14d;
let reads = AzureDiagnostics
| where ResourceType == "VAULTS" and Category == "AuditEvent"
| where OperationName in ("SecretList", "SecretGet", "KeyList", "CertificateList")
| extend Caller = coalesce(identity_claim_upn_s, identity_claim_appid_g, CallerIPAddress);
let baseline = reads
| where TimeGenerated between ((now() - baselineDays) .. (now() - lookback))
| summarize Vaults = dcount(Resource), Ops = count() by Caller, bin(TimeGenerated, 1h)
| summarize BaselineVaults = max(Vaults), BaselineOps = percentile(Ops, 95) by Caller;
reads
| where TimeGenerated > now() - lookback
| summarize Vaults = dcount(Resource), Ops = count(), Lists = countif(OperationName endswith "List"), IPs = make_set(CallerIPAddress, 5) by Caller
| join kind=leftouter baseline on Caller
| where Vaults > coalesce(BaselineVaults, 0) or Ops > 3 * coalesce(BaselineOps, 5) or Lists >= 5
| project Caller, Vaults, Ops, Lists, IPs, BaselineVaults, BaselineOps`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`},{entityType:`IP`,identifier:`Address`,column:`IPs`}],tuning:`Exclude the backup/rotation managed identity by app id. Turn on Key Vault diagnostic logging on every vault first (the Defender for Cloud recommendation lists the ones without it).`,falsePositives:`A deployment pipeline reading many secrets at release time; a vault migration. The caller is a known pipeline identity with a release window.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Key Vault secret enumeration or read anomaly", severity Medium, MITRE tactic CredentialAccess and technique T1555.006. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName); IP ← IPs (Address).`,`Query scheduling: run every 1h, look up data from the last 14d; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > keyvault-secret-list-anomaly.json <<'JSON'
{
  "display-name": "RR Key Vault secret enumeration or read anomaly",
  "description": "A caller lists or reads secrets across more vaults or more secrets than it did over the previous two weeks. Listing is the tell: applications read the one secret they need; people and tools enumerate.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "P14D",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "CredentialAccess"
  ],
  "techniques": [
    "T1555"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "IPs"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id keyvault-secret-list-anomaly --scheduled "$(cat keyvault-secret-list-anomaly.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`federation-settings-changed`,title:`Federation or domain authentication settings changed`,coverage:`extends-builtin`,builtinReference:`Sentinel rule template: Modified domain federation trust settings — this version adds domain verification and DirSync flag changes`,what:`A domain's federation configuration is set or changed, or a new domain is verified. Federation trust is a way to mint tokens for any user; it should change only during a planned identity-provider migration.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Entra/DirectoryRoles`],assessmentLink:{finding:`IDENT-standing-global-admins`,source:`Cloud/Entra/DirectoryRoles`,view:`workbench`,label:`Workbench: directory role findings`},severity:`high`,tactic:`Persistence`,technique:`T1484.002`,techniques:[`T1484.002`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AuditLogs
| where TimeGenerated > now() - lookback
| where OperationName in ("Set federation settings on domain", "Set domain authentication", "Add unverified domain", "Verify domain", "Set DirSyncEnabled flag")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand TargetResources
| extend Domain = tostring(TargetResources.displayName)
| project TimeGenerated, OperationName, Actor, Domain, Result, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`}],tuning:`None recommended; the volume is near zero. Add the migration ticket as an incident comment during a planned change.`,falsePositives:`Planned identity-provider migration, domain onboarding. Rare and scheduled.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: Federation or domain authentication settings changed", severity High, MITRE tactic Persistence and technique T1484.002. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > federation-settings-changed.json <<'JSON'
{
  "display-name": "RR Tier0: Federation or domain authentication settings changed",
  "description": "A domain's federation configuration is set or changed, or a new domain is verified. Federation trust is a way to mint tokens for any user; it should change only during a planned identity-provider migration.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Persistence"
  ],
  "techniques": [
    "T1484"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id federation-settings-changed --scheduled "$(cat federation-settings-changed.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`conditional-access-disabled`,title:`Conditional Access policy disabled, deleted or set to report-only`,coverage:`custom`,builtinReference:null,what:`A Conditional Access policy changes state away from enabled. Weakening the sign-in boundary is a common step before using a stolen session.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Entra/DirectoryRoles`],assessmentLink:{finding:`IDENT-standing-global-admins`,source:`Cloud/Entra/DirectoryRoles`,view:`workbench`,label:`Workbench: directory role findings`},severity:`high`,tactic:`DefenseEvasion`,technique:`T1562.007`,techniques:[`T1562.007`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AuditLogs
| where TimeGenerated > now() - lookback
| where Category == "Policy"
| where OperationName in ("Update conditional access policy", "Delete conditional access policy")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand TargetResources
| extend PolicyName = tostring(TargetResources.displayName)
| extend NewState = extract(@"""state"":""(\\w+)""", 1, tostring(TargetResources.modifiedProperties))
| where OperationName == "Delete conditional access policy" or NewState in ("disabled", "enabledForReportingButNotEnforced")
| project TimeGenerated, OperationName, Actor, PolicyName, NewState, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`}],tuning:`Allow the identity team's change window by joining a watchlist of approved change ids rather than excluding actors.`,falsePositives:`Policy rollout work (report-only is a normal staging step). Pair with the change record.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Conditional Access policy disabled, deleted or set to report-only", severity High, MITRE tactic DefenseEvasion and technique T1562.007. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > conditional-access-disabled.json <<'JSON'
{
  "display-name": "RR Conditional Access policy disabled, deleted or set to report-only",
  "description": "A Conditional Access policy changes state away from enabled. Weakening the sign-in boundary is a common step before using a stolen session.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "DefenseEvasion"
  ],
  "techniques": [
    "T1562"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id conditional-access-disabled --scheduled "$(cat conditional-access-disabled.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`oauth-app-high-privilege-grant`,title:`Application granted a high-privilege Graph permission`,coverage:`extends-builtin`,builtinReference:`Defender for Cloud Apps: OAuth app policy (risky permissions) — this version works from AuditLogs alone`,what:`A service principal receives an app role such as Directory.ReadWrite.All, RoleManagement.ReadWrite.Directory, Mail.ReadWrite or Files.ReadWrite.All. Consent to the wrong app is persistence that survives password resets.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/IdentityGraph`],assessmentLink:{finding:`IDPATH-*`,source:`Cloud/IdentityGraph`,view:`attack-paths`,label:`Attack paths: application consent edges`},severity:`high`,tactic:`Persistence`,technique:`T1098.003`,techniques:[`T1098.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let highPrivilege = dynamic(["Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All", "Sites.FullControl.All", "User.ReadWrite.All", "Group.ReadWrite.All"]);
AuditLogs
| where TimeGenerated > now() - lookback
| where OperationName in ("Add app role assignment to service principal", "Consent to application", "Add delegated permission grant")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand TargetResources
| extend AppName = tostring(TargetResources.displayName)
| extend Props = tostring(TargetResources.modifiedProperties)
| where Props has_any (highPrivilege)
| extend Permission = extract(@"(Directory\\.ReadWrite\\.All|RoleManagement\\.ReadWrite\\.Directory|AppRoleAssignment\\.ReadWrite\\.All|Application\\.ReadWrite\\.All|Mail\\.ReadWrite|Mail\\.Send|Files\\.ReadWrite\\.All|Sites\\.FullControl\\.All|User\\.ReadWrite\\.All|Group\\.ReadWrite\\.All)", 1, Props)
| project TimeGenerated, OperationName, Actor, AppName, Permission, Result, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`}],tuning:`Allow-list first-party Microsoft apps by app id only after confirming the publisher is verified. Keep user consent restricted so this fires only for admin grants.`,falsePositives:`Planned integration onboarding. The grant should match a request record naming the permission.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Application granted a high-privilege Graph permission", severity High, MITRE tactic Persistence and technique T1098.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > oauth-app-high-privilege-grant.json <<'JSON'
{
  "display-name": "RR Application granted a high-privilege Graph permission",
  "description": "A service principal receives an app role such as Directory.ReadWrite.All, RoleManagement.ReadWrite.Directory, Mail.ReadWrite or Files.ReadWrite.All. Consent to the wrong app is persistence that survives password resets.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Persistence"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id oauth-app-high-privilege-grant --scheduled "$(cat oauth-app-high-privilege-grant.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`inbox-rule-external-forward`,title:`Inbox rule created that forwards or deletes mail`,coverage:`extends-builtin`,builtinReference:`Defender for Office 365: Suspicious inbox manipulation rule — this version adds the delete-by-keyword branch`,what:`A new or changed inbox rule forwards mail outside the tenant or deletes messages matching keywords such as invoice or password. The classic post-compromise step in business email compromise.`,dataSources:[`OfficeActivity (Office 365 connector) or CloudAppEvents`],table:`OfficeActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/XDR/SocIncidents`],assessmentLink:{finding:`XDR-ALERT-*`,source:`Cloud/XDR/Hunting`,view:`workbench`,label:`Workbench: XDR alert findings`},severity:`medium`,tactic:`Collection`,technique:`T1114.003`,techniques:[`T1114.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let internalDomains = dynamic(["contoso.com"]); // replace with the accepted domains
OfficeActivity
| where TimeGenerated > now() - lookback
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend P = parse_json(Parameters)
| mv-apply P on (summarize Params = make_bag(pack(tostring(P.Name), tostring(P.Value))))
| extend ForwardTo = coalesce(tostring(Params.ForwardTo), tostring(Params.ForwardAsAttachmentTo), tostring(Params.RedirectTo))
| extend DeleteMessage = tostring(Params.DeleteMessage), SubjectWords = tostring(Params.SubjectContainsWords)
| extend ForwardDomain = tostring(split(ForwardTo, "@")[1])
| where (isnotempty(ForwardTo) and ForwardDomain !in~ (internalDomains)) or (DeleteMessage =~ "True" and SubjectWords has_any ("invoice", "password", "payment", "wire", "security"))
| project TimeGenerated, UserId, Operation, ForwardTo, DeleteMessage, SubjectWords, ClientIP`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`UserId`},{entityType:`IP`,identifier:`Address`,column:`ClientIP`}],tuning:`Add partner domains that staff legitimately forward to; keep the delete-by-keyword branch unfiltered.`,falsePositives:`Users forwarding to a personal mailbox against policy (still worth a conversation), shared-mailbox automations.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Inbox rule created that forwards or deletes mail", severity Medium, MITRE tactic Collection and technique T1114.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← UserId (FullName); IP ← ClientIP (Address).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > inbox-rule-external-forward.json <<'JSON'
{
  "display-name": "RR Inbox rule created that forwards or deletes mail",
  "description": "A new or changed inbox rule forwards mail outside the tenant or deletes messages matching keywords such as invoice or password. The classic post-compromise step in business email compromise.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Collection"
  ],
  "techniques": [
    "T1114"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "UserId"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "ClientIP"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id inbox-rule-external-forward --scheduled "$(cat inbox-rule-external-forward.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`privileged-signin-new-country`,title:`Privileged user signs in from a country not seen in 30 days`,coverage:`extends-builtin`,builtinReference:`Entra ID Protection: Atypical travel — this version is scoped to the privileged list and needs no risk license`,what:`A member of a privileged role authenticates from a country absent from that user's recent history. Travel happens; a privileged account travelling is worth a glance the same day.`,dataSources:[`SigninLogs (Entra ID diagnostic setting)`,`Privileged users list (Estate > Privileged users export, kept as a watchlist)`],table:`SigninLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Entra/DirectoryRoles`],assessmentLink:{finding:`IDENT-standing-global-admins`,source:`Cloud/Entra/DirectoryRoles`,view:`workbench`,label:`Workbench: privileged user findings`},severity:`medium`,tactic:`InitialAccess`,technique:`T1078.004`,techniques:[`T1078.004`],queryFrequency:`PT1H`,queryPeriod:`P30D`,triggerThreshold:0,kql:`let lookback = 1h;
let history = 30d;
// Keep the privileged list in a watchlist named PrivilegedUsers with a UserPrincipalName column.
let privileged = _GetWatchlist("PrivilegedUsers") | project UserPrincipalName = tolower(UserPrincipalName);
let known = SigninLogs
| where TimeGenerated between ((now() - history) .. (now() - lookback))
| where ResultType == 0
| extend UserPrincipalName = tolower(UserPrincipalName), Country = tostring(LocationDetails.countryOrRegion)
| distinct UserPrincipalName, Country;
SigninLogs
| where TimeGenerated > now() - lookback
| where ResultType == 0
| extend UserPrincipalName = tolower(UserPrincipalName), Country = tostring(LocationDetails.countryOrRegion)
| where UserPrincipalName in (privileged)
| join kind=leftanti known on UserPrincipalName, Country
| project TimeGenerated, UserPrincipalName, Country, IPAddress, AppDisplayName, ConditionalAccessStatus`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`UserPrincipalName`},{entityType:`IP`,identifier:`Address`,column:`IPAddress`}],tuning:`Exclude countries where the company has offices only for users based there (two watchlist columns: user, home countries).`,falsePositives:`Travel, VPN exit nodes in another country. Conditional Access status and device compliance usually settle it.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Privileged user signs in from a country not seen in 30 days", severity Medium, MITRE tactic InitialAccess and technique T1078.004. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← UserPrincipalName (FullName); IP ← IPAddress (Address).`,`Query scheduling: run every 1h, look up data from the last 30d; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > privileged-signin-new-country.json <<'JSON'
{
  "display-name": "RR Privileged user signs in from a country not seen in 30 days",
  "description": "A member of a privileged role authenticates from a country absent from that user's recent history. Travel happens; a privileged account travelling is worth a glance the same day.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "P30D",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "InitialAccess"
  ],
  "techniques": [
    "T1078"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "UserPrincipalName"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "IPAddress"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id privileged-signin-new-country --scheduled "$(cat privileged-signin-new-country.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`breakglass-account-used`,title:`Break-glass account signed in`,coverage:`custom`,builtinReference:null,what:`An emergency-access account authenticated. These accounts exist to be unused; any sign-in is either a drill, an outage, or misuse, and all three deserve a record.`,dataSources:[`SigninLogs (Entra ID diagnostic setting)`],table:`SigninLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Entra/DirectoryRoles`],assessmentLink:{finding:`IDENT-standing-global-admins`,source:`Cloud/Entra/DirectoryRoles`,view:`workbench`,label:`Workbench: standing Global Administrators (break-glass)`},severity:`high`,tactic:`InitialAccess`,technique:`T1078.004`,techniques:[`T1078.004`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let breakGlass = dynamic(["breakglass-01@contoso.com", "breakglass-02@contoso.com"]); // replace
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > now() - lookback
| where tolower(UserPrincipalName) in~ (breakGlass)
| project TimeGenerated, UserPrincipalName, ResultType, IPAddress, AppDisplayName, ConditionalAccessStatus, AuthenticationRequirement`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`UserPrincipalName`},{entityType:`IP`,identifier:`Address`,column:`IPAddress`}],tuning:`None. Schedule a quarterly drill and record the date so the drill sign-in is expected.`,falsePositives:`The quarterly drill. Keep it in the calendar.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: Break-glass account signed in", severity High, MITRE tactic InitialAccess and technique T1078.004. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← UserPrincipalName (FullName); IP ← IPAddress (Address).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > breakglass-account-used.json <<'JSON'
{
  "display-name": "RR Tier0: Break-glass account signed in",
  "description": "An emergency-access account authenticated. These accounts exist to be unused; any sign-in is either a drill, an outage, or misuse, and all three deserve a record.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "InitialAccess"
  ],
  "techniques": [
    "T1078"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "UserPrincipalName"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "IPAddress"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id breakglass-account-used --scheduled "$(cat breakglass-account-used.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`subscription-owner-assigned`,title:`Owner or User Access Administrator assigned at subscription or management-group scope`,coverage:`extends-builtin`,builtinReference:`Sentinel rule template: Suspicious granting of permissions to an account — this version limits to Owner and User Access Administrator at broad scope`,what:`A role assignment write that grants Owner or User Access Administrator at a broad Azure scope. That is control-plane takeover for every resource beneath it.`,dataSources:[`AzureActivity (subscription activity log diagnostic setting)`],table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Defender`],assessmentLink:{finding:`IDPATH-*`,source:`Cloud/IdentityGraph`,view:`attack-paths`,label:`Attack paths: Azure RBAC edges`},severity:`high`,tactic:`PrivilegeEscalation`,technique:`T1098.003`,techniques:[`T1098.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
// Owner 8e3af657-a8ff-443c-a75c-2fe8c4bcb635 · User Access Administrator 18d7d88d-d35e-4fb5-a5c3-7773c20a72d9
let broadRoles = dynamic(["8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"]);
AzureActivity
| where TimeGenerated > now() - lookback
| where OperationNameValue =~ "Microsoft.Authorization/roleAssignments/write" and ActivityStatusValue == "Success"
| extend Body = parse_json(tostring(parse_json(Properties).requestbody))
| extend RoleDefinitionId = tostring(Body.Properties.RoleDefinitionId), PrincipalId = tostring(Body.Properties.PrincipalId), Scope = tostring(Body.Properties.Scope)
| where RoleDefinitionId has_any (broadRoles)
| where Scope matches regex @"^/subscriptions/[^/]+$" or Scope startswith "/providers/Microsoft.Management/managementGroups/"
| project TimeGenerated, Caller, CallerIpAddress, PrincipalId, RoleDefinitionId, Scope, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`},{entityType:`IP`,identifier:`Address`,column:`CallerIpAddress`}],tuning:`Allow the landing-zone pipeline identity when it runs from its known IP range; keep interactive callers in scope.`,falsePositives:`Landing-zone deployments, subscription vending. Caller is a pipeline identity and the scope is a brand-new subscription.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: Owner or User Access Administrator assigned at subscription or management-group scope", severity High, MITRE tactic PrivilegeEscalation and technique T1098.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName); IP ← CallerIpAddress (Address).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > subscription-owner-assigned.json <<'JSON'
{
  "display-name": "RR Tier0: Owner or User Access Administrator assigned at subscription or management-group scope",
  "description": "A role assignment write that grants Owner or User Access Administrator at a broad Azure scope. That is control-plane takeover for every resource beneath it.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "CallerIpAddress"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id subscription-owner-assigned --scheduled "$(cat subscription-owner-assigned.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`password-spray`,title:`Password spray against Entra ID (one IP, many users)`,coverage:`extends-builtin`,builtinReference:`Entra ID Protection: Password spray — this version exposes the threshold and works without the risk license`,what:`A single source IP fails authentication for many distinct users in a short window with the invalid-password result. Low and slow sprays need the longer window; start with an hour.`,dataSources:[`SigninLogs (Entra ID diagnostic setting)`],table:`SigninLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`IdentityProtection/RiskyUsers`],assessmentLink:{finding:`ENTRA-RISK-*`,source:`IdentityProtection/RiskyUsers`,view:`workbench`,label:`Workbench: risky user findings`},severity:`medium`,tactic:`CredentialAccess`,technique:`T1110.003`,techniques:[`T1110.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let distinctUsers = 20;
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > now() - lookback
| where ResultType in ("50126", "50053", "50055", "50056")
| summarize Users = dcount(UserPrincipalName), Attempts = count(), Apps = make_set(AppDisplayName, 5), Sample = make_set(UserPrincipalName, 5) by IPAddress, bin(TimeGenerated, 1h)
| where Users >= distinctUsers
| order by Users desc`,entityMappings:[{entityType:`IP`,identifier:`Address`,column:`IPAddress`}],tuning:`Exclude the corporate egress IPs only if a single misconfigured client behind them keeps tripping it; better to fix the client. Add a 24-hour variant with a higher threshold for slow sprays.`,falsePositives:`A shared proxy with many users who all got a password-expiry prompt; a broken service account retrying for many mailboxes.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Password spray against Entra ID (one IP, many users)", severity Medium, MITRE tactic CredentialAccess and technique T1110.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: IP ← IPAddress (Address).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > password-spray.json <<'JSON'
{
  "display-name": "RR Password spray against Entra ID (one IP, many users)",
  "description": "A single source IP fails authentication for many distinct users in a short window with the invalid-password result. Low and slow sprays need the longer window; start with an hour.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "CredentialAccess"
  ],
  "techniques": [
    "T1110"
  ],
  "entity-mappings": [
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "IPAddress"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id password-spray --scheduled "$(cat password-spray.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`role-assignable-group-member-added`,title:`Member added to a role-assignable group`,coverage:`custom`,builtinReference:null,what:`A user or service principal is added to a group that can be assigned directory roles. Membership in such a group is role membership by another door; the attack-path graph lists these groups as Tier 0 targets when they hold a role.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`,`Watchlist RoleAssignableGroups (export from Attack paths > Tier 0 targets)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/IdentityGraph`,`Cloud/Entra/DirectoryRoles`],assessmentLink:{finding:`IDPATH-*`,source:`Cloud/IdentityGraph`,view:`attack-paths`,label:`Attack paths: groups on a path to Tier 0`},severity:`high`,tactic:`PrivilegeEscalation`,technique:`T1098.003`,techniques:[`T1098.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
// Export the role-assignable groups from Attack paths > Tier 0 targets into a watchlist with a GroupId column.
let roleGroups = _GetWatchlist("RoleAssignableGroups") | project GroupId = tostring(GroupId);
AuditLogs
| where TimeGenerated > now() - lookback
| where OperationName in ("Add member to group", "Add owner to group")
| mv-expand TargetResources
| extend GroupId = tostring(TargetResources.id), TargetType = tostring(TargetResources.type)
| where TargetType == "Group" and GroupId in (roleGroups)
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| extend Member = tostring(parse_json(tostring(TargetResources.modifiedProperties))[0].newValue)
| project TimeGenerated, OperationName, Actor, GroupId, Member, Result, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`},{entityType:`Account`,identifier:`FullName`,column:`Member`}],tuning:`Refresh the watchlist after each assessment. Exclude the PIM-for-groups activation path only when activations are reviewed in the PIM audit.`,falsePositives:`Planned onboarding of an administrator through the group. The change should name a ticket in the audit AdditionalDetails.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: Member added to a role-assignable group", severity High, MITRE tactic PrivilegeEscalation and technique T1098.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName); Account ← Member (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > role-assignable-group-member-added.json <<'JSON'
{
  "display-name": "RR Tier0: Member added to a role-assignable group",
  "description": "A user or service principal is added to a group that can be assigned directory roles. Membership in such a group is role membership by another door; the attack-path graph lists these groups as Tier 0 targets when they hold a role.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    },
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Member"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id role-assignable-group-member-added --scheduled "$(cat role-assignable-group-member-added.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`pim-activation-burst`,title:`PIM activation burst or activation without justification`,coverage:`extends-builtin`,builtinReference:`Entra ID Protection: Unusual PIM activation`,what:`One actor activates three or more distinct roles in an hour, or activates a role with an empty justification. Both shapes appear when a stolen eligible account is being used quickly.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`RoleManagement/PIM`],assessmentLink:{finding:`ENTRA-PIM-*`,source:`RoleManagement/PIM`,view:`workbench`,label:`Workbench: PIM findings`},severity:`medium`,tactic:`PrivilegeEscalation`,technique:`T1078.004`,techniques:[`T1078.004`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let maxRoles = 3;
AuditLogs
| where TimeGenerated > now() - lookback
| where OperationName == "Add member to role completed (PIM activation)"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| mv-expand TargetResources
| extend RoleName = tostring(parse_json(tostring(TargetResources.modifiedProperties))[1].newValue)
| extend Justification = tostring(parse_json(tostring(AdditionalDetails))[0].value)
| summarize Roles = dcount(RoleName), RoleList = make_set(RoleName, 10), EmptyJustifications = countif(isempty(trim(" ", Justification))) by Actor, bin(TimeGenerated, 1h)
| where Roles >= maxRoles or EmptyJustifications > 0
| project TimeGenerated, Actor, Roles, RoleList, EmptyJustifications`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`}],tuning:`Require justification in the PIM role settings first; after that only the burst branch fires. Raise maxRoles for platform engineers who hold several eligible roles by design.`,falsePositives:`A change window where one engineer activates several roles on purpose. The justifications will name the change.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR PIM activation burst or activation without justification", severity Medium, MITRE tactic PrivilegeEscalation and technique T1078.004. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > pim-activation-burst.json <<'JSON'
{
  "display-name": "RR PIM activation burst or activation without justification",
  "description": "One actor activates three or more distinct roles in an hour, or activates a role with an empty justification. Both shapes appear when a stolen eligible account is being used quickly.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1078"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id pim-activation-burst --scheduled "$(cat pim-activation-burst.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`sp-signin-new-country`,title:`Service principal signs in from a country not seen in 30 days`,coverage:`extends-builtin`,builtinReference:`Entra ID Protection: Workload identity sign-in from unfamiliar location (requires Workload Identities Premium)`,what:`A service principal authenticates from a country absent from its own 30-day history. Applications do not travel; a new country means a new host holds the credential.`,dataSources:[`AADServicePrincipalSignInLogs (Entra ID diagnostic setting)`],table:`AADServicePrincipalSignInLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Entra/AppCredentials`],assessmentLink:{finding:`ENTRA-APP-*`,source:`Cloud/Entra/AppCredentials`,view:`workbench`,label:`Workbench: application credential findings`},severity:`medium`,tactic:`InitialAccess`,technique:`T1078.004`,techniques:[`T1078.004`],queryFrequency:`PT1H`,queryPeriod:`P30D`,triggerThreshold:0,kql:`let lookback = 1h;
let history = 30d;
let known = AADServicePrincipalSignInLogs
| where TimeGenerated between ((now() - history) .. (now() - lookback))
| where ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| distinct ServicePrincipalId, Country;
AADServicePrincipalSignInLogs
| where TimeGenerated > now() - lookback
| where ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| join kind=leftanti known on ServicePrincipalId, Country
| summarize SignIns = count(), IPs = make_set(IPAddress, 5), Resources = make_set(ResourceDisplayName, 5) by ServicePrincipalId, ServicePrincipalName, AppId, Country
| order by SignIns desc`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`ServicePrincipalName`},{entityType:`IP`,identifier:`Address`,column:`IPs`}],tuning:`Pair with the application credential findings: a Tier 0 app seen from a new country is high, a reporting app is medium. Exclude apps hosted on a public cloud whose egress moves between regions.`,falsePositives:`An app redeployed to a new region; a vendor-hosted integration that changed data center. Check the AppId owner first.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Service principal signs in from a country not seen in 30 days", severity Medium, MITRE tactic InitialAccess and technique T1078.004. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← ServicePrincipalName (Name); IP ← IPs (Address).`,`Query scheduling: run every 1h, look up data from the last 30d; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > sp-signin-new-country.json <<'JSON'
{
  "display-name": "RR Service principal signs in from a country not seen in 30 days",
  "description": "A service principal authenticates from a country absent from its own 30-day history. Applications do not travel; a new country means a new host holds the credential.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "P30D",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "InitialAccess"
  ],
  "techniques": [
    "T1078"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "ServicePrincipalName"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "IPs"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id sp-signin-new-country --scheduled "$(cat sp-signin-new-country.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`federated-credential-added`,title:`Federated identity credential added to an application`,coverage:`custom`,builtinReference:null,what:`A federated identity credential (workload identity federation) is added to an app registration. It lets an external issuer, such as a repository pipeline or another cloud, obtain tokens as the app without any secret in the tenant. The credential inventory in this product counts secrets and certificates; federated trusts are the quieter third kind.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Entra/AppCredentials`],assessmentLink:{finding:`ENTRA-APP-*`,source:`Cloud/Entra/AppCredentials`,view:`workbench`,label:`Workbench: application credential findings`},severity:`high`,tactic:`Persistence`,technique:`T1098.001`,techniques:[`T1098.001`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AuditLogs
| where TimeGenerated > now() - lookback
| where Category == "ApplicationManagement"
| where OperationName has "federated identity credential" or (OperationName == "Update application" and tostring(TargetResources) has "FederatedIdentityCredential")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand TargetResources
| extend AppName = tostring(TargetResources.displayName), AppId = tostring(TargetResources.id)
| extend Issuer = extract(@"""issuer"":""([^""]+)", 1, tostring(TargetResources.modifiedProperties)), Subject = extract(@"""subject"":""([^""]+)", 1, tostring(TargetResources.modifiedProperties))
| project TimeGenerated, OperationName, Actor, AppName, AppId, Issuer, Subject, Result, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`}],tuning:`Allow-list the organization's own repository issuer URL by Issuer; any other issuer is a question.`,falsePositives:`Pipeline onboarding by the platform team. The issuer will be the known repository host and the subject the known organization path.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Federated identity credential added to an application", severity High, MITRE tactic Persistence and technique T1098.001. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > federated-credential-added.json <<'JSON'
{
  "display-name": "RR Federated identity credential added to an application",
  "description": "A federated identity credential (workload identity federation) is added to an app registration. It lets an external issuer, such as a repository pipeline or another cloud, obtain tokens as the app without any secret in the tenant. The credential inventory in this product counts secrets and certificates; federated trusts are the quieter third kind.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Persistence"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id federated-credential-added --scheduled "$(cat federated-credential-added.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`token-lifetime-policy-changed`,title:`Token lifetime or authentication policy changed`,coverage:`custom`,builtinReference:null,what:`A token lifetime policy, authentication methods policy or authorization policy is created, changed or attached to an application. Longer tokens and weaker method policy extend the life of a stolen session.`,dataSources:[`AuditLogs (Entra ID diagnostic setting)`],table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Entra/DirectoryRoles`],assessmentLink:{finding:`IDENT-standing-global-admins`,source:`Cloud/Entra/DirectoryRoles`,view:`workbench`,label:`Workbench: directory role findings`},severity:`medium`,tactic:`DefenseEvasion`,technique:`T1562.007`,techniques:[`T1562.007`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AuditLogs
| where TimeGenerated > now() - lookback
| where OperationName in ("Add policy", "Update policy", "Delete policy", "Add policy to service principal", "Add policy to application", "Update authorization policy", "Update authentication methods policy")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand TargetResources
| extend Target = tostring(TargetResources.displayName), Props = tostring(TargetResources.modifiedProperties)
| where Props has_any ("TokenLifetimePolicy", "AuthenticationMethodsPolicy", "AuthorizationPolicy", "HomeRealmDiscoveryPolicy") or OperationName has "authorization policy" or OperationName has "authentication methods"
| project TimeGenerated, OperationName, Actor, Target, Result, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Actor`}],tuning:`Volume is near zero; keep every hit. Attach the change record as an incident comment.`,falsePositives:`Planned policy work by the identity team; still worth the comment.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Token lifetime or authentication policy changed", severity Medium, MITRE tactic DefenseEvasion and technique T1562.007. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Actor (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > token-lifetime-policy-changed.json <<'JSON'
{
  "display-name": "RR Token lifetime or authentication policy changed",
  "description": "A token lifetime policy, authentication methods policy or authorization policy is created, changed or attached to an application. Longer tokens and weaker method policy extend the life of a stolen session.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "DefenseEvasion"
  ],
  "techniques": [
    "T1562"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Actor"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id token-lifetime-policy-changed --scheduled "$(cat token-lifetime-policy-changed.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`keyvault-access-policy-changed`,title:`Key Vault access policy or vault-scoped role assignment changed`,coverage:`extends-builtin`,builtinReference:`Defender for Key Vault: Unusual access policy change`,what:`An access policy on a vault is written, or a role assignment is made with a Key Vault scope. Either grants a principal the ability to read secrets. The Defender for Cloud assessments list vaults without logging; this rule needs the activity log only.`,dataSources:[`AzureActivity (subscription activity log diagnostic setting)`],table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Estate/AzureAssets`,`Cloud/Defender`],assessmentLink:{finding:`MDC-*`,source:`Cloud/Defender`,view:`workbench`,label:`Workbench: Defender for Cloud assessments`},severity:`high`,tactic:`PrivilegeEscalation`,technique:`T1098.003`,techniques:[`T1098.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AzureActivity
| where TimeGenerated > now() - lookback
| where ActivityStatusValue == "Success"
| where OperationNameValue =~ "Microsoft.KeyVault/vaults/accessPolicies/write"
    or (OperationNameValue =~ "Microsoft.Authorization/roleAssignments/write" and _ResourceId has "/providers/Microsoft.KeyVault/vaults/")
| extend Body = parse_json(tostring(parse_json(Properties).requestbody))
| extend PrincipalId = tostring(Body.Properties.PrincipalId), RoleDefinitionId = tostring(Body.Properties.RoleDefinitionId)
| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress, _ResourceId, PrincipalId, RoleDefinitionId, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`},{entityType:`AzureResource`,identifier:`ResourceId`,column:`_ResourceId`},{entityType:`IP`,identifier:`Address`,column:`CallerIpAddress`}],tuning:`Allow the infrastructure pipeline identity when it deploys from its known IP range; keep interactive callers.`,falsePositives:`Vault deployments through infrastructure-as-code; a reader role for a new app. The caller is a pipeline identity with a release.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Key Vault access policy or vault-scoped role assignment changed", severity High, MITRE tactic PrivilegeEscalation and technique T1098.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName); AzureResource ← _ResourceId (ResourceId); IP ← CallerIpAddress (Address).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > keyvault-access-policy-changed.json <<'JSON'
{
  "display-name": "RR Key Vault access policy or vault-scoped role assignment changed",
  "description": "An access policy on a vault is written, or a role assignment is made with a Key Vault scope. Either grants a principal the ability to read secrets. The Defender for Cloud assessments list vaults without logging; this rule needs the activity log only.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    },
    {
      "entity-type": "AzureResource",
      "field-mappings": [
        {
          "identifier": "ResourceId",
          "column-name": "_ResourceId"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "CallerIpAddress"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id keyvault-access-policy-changed --scheduled "$(cat keyvault-access-policy-changed.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`nsg-rule-opened-to-internet`,title:`Network security group rule opened to the internet`,coverage:`extends-builtin`,builtinReference:`Defender for Cloud recommendation: Management ports should be closed on your virtual machines`,what:`An inbound allow rule is written whose source is any address or the Internet tag. The assessment finds the open ports at collection time; this fires the hour the rule is written.`,dataSources:[`AzureActivity (subscription activity log diagnostic setting)`],table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Defender`],assessmentLink:{finding:`MDC-*`,source:`Cloud/Defender`,view:`workbench`,label:`Workbench: Defender for Cloud assessments`},severity:`high`,tactic:`InitialAccess`,technique:`T1190`,techniques:[`T1190`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AzureActivity
| where TimeGenerated > now() - lookback
| where OperationNameValue =~ "Microsoft.Network/networkSecurityGroups/securityRules/write" and ActivityStatusValue == "Success"
| extend Body = parse_json(tostring(parse_json(Properties).requestbody))
| extend Direction = tostring(Body.properties.direction), Access = tostring(Body.properties.access), Source = tostring(Body.properties.sourceAddressPrefix), Port = tostring(Body.properties.destinationPortRange), Ports = tostring(Body.properties.destinationPortRanges)
| where Direction =~ "Inbound" and Access =~ "Allow" and Source in ("*", "Internet", "0.0.0.0/0", "Any")
| project TimeGenerated, Caller, CallerIpAddress, _ResourceId, Source, Port, Ports, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`},{entityType:`AzureResource`,identifier:`ResourceId`,column:`_ResourceId`}],tuning:`Lower to medium when the port range excludes 22, 3389, 445, 1433, 5985 and 5986; keep high for those.`,falsePositives:`Public web front ends on 80 and 443 behind a firewall. The subnet and port tell the difference.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Network security group rule opened to the internet", severity High, MITRE tactic InitialAccess and technique T1190. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName); AzureResource ← _ResourceId (ResourceId).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > nsg-rule-opened-to-internet.json <<'JSON'
{
  "display-name": "RR Network security group rule opened to the internet",
  "description": "An inbound allow rule is written whose source is any address or the Internet tag. The assessment finds the open ports at collection time; this fires the hour the rule is written.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "InitialAccess"
  ],
  "techniques": [
    "T1190"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    },
    {
      "entity-type": "AzureResource",
      "field-mappings": [
        {
          "identifier": "ResourceId",
          "column-name": "_ResourceId"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id nsg-rule-opened-to-internet --scheduled "$(cat nsg-rule-opened-to-internet.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`diagnostic-settings-deleted`,title:`Diagnostic setting deleted or log forwarding stopped`,coverage:`extends-builtin`,builtinReference:`Sentinel: Azure diagnostic settings deleted (rule template)`,what:`A diagnostic setting is removed from a resource or subscription, or a Log Analytics data export is deleted. The assessment reports visibility gaps per source; this catches the moment a gap is created.`,dataSources:[`AzureActivity (subscription activity log diagnostic setting)`],table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Defender`],assessmentLink:{finding:`GAP-*`,source:`DataGap`,view:`workbench`,label:`Workbench: visibility gaps`},severity:`medium`,tactic:`DefenseEvasion`,technique:`T1562.008`,techniques:[`T1562.008`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AzureActivity
| where TimeGenerated > now() - lookback
| where ActivityStatusValue == "Success"
| where OperationNameValue in~ ("Microsoft.Insights/diagnosticSettings/delete", "Microsoft.OperationalInsights/workspaces/dataExports/delete", "Microsoft.Insights/logProfiles/delete")
| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress, _ResourceId, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`},{entityType:`AzureResource`,identifier:`ResourceId`,column:`_ResourceId`}],tuning:`Add a second rule in this product's workspace for SourceReadiness_CL rows moving to not_configured between runs if the activity log is not collected for every subscription.`,falsePositives:`Resource decommissioning deletes settings with the resource; the parent delete appears in the same correlation id.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Diagnostic setting deleted or log forwarding stopped", severity Medium, MITRE tactic DefenseEvasion and technique T1562.008. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName); AzureResource ← _ResourceId (ResourceId).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > diagnostic-settings-deleted.json <<'JSON'
{
  "display-name": "RR Diagnostic setting deleted or log forwarding stopped",
  "description": "A diagnostic setting is removed from a resource or subscription, or a Log Analytics data export is deleted. The assessment reports visibility gaps per source; this catches the moment a gap is created.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "DefenseEvasion"
  ],
  "techniques": [
    "T1562"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    },
    {
      "entity-type": "AzureResource",
      "field-mappings": [
        {
          "identifier": "ResourceId",
          "column-name": "_ResourceId"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id diagnostic-settings-deleted --scheduled "$(cat diagnostic-settings-deleted.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`defender-plan-disabled`,title:`Defender for Cloud plan set to Free`,coverage:`custom`,builtinReference:null,what:`A Defender for Cloud pricing write sets a plan (Servers, Storage, Key Vault, Containers, Databases) to the Free tier. Coverage drops silently; the secure score only moves at the next evaluation.`,dataSources:[`AzureActivity (subscription activity log diagnostic setting)`],table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Defender`],assessmentLink:{finding:`DFC-SCORE-*`,source:`Cloud/DefenderForCloud/SecureScore`,view:`workbench`,label:`Workbench: Defender for Cloud score`},severity:`medium`,tactic:`DefenseEvasion`,technique:`T1562.001`,techniques:[`T1562.001`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AzureActivity
| where TimeGenerated > now() - lookback
| where OperationNameValue =~ "Microsoft.Security/pricings/write" and ActivityStatusValue == "Success"
| extend Body = parse_json(tostring(parse_json(Properties).requestbody))
| extend Tier = tostring(Body.properties.pricingTier), Plan = tostring(split(_ResourceId, "/")[-1])
| where Tier =~ "Free"
| project TimeGenerated, Caller, CallerIpAddress, SubscriptionId, Plan, Tier, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`}],tuning:`None; the volume is a handful per year. Add the cost decision record as a comment when the change is intentional.`,falsePositives:`A deliberate cost decision for a sandbox subscription. Still worth the comment.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Defender for Cloud plan set to Free", severity Medium, MITRE tactic DefenseEvasion and technique T1562.001. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > defender-plan-disabled.json <<'JSON'
{
  "display-name": "RR Defender for Cloud plan set to Free",
  "description": "A Defender for Cloud pricing write sets a plan (Servers, Storage, Key Vault, Containers, Databases) to the Free tier. Coverage drops silently; the secure score only moves at the next evaluation.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "DefenseEvasion"
  ],
  "techniques": [
    "T1562"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id defender-plan-disabled --scheduled "$(cat defender-plan-disabled.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`storage-public-access-enabled`,title:`Storage account or container public access enabled`,coverage:`extends-builtin`,builtinReference:`Defender for Cloud recommendation: Storage account public access should be disallowed`,what:`A storage account write allows blob public access, or a container is set to Blob or Container public access level. Anonymous read of a container is data exposure with no sign-in to trace.`,dataSources:[`AzureActivity (subscription activity log diagnostic setting)`],table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Defender`],assessmentLink:{finding:`MDC-*`,source:`Cloud/Defender`,view:`workbench`,label:`Workbench: Defender for Cloud assessments`},severity:`high`,tactic:`Exfiltration`,technique:`T1567`,techniques:[`T1567`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AzureActivity
| where TimeGenerated > now() - lookback
| where ActivityStatusValue == "Success"
| where OperationNameValue in~ ("Microsoft.Storage/storageAccounts/write", "Microsoft.Storage/storageAccounts/blobServices/containers/write")
| extend Body = parse_json(tostring(parse_json(Properties).requestbody))
| extend AllowPublic = tostring(Body.properties.allowBlobPublicAccess), ContainerAccess = tostring(Body.properties.publicAccess)
| where AllowPublic =~ "true" or ContainerAccess in~ ("Blob", "Container")
| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress, _ResourceId, AllowPublic, ContainerAccess, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`},{entityType:`AzureResource`,identifier:`ResourceId`,column:`_ResourceId`}],tuning:`Exclude the static-website storage accounts by resource id with a change record; keep everything else.`,falsePositives:`Static web content hosting. One or two named accounts.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Storage account or container public access enabled", severity High, MITRE tactic Exfiltration and technique T1567. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName); AzureResource ← _ResourceId (ResourceId).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > storage-public-access-enabled.json <<'JSON'
{
  "display-name": "RR Storage account or container public access enabled",
  "description": "A storage account write allows blob public access, or a container is set to Blob or Container public access level. Anonymous read of a container is data exposure with no sign-in to trace.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Exfiltration"
  ],
  "techniques": [
    "T1567"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    },
    {
      "entity-type": "AzureResource",
      "field-mappings": [
        {
          "identifier": "ResourceId",
          "column-name": "_ResourceId"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id storage-public-access-enabled --scheduled "$(cat storage-public-access-enabled.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`automation-runbook-created`,title:`Automation runbook created, published or started by a new caller`,coverage:`custom`,builtinReference:null,what:`A runbook is written or published, or a job is started, in an Automation account by a caller who did not touch that account in the previous 30 days. Automation accounts run with a managed identity that is often Contributor on the subscription.`,dataSources:[`AzureActivity (subscription activity log diagnostic setting)`],table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Estate/AzureAssets`],assessmentLink:{finding:`MDC-*`,source:`Cloud/Defender`,view:`workbench`,label:`Workbench: Defender for Cloud assessments`},severity:`medium`,tactic:`Execution`,technique:`T1059.001`,techniques:[`T1059.001`],queryFrequency:`PT1H`,queryPeriod:`P30D`,triggerThreshold:0,kql:`let lookback = 1h;
let history = 30d;
let ops = dynamic(["Microsoft.Automation/automationAccounts/runbooks/write", "Microsoft.Automation/automationAccounts/runbooks/publish/action", "Microsoft.Automation/automationAccounts/runbooks/draft/write", "Microsoft.Automation/automationAccounts/jobs/write"]);
let known = AzureActivity
| where TimeGenerated between ((now() - history) .. (now() - lookback))
| where OperationNameValue in~ (ops)
| extend Account = tostring(split(_ResourceId, "/runbooks/")[0])
| distinct Caller, Account;
AzureActivity
| where TimeGenerated > now() - lookback
| where OperationNameValue in~ (ops) and ActivityStatusValue == "Success"
| extend Account = tostring(split(_ResourceId, "/runbooks/")[0])
| join kind=leftanti known on Caller, Account
| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress, _ResourceId, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`},{entityType:`AzureResource`,identifier:`ResourceId`,column:`_ResourceId`}],tuning:`The 30-day baseline removes the regular operators. Keep the job-start branch if runbooks are started by a scheduler identity.`,falsePositives:`A new engineer on the automation team; a pipeline identity rotated to a new app id.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Automation runbook created, published or started by a new caller", severity Medium, MITRE tactic Execution and technique T1059.001. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName); AzureResource ← _ResourceId (ResourceId).`,`Query scheduling: run every 1h, look up data from the last 30d; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > automation-runbook-created.json <<'JSON'
{
  "display-name": "RR Automation runbook created, published or started by a new caller",
  "description": "A runbook is written or published, or a job is started, in an Automation account by a caller who did not touch that account in the previous 30 days. Automation accounts run with a managed identity that is often Contributor on the subscription.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "P30D",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Execution"
  ],
  "techniques": [
    "T1059"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    },
    {
      "entity-type": "AzureResource",
      "field-mappings": [
        {
          "identifier": "ResourceId",
          "column-name": "_ResourceId"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id automation-runbook-created --scheduled "$(cat automation-runbook-created.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`managed-identity-role-granted`,title:`Role granted to a managed identity or service principal at subscription scope`,coverage:`custom`,builtinReference:null,what:`A role assignment is written for a principal of type ServicePrincipal (managed identities included) at subscription scope. The attack-path graph draws these as edges from the workload to the subscription; this catches new edges between assessments.`,dataSources:[`AzureActivity (subscription activity log diagnostic setting)`],table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/Defender`,`Cloud/IdentityGraph`],assessmentLink:{finding:`IDPATH-*`,source:`Cloud/IdentityGraph`,view:`attack-paths`,label:`Attack paths: Azure RBAC edges`},severity:`medium`,tactic:`PrivilegeEscalation`,technique:`T1098.003`,techniques:[`T1098.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
AzureActivity
| where TimeGenerated > now() - lookback
| where OperationNameValue =~ "Microsoft.Authorization/roleAssignments/write" and ActivityStatusValue == "Success"
| extend Body = parse_json(tostring(parse_json(Properties).requestbody))
| extend PrincipalType = tostring(Body.Properties.PrincipalType), PrincipalId = tostring(Body.Properties.PrincipalId), RoleDefinitionId = tostring(split(tostring(Body.Properties.RoleDefinitionId), "/")[-1]), Scope = tostring(Body.Properties.Scope)
| where PrincipalType =~ "ServicePrincipal" and Scope matches regex @"^/subscriptions/[^/]+$"
| project TimeGenerated, Caller, CallerIpAddress, PrincipalId, RoleDefinitionId, Scope, CorrelationId`,entityMappings:[{entityType:`Account`,identifier:`FullName`,column:`Caller`},{entityType:`Account`,identifier:`AadUserId`,column:`PrincipalId`}],tuning:`Allow Reader (acdd72a7-3385-48ef-bd42-f606fba81ae7) and Monitoring Reader; keep Contributor, Owner and User Access Administrator.`,falsePositives:`Landing-zone pipelines granting a workload its intended role. The role id and the scope match the design.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Role granted to a managed identity or service principal at subscription scope", severity Medium, MITRE tactic PrivilegeEscalation and technique T1098.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Caller (FullName); Account ← PrincipalId (AadUserId).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > managed-identity-role-granted.json <<'JSON'
{
  "display-name": "RR Role granted to a managed identity or service principal at subscription scope",
  "description": "A role assignment is written for a principal of type ServicePrincipal (managed identities included) at subscription scope. The attack-path graph draws these as edges from the workload to the subscription; this catches new edges between assessments.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "FullName",
          "column-name": "Caller"
        }
      ]
    },
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "AadUserId",
          "column-name": "PrincipalId"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id managed-identity-role-granted --scheduled "$(cat managed-identity-role-granted.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`adminsdholder-acl-changed`,title:`AdminSDHolder security descriptor changed (5136)`,coverage:`custom`,builtinReference:null,what:`The nTSecurityDescriptor of CN=AdminSDHolder,CN=System changes. Every protected account inherits that descriptor within the hour, so one write here is persistence on every Tier 0 account. The collector finds the state; this fires on the change.`,dataSources:[`SecurityEvent 5136 on domain controllers (Directory Service Changes audit subcategory, SACL on CN=System)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-ACL-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: ACL findings (AdminSDHolder, DCSync, GPO)`},severity:`high`,tactic:`Persistence`,technique:`T1098`,techniques:[`T1098`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 5136
| where ObjectDN has "CN=AdminSDHolder,CN=System"
| where AttributeLDAPDisplayName == "nTSecurityDescriptor"
| extend Operation = iff(OperationType == "%%14674", "value added", "value deleted")
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName, ObjectDN, Operation, AttributeValue, CorrelationId = tostring(Correlation)`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`None. If the collector reported ONPREM-ACL findings on AdminSDHolder, the first fix lands here as a legitimate change; record it.`,falsePositives:`The remediation of an assessment finding. Once.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: AdminSDHolder security descriptor changed (5136)", severity High, MITRE tactic Persistence and technique T1098. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← SubjectUserName (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > adminsdholder-acl-changed.json <<'JSON'
{
  "display-name": "RR Tier0: AdminSDHolder security descriptor changed (5136)",
  "description": "The nTSecurityDescriptor of CN=AdminSDHolder,CN=System changes. Every protected account inherits that descriptor within the hour, so one write here is persistence on every Tier 0 account. The collector finds the state; this fires on the change.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Persistence"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id adminsdholder-acl-changed --scheduled "$(cat adminsdholder-acl-changed.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`dcsync-rights-granted`,title:`Replication (DCSync) rights granted on the domain object`,coverage:`extends-builtin`,builtinReference:`Defender for Identity: Suspected DCSync attack (replication of directory services) — fires on use, not on the grant`,what:`The domain root security descriptor gains an entry containing the Replicating Directory Changes GUIDs. The sensor alerts when replication happens; this fires when the right is granted, days before any use.`,dataSources:[`SecurityEvent 5136 on domain controllers (Directory Service Changes, SACL on the domain root)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-ACL-DCSYNC-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: principals with replication rights`},severity:`high`,tactic:`CredentialAccess`,technique:`T1003.006`,techniques:[`T1003.006`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
// DS-Replication-Get-Changes 1131f6aa-…, Get-Changes-All 1131f6ad-…, Get-Changes-In-Filtered-Set 89e95b76-…
let replGuids = dynamic(["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "89e95b76-444d-4c62-991a-0facbeda640c"]);
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 5136 and AttributeLDAPDisplayName == "nTSecurityDescriptor"
| where ObjectClass == "domainDNS"
| where OperationType == "%%14674" and AttributeValue has_any (replGuids)
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName, ObjectDN, AttributeValue`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`The new descriptor is the full SDDL; compare it with the previous 5136 (value deleted) row in the same correlation to isolate the added ACE.`,falsePositives:`Promotion of a new domain controller or installation of a directory sync product (Microsoft Entra Connect grants its MSOL_<id> connector account these rights at install time and keeps them for password hash sync; the On-Prem view lists that account as an expected holder). Both are planned.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: Replication (DCSync) rights granted on the domain object", severity High, MITRE tactic CredentialAccess and technique T1003.006. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← SubjectUserName (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > dcsync-rights-granted.json <<'JSON'
{
  "display-name": "RR Tier0: Replication (DCSync) rights granted on the domain object",
  "description": "The domain root security descriptor gains an entry containing the Replicating Directory Changes GUIDs. The sensor alerts when replication happens; this fires when the right is granted, days before any use.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "CredentialAccess"
  ],
  "techniques": [
    "T1003"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id dcsync-rights-granted --scheduled "$(cat dcsync-rights-granted.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`gpo-linked-to-dc-ou`,title:`Group Policy linked to the Domain Controllers OU`,coverage:`custom`,builtinReference:null,what:`The gPLink attribute of the Domain Controllers OU or the domain root changes. A new link runs the policy on every DC at the next refresh; that is code execution as SYSTEM on Tier 0.`,dataSources:[`SecurityEvent 5136 on domain controllers (SACL on the Domain Controllers OU and the domain root)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-ACL-GPO-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: GPO permission findings`},severity:`high`,tactic:`PrivilegeEscalation`,technique:`T1484.001`,techniques:[`T1484.001`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 5136 and AttributeLDAPDisplayName == "gPLink"
| where ObjectDN startswith "OU=Domain Controllers," or ObjectClass == "domainDNS"
| where OperationType == "%%14674"
| extend LinkedGpos = extract_all(@"\\{([0-9A-Fa-f-]{36})\\}", AttributeValue)
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName, ObjectDN, LinkedGpos, AttributeValue`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`The value is the whole link list; diff it with the deleted-value row of the same correlation to see which GUID was added.`,falsePositives:`A planned hardening baseline being linked. Confirm the GUID matches the change record.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: Group Policy linked to the Domain Controllers OU", severity High, MITRE tactic PrivilegeEscalation and technique T1484.001. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← SubjectUserName (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > gpo-linked-to-dc-ou.json <<'JSON'
{
  "display-name": "RR Tier0: Group Policy linked to the Domain Controllers OU",
  "description": "The gPLink attribute of the Domain Controllers OU or the domain root changes. A new link runs the policy on every DC at the next refresh; that is code execution as SYSTEM on Tier 0.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1484"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id gpo-linked-to-dc-ou --scheduled "$(cat gpo-linked-to-dc-ou.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`sidhistory-added`,title:`SID history added to an account (4765 / 4766)`,coverage:`custom`,builtinReference:null,what:`SID history is written to an account, or an attempt fails. Outside a domain migration there is no reason; a privileged SID in another account's history is a hidden group membership.`,dataSources:[`SecurityEvent 4765 and 4766 on domain controllers (Account Management audit)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-EVT-SIDHISTORY`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: SID history event finding`},severity:`high`,tactic:`PrivilegeEscalation`,technique:`T1134.005`,techniques:[`T1134.005`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID in (4765, 4766)
| extend Outcome = iff(EventID == 4765, "added", "attempt failed")
| project TimeGenerated, Computer, Outcome, SubjectUserName, TargetUserName, TargetDomainName, SourceSid = tostring(column_ifexists("SidHistory", "")), Activity`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`TargetUserName`},{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`During a migration, scope to accounts outside the migration OU.`,falsePositives:`Domain migration tooling. It runs from a known server under a known account during a known window.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR SID history added to an account (4765 / 4766)", severity High, MITRE tactic PrivilegeEscalation and technique T1134.005. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← TargetUserName (Name); Account ← SubjectUserName (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > sidhistory-added.json <<'JSON'
{
  "display-name": "RR SID history added to an account (4765 / 4766)",
  "description": "SID history is written to an account, or an attempt fails. Outside a domain migration there is no reason; a privileged SID in another account's history is a hidden group membership.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1134"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "TargetUserName"
        }
      ]
    },
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id sidhistory-added --scheduled "$(cat sidhistory-added.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`krbtgt-reset-outside-window`,title:`krbtgt password reset outside the planned window`,coverage:`custom`,builtinReference:null,what:`A password reset of the krbtgt account. The assessment asks for it to be rotated twice when it is old; an unplanned reset is either someone fixing that finding or someone covering a golden ticket. Both need a name.`,dataSources:[`SecurityEvent 4724 on domain controllers (User Account Management audit)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-KRBTGT-001`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: krbtgt password age finding`},severity:`high`,tactic:`CredentialAccess`,technique:`T1558.001`,techniques:[`T1558.001`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
// Keep the planned rotation windows in a watchlist KrbtgtRotationWindows with Start and End datetime columns.
let windows = _GetWatchlist("KrbtgtRotationWindows") | project Start = todatetime(Start), End = todatetime(End);
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 4724 and TargetUserName =~ "krbtgt"
| extend Planned = toscalar(windows | where Start <= now() and End >= now() | count) > 0
| where not(Planned)
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName, TargetUserName, Planned`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`If no watchlist exists, remove the Planned branch and treat every reset as a question; they are rare.`,falsePositives:`The planned double rotation after this assessment. Put the window in the watchlist first.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: krbtgt password reset outside the planned window", severity High, MITRE tactic CredentialAccess and technique T1558.001. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← SubjectUserName (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > krbtgt-reset-outside-window.json <<'JSON'
{
  "display-name": "RR Tier0: krbtgt password reset outside the planned window",
  "description": "A password reset of the krbtgt account. The assessment asks for it to be rotated twice when it is old; an unplanned reset is either someone fixing that finding or someone covering a golden ticket. Both need a name.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "CredentialAccess"
  ],
  "techniques": [
    "T1558"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id krbtgt-reset-outside-window --scheduled "$(cat krbtgt-reset-outside-window.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`dsrm-password-set`,title:`Directory Services Restore Mode password set (4794)`,coverage:`custom`,builtinReference:null,what:`The DSRM administrator password on a domain controller is set. With DsrmAdminLogonBehavior changed, that password logs on to the DC over the network outside of AD; it is a classic backdoor.`,dataSources:[`SecurityEvent 4794 on domain controllers (User Account Management audit)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-EVT-4794`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: DSRM event finding`},severity:`high`,tactic:`Persistence`,technique:`T1098`,techniques:[`T1098`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 4794
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName, Workstation = tostring(column_ifexists("Workstation", "")), Status = tostring(column_ifexists("Status", ""))`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`None. Pair with a registry rule on DCs for DsrmAdminLogonBehavior (HKLM\\System\\CurrentControlSet\\Control\\Lsa).`,falsePositives:`A DC build runbook that sets DSRM during promotion. The computer is the new DC on its build date.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Tier0: Directory Services Restore Mode password set (4794)", severity High, MITRE tactic Persistence and technique T1098. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← SubjectUserName (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: attach the tier0-change-to-teams automation rule.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > dsrm-password-set.json <<'JSON'
{
  "display-name": "RR Tier0: Directory Services Restore Mode password set (4794)",
  "description": "The DSRM administrator password on a domain controller is set. With DsrmAdminLogonBehavior changed, that password logs on to the DC over the network outside of AD; it is a classic backdoor.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "Persistence"
  ],
  "techniques": [
    "T1098"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id dsrm-password-set --scheduled "$(cat dsrm-password-set.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`security-log-cleared-dc`,title:`Security event log cleared on a domain controller (1102 / 104)`,coverage:`extends-builtin`,builtinReference:`Defender for Endpoint: Event log was cleared`,what:`The Security log is cleared on a DC. The collector reports 1102 in its 7-day event window; this version fires the hour it happens and names the account that did it.`,dataSources:[`SecurityEvent 1102 on domain controllers`,`Event 104 (System log) via the Windows event connector`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-EVT-1102`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: audit log cleared finding`},severity:`high`,tactic:`DefenseEvasion`,technique:`T1070.001`,techniques:[`T1070.001`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
union isfuzzy=true
  (SecurityEvent | where TimeGenerated > now() - lookback | where EventID == 1102 | project TimeGenerated, Computer, Account = SubjectUserName, Log = "Security"),
  (Event | where TimeGenerated > now() - lookback | where EventID == 104 and Source == "Microsoft-Windows-Eventlog" | project TimeGenerated, Computer, Account = UserName, Log = "System or Application")
| project TimeGenerated, Computer, Account, Log`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`Account`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`Scope to DCs with a watchlist of DC names if member servers are also forwarding; keep every DC hit.`,falsePositives:`A log-size change by an administrator (clears on resize in older builds). The account will be a known admin and the time a change window.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Security event log cleared on a domain controller (1102 / 104)", severity High, MITRE tactic DefenseEvasion and technique T1070.001. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Account (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > security-log-cleared-dc.json <<'JSON'
{
  "display-name": "RR Security event log cleared on a domain controller (1102 / 104)",
  "description": "The Security log is cleared on a DC. The collector reports 1102 in its 7-day event window; this version fires the hour it happens and names the account that did it.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "DefenseEvasion"
  ],
  "techniques": [
    "T1070"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "Account"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id security-log-cleared-dc --scheduled "$(cat security-log-cleared-dc.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`spn-added-to-privileged-account`,title:`Service principal name added to a privileged account`,coverage:`custom`,builtinReference:null,what:`An SPN is written on an account the collector lists as Tier 0. An SPN makes the account's password crackable offline through a service ticket; adding one to an admin is the setup for that.`,dataSources:[`SecurityEvent 5136 on domain controllers (Directory Service Changes)`,`Watchlist OnPremTier0 (export from On-prem > Tier 0 accounts)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-KERB-001`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: privileged accounts with SPNs`},severity:`high`,tactic:`CredentialAccess`,technique:`T1558.003`,techniques:[`T1558.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let tier0 = _GetWatchlist("OnPremTier0") | project SamAccountName = tolower(SamAccountName);
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 5136 and AttributeLDAPDisplayName == "servicePrincipalName" and OperationType == "%%14674"
| extend Target = tolower(extract(@"CN=([^,]+),", 1, ObjectDN))
| where Target in (tier0) or ObjectDN has "OU=Admin"
| project TimeGenerated, Computer, SubjectUserName, ObjectDN, AttributeValue`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`Export the Tier 0 list after every assessment. If no watchlist exists, the OU=Admin branch keeps the rule useful.`,falsePositives:`A service account that is also in a privileged group (the assessment already flags that as a finding to fix).`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Service principal name added to a privileged account", severity High, MITRE tactic CredentialAccess and technique T1558.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← SubjectUserName (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > spn-added-to-privileged-account.json <<'JSON'
{
  "display-name": "RR Service principal name added to a privileged account",
  "description": "An SPN is written on an account the collector lists as Tier 0. An SPN makes the account's password crackable offline through a service ticket; adding one to an admin is the setup for that.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "CredentialAccess"
  ],
  "techniques": [
    "T1558"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id spn-added-to-privileged-account --scheduled "$(cat spn-added-to-privileged-account.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`kerberos-rc4-tgs-burst`,title:`Burst of RC4 service tickets requested by one account (4769)`,coverage:`extends-builtin`,builtinReference:`Defender for Identity: Suspected Kerberoasting attack — this version works from DC event logs where the sensor is absent`,what:`One account requests service tickets with RC4 (0x17) for many distinct services in ten minutes. RC4 tickets are the ones that crack; the collector counts them per week, this names the requester within the hour.`,dataSources:[`SecurityEvent 4769 on domain controllers (Kerberos Service Ticket Operations audit)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-EVT-4769-RC4`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: RC4 ticket event finding`},severity:`high`,tactic:`CredentialAccess`,technique:`T1558.003`,techniques:[`T1558.003`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let distinctServices = 10;
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 4769 and TicketEncryptionType == "0x17" and Status == "0x0"
| where ServiceName !endswith "$" and ServiceName != "krbtgt"
| summarize Services = dcount(ServiceName), Requests = count(), ServiceList = make_set(ServiceName, 10) by TargetUserName, IpAddress, bin(TimeGenerated, 10m)
| where Services >= distinctServices
| order by Services desc`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`TargetUserName`},{entityType:`IP`,identifier:`Address`,column:`IpAddress`}],tuning:`Move accounts to AES (the ONPREM-KERB-AES finding) and the baseline drops to near zero; then lower distinctServices to 5.`,falsePositives:`Vulnerability scanners with domain credentials; monitoring that enumerates services. Known host, known account.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Burst of RC4 service tickets requested by one account (4769)", severity High, MITRE tactic CredentialAccess and technique T1558.003. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← TargetUserName (Name); IP ← IpAddress (Address).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > kerberos-rc4-tgs-burst.json <<'JSON'
{
  "display-name": "RR Burst of RC4 service tickets requested by one account (4769)",
  "description": "One account requests service tickets with RC4 (0x17) for many distinct services in ten minutes. RC4 tickets are the ones that crack; the collector counts them per week, this names the requester within the hour.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "CredentialAccess"
  ],
  "techniques": [
    "T1558"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "TargetUserName"
        }
      ]
    },
    {
      "entity-type": "IP",
      "field-mappings": [
        {
          "identifier": "Address",
          "column-name": "IpAddress"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id kerberos-rc4-tgs-burst --scheduled "$(cat kerberos-rc4-tgs-burst.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`ntlm-to-dc-spike`,title:`NTLM authentication spike against domain controllers (4776)`,coverage:`custom`,builtinReference:null,what:`One workstation validates far more NTLM credentials at the DCs than its 14-day hourly norm, or a workstation never seen before validates many distinct accounts. Pass-the-hash and relay show up here before anything else.`,dataSources:[`SecurityEvent 4776 on domain controllers (Credential Validation audit)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-DCHARDEN-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: DC hardening findings`},severity:`medium`,tactic:`LateralMovement`,technique:`T1550.002`,techniques:[`T1550.002`],queryFrequency:`PT1H`,queryPeriod:`P14D`,triggerThreshold:0,kql:`let lookback = 1h;
let baselineDays = 14d;
let events = SecurityEvent | where EventID == 4776 | project TimeGenerated, Computer, Workstation, TargetUserName, Status;
let baseline = events
| where TimeGenerated between ((now() - baselineDays) .. (now() - lookback))
| summarize Hourly = count() by Workstation, bin(TimeGenerated, 1h)
| summarize BaselineHourly = percentile(Hourly, 95) by Workstation;
events
| where TimeGenerated > now() - lookback
| summarize Auths = count(), Accounts = dcount(TargetUserName), Failures = countif(Status != "0x0"), DCs = make_set(Computer, 5) by Workstation
| join kind=leftouter baseline on Workstation
| where (isnotempty(BaselineHourly) and Auths > 5 * BaselineHourly and Auths >= 50) or (isempty(BaselineHourly) and Accounts >= 10)
| project Workstation, Auths, Accounts, Failures, BaselineHourly, DCs`,entityMappings:[{entityType:`Host`,identifier:`HostName`,column:`Workstation`}],tuning:`Exclude the Entra Connect server and application proxies by Workstation name. Once NTLM is restricted by policy, drop the 5x multiplier to 3x.`,falsePositives:`File servers and print servers that proxy many users' NTLM; a new site coming online.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR NTLM authentication spike against domain controllers (4776)", severity Medium, MITRE tactic LateralMovement and technique T1550.002. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Host ← Workstation (HostName).`,`Query scheduling: run every 1h, look up data from the last 14d; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > ntlm-to-dc-spike.json <<'JSON'
{
  "display-name": "RR NTLM authentication spike against domain controllers (4776)",
  "description": "One workstation validates far more NTLM credentials at the DCs than its 14-day hourly norm, or a workstation never seen before validates many distinct accounts. Pass-the-hash and relay show up here before anything else.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "P14D",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "LateralMovement"
  ],
  "techniques": [
    "T1550"
  ],
  "entity-mappings": [
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Workstation"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id ntlm-to-dc-spike --scheduled "$(cat ntlm-to-dc-spike.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`adcs-template-modified`,title:`AD CS certificate template modified (4899 / 4900)`,coverage:`custom`,builtinReference:null,what:`A certificate template is updated on a CA (4899) or its security settings change (4900), or the template object itself is written in the directory. The collector reports templates that already allow a requester to supply a subject; this catches a template being turned into one.`,dataSources:[`SecurityEvent 4899 and 4900 on certification authority servers (Certification Services audit)`,`SecurityEvent 5136 on pKICertificateTemplate objects`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-ADCS-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: AD CS template findings`},severity:`high`,tactic:`PrivilegeEscalation`,technique:`T1649`,techniques:[`T1649`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
union isfuzzy=true
  (SecurityEvent | where TimeGenerated > now() - lookback | where EventID in (4899, 4900) | project TimeGenerated, Computer, SubjectUserName, Detail = tostring(column_ifexists("TemplateInternalName", "")), Change = iff(EventID == 4899, "template updated", "template security updated")),
  (SecurityEvent | where TimeGenerated > now() - lookback | where EventID == 5136 and ObjectClass == "pKICertificateTemplate" | project TimeGenerated, Computer, SubjectUserName, Detail = strcat(ObjectDN, " ", AttributeLDAPDisplayName), Change = "template object written")
| project TimeGenerated, Computer, SubjectUserName, Change, Detail`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`SubjectUserName`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`Templates change a few times a year. Flag msPKI-Certificate-Name-Flag and msPKI-Enrollment-Flag changes as high, the rest medium.`,falsePositives:`PKI team maintenance. The change record names the template.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR AD CS certificate template modified (4899 / 4900)", severity High, MITRE tactic PrivilegeEscalation and technique T1649. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← SubjectUserName (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > adcs-template-modified.json <<'JSON'
{
  "display-name": "RR AD CS certificate template modified (4899 / 4900)",
  "description": "A certificate template is updated on a CA (4899) or its security settings change (4900), or the template object itself is written in the directory. The collector reports templates that already allow a requester to supply a subject; this catches a template being turned into one.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "PrivilegeEscalation"
  ],
  "techniques": [
    "T1649"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "SubjectUserName"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id adcs-template-modified --scheduled "$(cat adcs-template-modified.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`adcs-esc1-enrolment`,title:`Certificate issued with a requester-supplied subject name (ESC1 shape)`,coverage:`extends-builtin`,builtinReference:`Defender for Identity: Suspicious certificate usage over Kerberos (PKINIT) — fires at use, this fires at issuance`,what:`A certificate is issued where the request attributes carry a subject alternative name the requester supplied, on a template the collector flagged as enrollee-supplies-subject. That certificate logs on as whoever the SAN names.`,dataSources:[`SecurityEvent 4887 on certification authority servers (Certification Services audit)`],table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-ADCS-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: AD CS template findings`},severity:`high`,tactic:`CredentialAccess`,technique:`T1649`,techniques:[`T1649`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
// Paste the template names from On-prem > AD CS findings (enrollee supplies subject + client authentication).
let riskyTemplates = dynamic(["Replace-With-Template-Name"]);
SecurityEvent
| where TimeGenerated > now() - lookback
| where EventID == 4887
| extend Attributes = tostring(column_ifexists("Attributes", "")), Template = tostring(column_ifexists("CertificateTemplate", ""))
| where Attributes has "SAN:" or Attributes has "upn="
| extend SuppliedSan = extract(@"(?i)san:([^\\r\\n]+)", 1, Attributes)
| where Template in~ (riskyTemplates) or isnotempty(SuppliedSan)
| project TimeGenerated, Computer, Requester = SubjectUserName, Template, SuppliedSan, Attributes`,entityMappings:[{entityType:`Account`,identifier:`Name`,column:`Requester`},{entityType:`Host`,identifier:`HostName`,column:`Computer`}],tuning:`Fix the template (remove the enrollee-supplies-subject flag or require manager approval) and this rule becomes near silent; keep it as the guard.`,falsePositives:`Web server certificates requested with a SAN by the PKI team on a template that is not for client authentication.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Certificate issued with a requester-supplied subject name (ESC1 shape)", severity High, MITRE tactic CredentialAccess and technique T1649. Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: Account ← Requester (Name); Host ← Computer (HostName).`,`Query scheduling: run every 1h, look up data from the last 1h; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > adcs-esc1-enrolment.json <<'JSON'
{
  "display-name": "RR Certificate issued with a requester-supplied subject name (ESC1 shape)",
  "description": "A certificate is issued where the request attributes carry a subject alternative name the requester supplied, on a template the collector flagged as enrollee-supplies-subject. That certificate logs on as whoever the SAN names.",
  "enabled": true,
  "severity": "High",
  "query": "<KQL>",
  "query-frequency": "PT1H",
  "query-period": "PT1H",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [
    "CredentialAccess"
  ],
  "techniques": [
    "T1649"
  ],
  "entity-mappings": [
    {
      "entity-type": "Account",
      "field-mappings": [
        {
          "identifier": "Name",
          "column-name": "Requester"
        }
      ]
    },
    {
      "entity-type": "Host",
      "field-mappings": [
        {
          "identifier": "HostName",
          "column-name": "Computer"
        }
      ]
    }
  ],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id adcs-esc1-enrolment --scheduled "$(cat adcs-esc1-enrolment.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`tamper-protection-off`,title:`Tamper protection reported off on a managed device`,coverage:`extends-builtin`,builtinReference:`Defender for Endpoint: Tamper protection bypass attempt`,what:`A device whose secure-configuration assessment for tamper protection flips to non-compliant. The TVM findings in this product list the devices at assessment time; this version fires per device as the state changes.`,dataSources:[`DeviceTvmSecureConfigurationAssessment`,`DeviceTvmSecureConfigurationAssessmentKB`],table:`DeviceTvmSecureConfigurationAssessment`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`Cloud/XDR/Hunting`,`Cloud/Defender/TVM`],assessmentLink:{finding:`MDE-TVM-*`,source:`Cloud/Defender/TVM`,view:`workbench`,label:`Workbench: Defender vulnerability findings`},severity:`high`,tactic:`DefenseEvasion`,technique:`T1562.001`,techniques:[`T1562.001`],queryFrequency:`P1D`,queryPeriod:`P1D`,triggerThreshold:0,kql:`let lookback = 1d;
let tamperIds = DeviceTvmSecureConfigurationAssessmentKB | where ConfigurationName has "Tamper Protection" | distinct ConfigurationId;
DeviceTvmSecureConfigurationAssessment
| where Timestamp > now() - lookback
| where ConfigurationId in (tamperIds) and IsCompliant == 0 and IsApplicable == 1
| summarize arg_max(Timestamp, *) by DeviceId
| project Timestamp, DeviceId, DeviceName, OSPlatform, ConfigurationId, IsCompliant`,entityMappings:[{entityType:`Host`,identifier:`HostName`,column:`DeviceName`}],tuning:`Run daily; the assessment table refreshes roughly daily. Create a custom detection with frequency 24h.`,falsePositives:`Devices mid-onboarding; third-party antivirus in passive mode where tamper protection does not apply.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR Tamper protection reported off on a managed device", frequency every 24 hours, severity High, category DefenseEvasion, technique T1562.001.`,`Impacted entities: Host ← DeviceName.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR Tamper protection reported off on a managed device","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"24H"},"detectionAction":{"alertTemplate":{"title":"RR Tamper protection reported off on a managed device","description":"A device whose secure-configuration assessment for tamper protection flips to non-compliant. The TVM findings in this product list the devices at assessment time; this version fires per device as the state changes.","severity":"high","category":"DefenseEvasion","recommendedActions":"Run daily; the assessment table refreshes roughly daily. Create a custom detection with frequency 24h.","mitreTechniques":["T1562.001"],"impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedDeviceAsset","identifier":"deviceId"}]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`lolbin-chain-on-dc`,title:`Living-off-the-land binary chain on a domain controller`,coverage:`extends-builtin`,builtinReference:`Defender for Endpoint: Suspicious process launched by a living-off-the-land binary — this version is scoped to DCs with a lower bar`,what:`On a device Defender classifies as a domain controller, one living-off-the-land binary starts another (for example cmd starting certutil, or rundll32 starting powershell). DCs run a short list of software; this chain is almost never part of it.`,dataSources:[`DeviceProcessEvents`,`DeviceInfo`,`DeviceNetworkEvents (lsass listeners on 88/389 resolve domain controllers the inventory does not tag)`],table:`DeviceProcessEvents`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`Cloud/XDR/Hunting`,`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-DCHARDEN-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: DC hardening findings`},severity:`high`,tactic:`Execution`,technique:`T1218`,techniques:[`T1218`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let lolbins = dynamic(["certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "wscript.exe", "cscript.exe", "msiexec.exe", "cmstp.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "powershell.exe", "pwsh.exe", "wmic.exe", "forfiles.exe", "pcalua.exe"]);
let dcNames = dynamic([]); // Test this rule fills this with the on-prem collector's domain controllers
let dcs = union isfuzzy=true
    (DeviceInfo | where Timestamp > now() - 7d | where DeviceType == "DomainController" | distinct DeviceId),
    (DeviceNetworkEvents | where Timestamp > now() - 7d | where ActionType == "ListeningConnectionCreated" and InitiatingProcessFileName =~ "lsass.exe" and LocalPort in (88, 389) | distinct DeviceId),
    (DeviceInfo | where Timestamp > now() - 7d | where array_length(dcNames) > 0 | extend host = tolower(tostring(split(DeviceName, ".")[0])) | where host in (dcNames) | distinct DeviceId)
  | distinct DeviceId;
DeviceProcessEvents
| where Timestamp > now() - lookback
| where DeviceId in (dcs)
| where tolower(FileName) in (lolbins) and tolower(InitiatingProcessFileName) in (lolbins)
| where not(InitiatingProcessFileName =~ "powershell.exe" and FileName =~ "powershell.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, SHA256`,entityMappings:[{entityType:`Host`,identifier:`HostName`,column:`DeviceName`},{entityType:`Account`,identifier:`Name`,column:`AccountName`}],tuning:`Allow the backup agent and the monitoring agent by InitiatingProcessFileName with their signed path. Keep certutil and mshta unfiltered.`,falsePositives:`Patch management scripts that chain msiexec from powershell; add them by command-line pattern, not by binary.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR Living-off-the-land binary chain on a domain controller", frequency every hour, severity High, category Execution, technique T1218.`,`Impacted entities: Host ← DeviceName; Account ← AccountName.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR Living-off-the-land binary chain on a domain controller","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"1H"},"detectionAction":{"alertTemplate":{"title":"RR Living-off-the-land binary chain on a domain controller","description":"On a device Defender classifies as a domain controller, one living-off-the-land binary starts another (for example cmd starting certutil, or rundll32 starting powershell). DCs run a short list of software; this chain is almost never part of it.","severity":"high","category":"Execution","recommendedActions":"Allow the backup agent and the monitoring agent by InitiatingProcessFileName with their signed path. Keep certutil and mshta unfiltered.","mitreTechniques":["T1218"],"impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedDeviceAsset","identifier":"deviceId"},{"@odata.type":"#microsoft.graph.security.impactedUserAsset","identifier":"initiatingProcessAccountObjectId"}]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`scheduled-task-on-dc`,title:`Scheduled task created on a domain controller`,coverage:`custom`,builtinReference:null,what:`A scheduled task is registered on a domain controller. The collector counts 4698 events per week; this gives the task name, the action and the creating account within the hour.`,dataSources:[`DeviceEvents (ScheduledTaskCreated)`,`DeviceInfo`,`DeviceNetworkEvents (lsass listeners on 88/389 resolve domain controllers the inventory does not tag)`],table:`DeviceEvents`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`Cloud/XDR/Hunting`,`OnPrem/ActiveDirectory`],assessmentLink:{finding:`ONPREM-EVT-4697-4698`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: service and task creation events`},severity:`high`,tactic:`Persistence`,technique:`T1053.005`,techniques:[`T1053.005`],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let dcNames = dynamic([]); // Test this rule fills this with the on-prem collector's domain controllers
let dcs = union isfuzzy=true
    (DeviceInfo | where Timestamp > now() - 7d | where DeviceType == "DomainController" | distinct DeviceId),
    (DeviceNetworkEvents | where Timestamp > now() - 7d | where ActionType == "ListeningConnectionCreated" and InitiatingProcessFileName =~ "lsass.exe" and LocalPort in (88, 389) | distinct DeviceId),
    (DeviceInfo | where Timestamp > now() - 7d | where array_length(dcNames) > 0 | extend host = tolower(tostring(split(DeviceName, ".")[0])) | where host in (dcNames) | distinct DeviceId)
  | distinct DeviceId;
DeviceEvents
| where Timestamp > now() - lookback
| where ActionType == "ScheduledTaskCreated" and DeviceId in (dcs)
| extend TaskName = tostring(parse_json(AdditionalFields).TaskName), TaskContent = tostring(parse_json(AdditionalFields).TaskContent)
| project Timestamp, DeviceName, InitiatingProcessAccountName, TaskName, TaskContent, InitiatingProcessFileName, InitiatingProcessCommandLine`,entityMappings:[{entityType:`Host`,identifier:`HostName`,column:`DeviceName`},{entityType:`Account`,identifier:`Name`,column:`InitiatingProcessAccountName`}],tuning:`Allow tasks under \\Microsoft\\Windows\\ created by SYSTEM from a signed installer; keep every task created by an interactive account.`,falsePositives:`Agent installers that register their update task. The TaskContent names the vendor path.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR Scheduled task created on a domain controller", frequency every hour, severity High, category Persistence, technique T1053.005.`,`Impacted entities: Host ← DeviceName; Account ← InitiatingProcessAccountName.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR Scheduled task created on a domain controller","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"1H"},"detectionAction":{"alertTemplate":{"title":"RR Scheduled task created on a domain controller","description":"A scheduled task is registered on a domain controller. The collector counts 4698 events per week; this gives the task name, the action and the creating account within the hour.","severity":"high","category":"Persistence","recommendedActions":"Allow tasks under \\\\Microsoft\\\\Windows\\\\ created by SYSTEM from a signed installer; keep every task created by an interactive account.","mitreTechniques":["T1053.005"],"impactedAssets":[{"@odata.type":"#microsoft.graph.security.impactedDeviceAsset","identifier":"deviceId"},{"@odata.type":"#microsoft.graph.security.impactedUserAsset","identifier":"initiatingProcessAccountObjectId"}]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`incident-unassigned-past-sla`,title:`Incident unassigned past its triage SLA`,coverage:`custom`,builtinReference:null,what:`An open incident has no owner and is older than its severity SLA (high 3 d, medium 7 d, low 14 d). This is the SOC view's past-SLA tile as a scheduled rule, so the gap is visible even when nobody opens the view.`,dataSources:[`SecurityIncident (Sentinel) or the Graph security incidents API`],table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/XDR/SocIncidents`],assessmentLink:{finding:`SOC-STALE-*`,source:`Cloud/XDR/Incidents`,view:`soc`,label:`SOC: open past triage SLA`},severity:`medium`,tactic:`SocHygiene`,technique:`n/a`,techniques:[],queryFrequency:`PT4H`,queryPeriod:`P90D`,triggerThreshold:0,kql:`let sla = datatable(Severity:string, Days:int) ["High", 3, "Medium", 7, "Low", 14, "Informational", 14];
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status in ("New", "Active") and isempty(Owner.assignedTo)
| extend AgeDays = datetime_diff("day", now(), CreatedTime)
| join kind=leftouter sla on Severity
| where AgeDays > Days
| project IncidentNumber, Title, Severity, AgeDays, CreatedTime, IncidentUrl`,entityMappings:[],tuning:`Set the SLA table to the team's own targets. Run every 4 hours; one incident per IncidentNumber by grouping on it.`,falsePositives:`Incidents deliberately parked with a tag; filter on the tag.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Incident unassigned past its triage SLA", severity Medium, MITRE tactic none (SOC hygiene). Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: none needed for this hygiene rule.`,`Query scheduling: run every 4h, look up data from the last 90d; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > incident-unassigned-past-sla.json <<'JSON'
{
  "display-name": "RR Incident unassigned past its triage SLA",
  "description": "An open incident has no owner and is older than its severity SLA (high 3 d, medium 7 d, low 14 d). This is the SOC view's past-SLA tile as a scheduled rule, so the gap is visible even when nobody opens the view.",
  "enabled": true,
  "severity": "Medium",
  "query": "<KQL>",
  "query-frequency": "PT4H",
  "query-period": "P90D",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [],
  "techniques": [],
  "entity-mappings": [],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id incident-unassigned-past-sla --scheduled "$(cat incident-unassigned-past-sla.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}},{id:`alert-storm-per-rule`,title:`Alert storm from one rule`,coverage:`custom`,builtinReference:null,what:`One alert title produces more than its threshold in an hour. A storm hides the real alert behind it and burns analyst hours; it is the earliest signal that a rule needs tuning.`,dataSources:[`AlertInfo (Defender XDR) or SecurityAlert (Sentinel)`],table:`AlertInfo`,runsIn:`Defender advanced hunting`,schema:`advanced-hunting`,requires:[`Cloud/XDR/Hunting`],assessmentLink:{finding:`SOC-TUNE-*`,source:`Cloud/XDR/SocIncidents`,view:`soc`,label:`SOC: tuning candidates`},severity:`low`,tactic:`SocHygiene`,technique:`n/a`,techniques:[],queryFrequency:`PT1H`,queryPeriod:`PT1H`,triggerThreshold:0,kql:`let lookback = 1h;
let threshold = 25;
AlertInfo
| where Timestamp > now() - lookback
| summarize Alerts = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by Title, ServiceSource, DetectionSource, Severity
| where Alerts >= threshold
| order by Alerts desc`,entityMappings:[],tuning:`Set the threshold from the alert noise ledger workbook: the 95th percentile hourly count of the top ten titles.`,falsePositives:`A genuine incident on many devices at once (a worm, a mass phish). Which is the point: look.`,deploy:{target:`Defender XDR custom detection rule`,portalSteps:[`Defender portal > Hunting > Advanced hunting > new query; paste the KQL and run it over the last 7 days.`,`A custom detection needs Timestamp, ReportId and DeviceId (or AccountObjectId) in the output. If the query summarizes, add ReportId = any(ReportId) and DeviceId = any(DeviceId) to the summarize, or project them through; for rules on AlertInfo use AlertId as ReportId.`,`Create detection rule: name "RR Alert storm from one rule", frequency every hour, severity Low, category Suspicious activity.`,`Impacted entities: none.`,`Actions: leave every response action unticked. Device isolation and account disablement stay human decisions; this rule produces an alert only.`,`Scope: all devices, or the device group that contains the domain controllers for DC-scoped rules.`,`Submit. Open Hunting > Custom detection rules and confirm the first run completed; alerts arrive in the incident queue with detection source Custom detection.`],cli:`# Microsoft Graph security API (beta) — custom detection rule
POST https://graph.microsoft.com/beta/security/rules/detectionRules
Content-Type: application/json

{"displayName":"RR Alert storm from one rule","isEnabled":true,"queryCondition":{"queryText":"<KQL>"},"schedule":{"period":"1H"},"detectionAction":{"alertTemplate":{"title":"RR Alert storm from one rule","description":"One alert title produces more than its threshold in an hour. A storm hides the real alert behind it and burns analyst hours; it is the earliest signal that a rule needs tuning.","severity":"low","category":"SuspiciousActivity","recommendedActions":"Set the threshold from the alert noise ledger workbook: the 95th percentile hourly count of the top ten titles.","mitreTechniques":[],"impactedAssets":[]},"organizationalScope":null,"responseActions":[]}}
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.`}},{id:`benign-ratio-per-rule`,title:`Rule resolved as false positive or benign at 80 percent or more`,coverage:`custom`,builtinReference:null,what:`Over 30 days, an alert name with at least five incidents of which 80 percent closed as false positive or benign. The SOC view computes the same ratio at assessment time; this makes it a weekly rule with the KQL to inspect.`,dataSources:[`SecurityIncident and SecurityAlert (Sentinel)`],table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,schema:`sentinel`,requires:[`Cloud/XDR/SocIncidents`],assessmentLink:{finding:`SOC-TUNE-*`,source:`Cloud/XDR/SocIncidents`,view:`soc`,label:`SOC: tuning candidates`},severity:`low`,tactic:`SocHygiene`,technique:`n/a`,techniques:[],queryFrequency:`P7D`,queryPeriod:`P30D`,triggerThreshold:0,kql:`let lookback = 30d;
let minIncidents = 5;
let benignPct = 80;
SecurityIncident
| where TimeGenerated > now() - lookback
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "Closed"
| mv-expand AlertId = AlertIds
| extend AlertId = tostring(AlertId)
| join kind=inner (SecurityAlert | summarize arg_max(TimeGenerated, *) by SystemAlertId | project AlertId = SystemAlertId, AlertName) on AlertId
| summarize Incidents = dcount(IncidentNumber), Benign = dcountif(IncidentNumber, Classification in ("FalsePositive", "BenignPositive")) by AlertName
| extend BenignPct = round(100.0 * Benign / Incidents, 0)
| where Incidents >= minIncidents and BenignPct >= benignPct
| order by Incidents desc`,entityMappings:[],tuning:`Weekly frequency is enough. Lower minIncidents to 3 for small queues.`,falsePositives:`Rules kept on purpose as audit trail (for example break-glass sign-in). Tag them and exclude the tag.`,deploy:{target:`Microsoft Sentinel scheduled analytics rule`,portalSteps:[`Microsoft Sentinel > Analytics > Create > Scheduled query rule.`,`General: name "RR Rule resolved as false positive or benign at 80 percent or more", severity Low, MITRE tactic none (SOC hygiene). Keep the "RR" prefix: the Teams notification automation keys on it.`,`Set rule logic: paste the KQL. Replace every Replace-With / contoso.com placeholder and create any watchlist the query names (Watchlists > Add new, CSV with the named columns). Use "View query results" to confirm it runs against the last 7 days.`,`Entity mapping: none needed for this hygiene rule.`,`Query scheduling: run every 7d, look up data from the last 30d; alert threshold: number of results greater than 0. Start running: now.`,`Event grouping: group all events into a single alert for burst rules, one alert per event for change rules. Incident settings: create incidents, group alerts by all entities within 5 hours.`,`Automated response: none; attach the alert-storm-throttle rule only if the rule proves noisy.`,`Review + create. After one interval open Analytics > the rule > "Last run" and confirm it ran without error; then read the first week of alerts before trusting the severity.`],cli:`# Write the rule body to a file first so quotes inside the query never reach the shell.
cat > benign-ratio-per-rule.json <<'JSON'
{
  "display-name": "RR Rule resolved as false positive or benign at 80 percent or more",
  "description": "Over 30 days, an alert name with at least five incidents of which 80 percent closed as false positive or benign. The SOC view computes the same ratio at assessment time; this makes it a weekly rule with the KQL to inspect.",
  "enabled": true,
  "severity": "Low",
  "query": "<KQL>",
  "query-frequency": "P7D",
  "query-period": "P30D",
  "trigger-operator": "GreaterThan",
  "trigger-threshold": 0,
  "suppression-duration": "PT1H",
  "suppression-enabled": false,
  "tactics": [],
  "techniques": [],
  "entity-mappings": [],
  "incident-configuration": {
    "create-incident": true,
    "grouping-configuration": {
      "enabled": true,
      "reopen-closed-incident": false,
      "lookback-duration": "PT5H",
      "matching-method": "AllEntities"
    }
  }
}
JSON
az sentinel alert-rule create --resource-group <rg> --workspace-name <law> --rule-id benign-ratio-per-rule --scheduled "$(cat benign-ratio-per-rule.json)"
# <KQL> is replaced with the rule query, JSON-escaped, when you use "Copy ARM/CLI" in this view.
# ARM equivalent: resource type Microsoft.SecurityInsights/alertRules, kind Scheduled, apiVersion 2023-02-01, properties = the keys above in camelCase (displayName, query, queryFrequency, queryPeriod, triggerOperator, triggerThreshold, tactics, techniques, entityMappings, incidentConfiguration).`}}],workbooks:[{id:`triage-sla-board`,title:`Triage SLA board`,purpose:`Start the morning stand-up from the same open-incident list the SOC view shows, with age against the triage SLA and the unassigned count per severity.`,audience:`SOC shift lead; SOC analysts`,what:`Open incidents by severity with their age against the triage SLA (high 3 d, medium 7 d, low 14 d) so the morning stand-up starts from the same list this view shows.`,requires:[`Cloud/XDR/SocIncidents`],parameters:[{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`},{name:`Severity`,type:`drop down (multi-select)`,default:`High, Medium`,note:`Values: High, Medium, Low, Informational`}],tiles:[{title:`Open incidents past SLA`,table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,kql:`let sla = datatable(Severity:string, Days:int) ["High", 3, "Medium", 7, "Low", 14, "Informational", 14];
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status in ("New", "Active")
| extend AgeDays = datetime_diff("day", now(), CreatedTime)
| join kind=leftouter sla on Severity
| extend PastSla = AgeDays > Days
| summarize Open = count(), PastSla = countif(PastSla), MeanAgeDays = round(avg(AgeDays), 1) by Severity`,visualisation:`grid`,good:`Zero in the PastSla column for High; a non-zero mean age that is below the SLA for each row.`},{title:`Open age distribution`,table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,kql:`SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status in ("New", "Active")
| extend AgeDays = datetime_diff("day", now(), CreatedTime)
| extend Bucket = case(AgeDays < 1, "<1d", AgeDays < 3, "1-3d", AgeDays < 7, "3-7d", AgeDays < 30, "7-30d", ">30d")
| summarize Incidents = count() by Bucket, Severity`,visualisation:`bar chart`,good:`A bar chart that leans left: most open incidents under 1 day, nothing in the >30d bucket.`},{title:`Unassigned open incidents by severity`,visualisation:`tiles`,table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,kql:`SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status in ("New", "Active") and isempty(Owner.assignedTo)
| summarize Unassigned = count() by Severity`,good:`All four KPI tiles at zero by 10:00 each working day.`},{title:`Incidents created versus closed per day`,visualisation:`line chart`,table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,kql:`SecurityIncident
| where TimeGenerated {TimeRange}
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend Day = bin(CreatedTime, 1d)
| summarize Created = count(), Closed = countif(Status == "Closed") by Day
| order by Day asc`,good:`Two lines that track each other; a widening gap between created and closed is backlog growing.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: TimeRange (time range picker, default Last 30 days); Severity (drop down (multi-select), default High, Medium). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to triage-sla-board.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Triage SLA board" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @triage-sla-board.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`Four KPI tiles across the top (unassigned per severity), a grid of past-SLA counts beneath, then a horizontal bar chart of age buckets stacked by severity with High in red at the base, and a two-line time chart (created, closed) at the bottom.`}},{id:`alert-noise-ledger`,title:`Alert noise ledger`,purpose:`Rank alert titles by volume and benign share so the detection engineer tunes from a table, and track whether the tuning worked week on week.`,audience:`Detection engineer; SOC lead`,what:`Alert titles ranked by volume over 30 days with the share closed as false positive or benign, so tuning decisions are made from a table rather than from memory.`,requires:[`Cloud/XDR/Hunting`],parameters:[{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Alert titles by volume (30 d)`,table:`AlertInfo`,runsIn:`Defender advanced hunting`,kql:`let lookback = 30d;
AlertInfo
| where Timestamp > now() - lookback
| summarize Alerts = count(), Devices = dcount(tostring(ServiceSource)) by Title, Category, Severity, ServiceSource
| order by Alerts desc
| take 50`,visualisation:`grid`,good:`No single title above 15 percent of total alert volume.`},{title:`Benign share by title (30 d)`,table:`SecurityAlert`,runsIn:`Sentinel / Log Analytics`,kql:`let lookback = 30d;
SecurityIncident
| where TimeGenerated > now() - lookback
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| mv-expand AlertId = AlertIds
| extend AlertId = tostring(AlertId)
| join kind=inner (SecurityAlert | summarize arg_max(TimeGenerated, *) by SystemAlertId | project AlertId = SystemAlertId, AlertName) on AlertId
| summarize Incidents = dcount(IncidentNumber), Benign = dcountif(IncidentNumber, Classification in ("FalsePositive", "BenignPositive")), Open = dcountif(IncidentNumber, Status in ("New", "Active")) by AlertName
| extend BenignPct = round(100.0 * Benign / Incidents, 0)
| where Incidents >= 5
| order by BenignPct desc, Incidents desc`,visualisation:`bar chart`,good:`No bar above 80 percent for a title with five or more incidents.`},{title:`Alerts per week by service source`,visualisation:`bar chart`,table:`AlertInfo`,runsIn:`Defender advanced hunting`,kql:`AlertInfo
| where Timestamp {TimeRange}
| summarize Alerts = count() by bin(Timestamp, 7d), ServiceSource
| order by Timestamp asc`,good:`A stacked bar per week whose total is flat or falling while the number of sources stays constant.`},{title:`Top ten noisy titles, hourly 95th percentile`,visualisation:`grid`,table:`AlertInfo`,runsIn:`Defender advanced hunting`,kql:`AlertInfo
| where Timestamp {TimeRange}
| summarize Hourly = count() by Title, bin(Timestamp, 1h)
| summarize P95Hourly = percentile(Hourly, 95), MaxHourly = max(Hourly), Hours = count() by Title
| order by P95Hourly desc
| take 10`,good:`P95Hourly under 25 for every title; this is the threshold the alert-storm rule should use.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to alert-noise-ledger.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Alert noise ledger" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @alert-noise-ledger.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A grid of the fifty loudest titles on the left, a horizontal bar chart of benign percentage sorted descending on the right (bars over 80 in amber), a stacked weekly bar chart by source below, and a small grid of hourly 95th percentiles for the storm threshold.`}},{id:`coverage-by-tactic`,title:`Detection coverage by tactic`,purpose:`Show which ATT&CK tactics produced alerts and which stayed silent, and which products contributed, so the Build rules are chosen against a gap and not a guess.`,audience:`Detection engineer; security lead`,what:`Alerts over 90 days bucketed by ATT&CK tactic in kill-chain order, next to the list of tactics with zero alerts. Silence on a tactic is either a quiet environment or a missing detection; the Build recipes fill the second case.`,requires:[`Cloud/XDR/Hunting`],parameters:[{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Alerts by tactic (90 d)`,table:`AlertInfo`,runsIn:`Defender advanced hunting`,kql:`let lookback = 90d;
let tactics = datatable(Category:string, Order:int) ["Reconnaissance", 1, "ResourceDevelopment", 2, "InitialAccess", 3, "Execution", 4, "Persistence", 5, "PrivilegeEscalation", 6, "DefenseEvasion", 7, "CredentialAccess", 8, "Discovery", 9, "LateralMovement", 10, "Collection", 11, "CommandAndControl", 12, "Exfiltration", 13, "Impact", 14];
tactics
| join kind=leftouter (AlertInfo | where Timestamp > now() - lookback | summarize Alerts = count(), HighAlerts = countif(Severity == "High") by Category) on Category
| project Order, Tactic = Category, Alerts = coalesce(Alerts, 0), HighAlerts = coalesce(HighAlerts, 0)
| order by Order asc`,visualisation:`bar chart`,good:`Every tactic from Initial Access to Impact has at least one alert in 90 days; silence on Credential Access or Lateral Movement is a gap to fill from the Build catalog.`},{title:`Products contributing alerts (30 d)`,table:`AlertInfo`,runsIn:`Defender advanced hunting`,kql:`let lookback = 30d;
AlertInfo
| where Timestamp > now() - lookback
| summarize Alerts = count(), LastAlert = max(Timestamp) by ServiceSource, DetectionSource
| order by Alerts desc`,visualisation:`grid`,good:`Every licensed Defender product appears with a LastAlert inside the window.`},{title:`Custom detections versus built-in, by month`,visualisation:`bar chart`,table:`AlertInfo`,runsIn:`Defender advanced hunting`,kql:`AlertInfo
| where Timestamp {TimeRange}
| extend Kind = iff(DetectionSource in ("CustomDetection", "CustomTI"), "custom", "built-in")
| summarize Alerts = count() by bin(Timestamp, 30d), Kind
| order by Timestamp asc`,good:`Custom detections appear as a growing but minor share; zero custom alerts means the rules from this catalog are not deployed yet.`},{title:`Tactic coverage honeycomb`,visualisation:`honey comb`,table:`AlertInfo`,runsIn:`Defender advanced hunting`,kql:`let tactics = datatable(Category:string) ["Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement", "Collection", "CommandAndControl", "Exfiltration", "Impact"];
tactics
| join kind=leftouter (AlertInfo | where Timestamp {TimeRange} | summarize Alerts = count() by Category) on Category
| project Tactic = Category, Alerts = coalesce(Alerts, 0), Covered = iff(coalesce(Alerts, 0) > 0, 1, 0)`,good:`Fourteen hexagons, all coloured as covered; grey hexagons are the tactics to build detections for first.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to coverage-by-tactic.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Detection coverage by tactic" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @coverage-by-tactic.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A honeycomb of fourteen tactic hexagons (green covered, grey silent) at the top, a bar chart of alert counts in kill-chain order under it, then a grid of contributing products and a monthly stacked bar of custom versus built-in alerts.`}},{id:`privileged-activity-timeline`,title:`Privileged activity timeline`,purpose:`Put role additions, PIM activations and application credential changes on one time axis so a spike stands out, and list who made them.`,audience:`Identity team; security lead`,what:`Role additions, PIM activations and application credential changes by day for the last 30 days. The shape of the chart is the review: a flat line with one spike is a question.`,requires:[`Cloud/Entra/DirectoryRoles`],parameters:[{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Privileged operations by day (30 d)`,table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,kql:`let lookback = 30d;
AuditLogs
| where TimeGenerated > now() - lookback
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)", "Update application – Certificates and secrets management ", "Add service principal credentials", "Add app role assignment to service principal")
| summarize Operations = count() by bin(TimeGenerated, 1d), OperationName
| order by TimeGenerated asc`,visualisation:`line chart`,good:`A flat, low line with the known change windows as the only bumps.`},{title:`Top actors (30 d)`,table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,kql:`let lookback = 30d;
AuditLogs
| where TimeGenerated > now() - lookback
| where Category == "RoleManagement"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| summarize Operations = count(), Roles = dcount(tostring(TargetResources[0].displayName)) by Actor
| order by Operations desc
| take 20`,visualisation:`grid`,good:`Named humans and the PIM service; no unexplained service principal in the top five.`},{title:`Standing versus eligible Tier 0 holders (latest assessment)`,visualisation:`pie chart`,table:`IdentityGraphNode_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
IdentityGraphEdge_CL
| where Customer == "{Customer}" and RunId == latestRun
| where Kind has "role"
| extend Standing = iff(Kind startswith "eligible_role", "eligible", "standing")
| summarize Holders = dcount(SourceId) by Standing`,good:`The eligible slice dominates; the standing slice is the break-glass accounts and nothing else.`},{title:`Application credential changes by app`,visualisation:`grid`,table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,kql:`AuditLogs
| where TimeGenerated {TimeRange}
| where OperationName has "Certificates and secrets management" or OperationName == "Add service principal credentials"
| mv-expand TargetResources
| extend AppName = tostring(TargetResources.displayName), Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| summarize Changes = count(), Actors = make_set(Actor, 5), Last = max(TimeGenerated) by AppName
| order by Changes desc`,good:`A short list where every app with more than one change has a rotation pipeline as the actor.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to privileged-activity-timeline.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Privileged activity timeline" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @privileged-activity-timeline.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A multi-series line chart by operation across the top, a grid of top actors and a grid of credential changes side by side, and a pie of standing versus eligible Tier 0 holders from the latest assessment.`}},{id:`sensor-health`,title:`Sensor and onboarding health`,purpose:`Confirm every device and every domain controller is covered before trusting any detection count.`,audience:`Endpoint team; SOC lead`,what:`Devices whose Defender sensor stopped reporting, devices in inventory that were never onboarded, and whether every domain controller has an identity sensor. Coverage first; detections only count on covered hosts.`,requires:[`Cloud/XDR/Hunting`],parameters:[{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Stale and un-onboarded devices`,table:`DeviceInfo`,runsIn:`Defender advanced hunting`,kql:`let lookback = 30d;
DeviceInfo
| where Timestamp > now() - lookback
| summarize arg_max(Timestamp, *) by DeviceId
| extend State = case(OnboardingStatus != "Onboarded", "not onboarded", Timestamp < now() - 7d, "stale (7d+)", "reporting")
| summarize Devices = count() by State, DeviceType`,visualisation:`bar chart`,good:`The reporting bar is the whole chart; stale and not-onboarded bars are empty.`},{title:`Domain controllers seen by the identity sensor (7 d)`,table:`IdentityDirectoryEvents`,runsIn:`Defender advanced hunting`,kql:`let lookback = 7d;
IdentityDirectoryEvents
| where Timestamp > now() - lookback
| summarize Events = count(), LastEvent = max(Timestamp) by DestinationDeviceName
| order by LastEvent desc`,visualisation:`grid`,good:`Every DC named in the on-prem collector run appears with a LastEvent in the last day.`},{title:`Onboarded devices as a share of inventory`,visualisation:`tiles`,table:`DeviceInfo`,runsIn:`Defender advanced hunting`,kql:`DeviceInfo
| where Timestamp > now() - 30d
| summarize arg_max(Timestamp, *) by DeviceId
| summarize Devices = count(), Onboarded = countif(OnboardingStatus == "Onboarded"), Stale = countif(Timestamp < now() - 7d)
| extend OnboardedPct = round(100.0 * Onboarded / Devices, 0)`,good:`OnboardedPct at or above 95 and Stale under 2 percent of Devices.`},{title:`Sensor health state by OS platform`,visualisation:`bar chart`,table:`DeviceInfo`,runsIn:`Defender advanced hunting`,kql:`DeviceInfo
| where Timestamp > now() - 30d
| summarize arg_max(Timestamp, *) by DeviceId
| summarize Devices = count() by OSPlatform, SensorHealthState`,good:`Every platform bar is almost entirely Active; Inactive or Impaired segments are the devices to fix.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to sensor-health.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Sensor and onboarding health" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @sensor-health.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`Three KPI tiles (devices, onboarded percent, stale) above a stacked bar by platform coloured by sensor health, a grid of domain controllers seen by the identity sensor, and a bar chart of device state by device type.`}},{id:`identity-attack-path-watch`,title:`Identity attack-path watch`,purpose:`Track the number of principals with a path to Tier 0, the shortest path and the standing holders across assessments, next to the live audit events that create new paths.`,audience:`Identity team; security lead`,what:`The Attack paths view as a trend: paths to Tier 0 per assessment, the edges that create them, and the live audit events between assessments.`,requires:[`Cloud/IdentityGraph`,`Cloud/Entra/DirectoryRoles`],parameters:[{name:`Customer`,type:`text`,default:`<customer id>`,note:`The Customer column in this product's tables`},{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Paths to Tier 0 per assessment`,visualisation:`line chart`,table:`Findings_CL`,runsIn:`This product's workspace`,kql:`Findings_CL
| where Customer == "{Customer}" and TimeGenerated {TimeRange}
| where FindingId startswith "IDPATH-"
| summarize Paths = dcount(FindingId) by RunId, Run = bin(TimeGenerated, 1d)
| order by Run asc`,good:`A line that steps down after each remediation week and never steps up without a known change.`},{title:`Tier 0 holders: standing versus eligible`,visualisation:`tiles`,table:`IdentityGraphNode_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
IdentityGraphEdge_CL
| where Customer == "{Customer}" and RunId == latestRun
| where Kind has "role"
| summarize Standing = dcountif(SourceId, Kind !startswith "eligible_role"), Eligible = dcountif(SourceId, Kind startswith "eligible_role"), Total = dcount(SourceId)`,good:`Standing equals the number of break-glass accounts; everything else eligible.`},{title:`Edge types on paths to Tier 0`,visualisation:`bar chart`,table:`IdentityGraphEdge_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
IdentityGraphEdge_CL
| where Customer == "{Customer}" and RunId == latestRun
| summarize Edges = count() by Kind
| order by Edges desc`,good:`Membership and role edges dominate; ownership, credential and consent edges are the ones to cut first and should shrink each month.`},{title:`Graph of principals with a path (top 50 by shortest hops)`,visualisation:`graph`,table:`IdentityGraphEdge_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
IdentityGraphEdge_CL
| where Customer == "{Customer}" and RunId == latestRun
| project SourceId, TargetId, Kind
| take 500`,good:`Few short chains into the Tier 0 cluster; long chains with many hops are low priority, two-hop chains are the week's work.`},{title:`Live events that create paths (role adds, consents, credentials)`,visualisation:`grid`,table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,kql:`AuditLogs
| where TimeGenerated {TimeRange}
| where OperationName in ("Add member to role", "Add eligible member to role", "Add app role assignment to service principal", "Consent to application", "Add service principal credentials", "Add owner to application", "Add owner to service principal")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, Target, Result
| order by TimeGenerated desc`,good:`A short list where every row has a change record; the next assessment will show these as new edges.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: Customer (text, default <customer id>); TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to identity-attack-path-watch.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Identity attack-path watch" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @identity-attack-path-watch.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A single-line trend of paths per assessment at the top, three KPI tiles for standing, eligible and total Tier 0 holders, a horizontal bar of edge types, a force-directed graph tile of the top paths (Tier 0 nodes in red), and a live audit grid beneath.`}},{id:`onprem-ad-health`,title:`On-prem Active Directory health`,purpose:`Give the directory team one page: the collector's latest findings by family, the Tier 0 account count, the DC event signals of the last week, and the trend of findings across runs.`,audience:`Directory team; security lead`,what:`Everything the on-prem collector found, drawn so the directory team can see what changed since the last run.`,requires:[`OnPrem/ActiveDirectory`],parameters:[{name:`Customer`,type:`text`,default:`<customer id>`,note:`The Customer column in this product's tables`},{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Findings by family (latest run)`,visualisation:`bar chart`,table:`Findings_CL`,runsIn:`This product's workspace`,kql:`let latestOnPrem = toscalar(OnPremRun_CL | where Customer == "{Customer}" | where CommitState =~ "committed" | summarize arg_max(TimeGenerated, RunId) | project RunId);
Findings_CL
| where Customer == "{Customer}" and RunId == latestOnPrem and FindingId startswith "ONPREM-"
| summarize arg_max(TimeGenerated, *) by FindingId
| extend Family = tostring(split(FindingId, "-")[1])
| summarize Findings = count() by Family, Severity
| order by Findings desc`,good:`ACL, DELEG, ADCS and KRBTGT families empty; what remains is hygiene (EMPTYGROUPS, NEVERLOGON) at low severity.`},{title:`Tier 0 accounts and paths (latest run)`,visualisation:`tiles`,table:`OnPremGraphNode_CL`,runsIn:`This product's workspace`,kql:`let latestOnPrem = toscalar(OnPremRun_CL | where Customer == "{Customer}" | where CommitState =~ "committed" | summarize arg_max(TimeGenerated, RunId) | project RunId);
let paths = toscalar(OnPremAttackPath_CL | where Customer == "{Customer}" and RunId == latestOnPrem | where State !in ("verified", "retired") | summarize arg_max(TimeGenerated, *) by StablePathKey | count);
OnPremGraphNode_CL
| where Customer == "{Customer}" and RunId == latestOnPrem
| summarize arg_max(TimeGenerated, *) by NodeId
| summarize Tier0 = countif(tostring(Tier) in ("0", "Tier0", "tier0")), Principals = countif(NodeType in ("user", "computer", "group"))
| extend Paths = paths`,good:`Tier 0 under 1 percent of principals and Paths at zero.`},{title:`DC event signals, last 7 days (collector)`,visualisation:`grid`,table:`Findings_CL`,runsIn:`This product's workspace`,kql:`let latestOnPrem = toscalar(OnPremRun_CL | where Customer == "{Customer}" | where CommitState =~ "committed" | summarize arg_max(TimeGenerated, RunId) | project RunId);
Findings_CL
| where Customer == "{Customer}" and RunId == latestOnPrem
| summarize arg_max(TimeGenerated, *) by FindingId
| where FindingId startswith "ONPREM-EVT-"
| project FindingId, Title, Severity, Class, AffectedCount = toint(column_ifexists("AffectedCount", 0))
| order by Severity asc, AffectedCount desc`,good:`Zero rows for 1102, 4794, SIDHISTORY and 4769-RC4; 4672 and 4624 counts stable week to week.`},{title:`Findings per run (trend)`,visualisation:`line chart`,table:`Findings_CL`,runsIn:`This product's workspace`,kql:`Findings_CL
| where Customer == "{Customer}" and TimeGenerated {TimeRange} and FindingId startswith "ONPREM-"
| summarize Findings = dcount(FindingId), High = dcountif(FindingId, Severity in~ ("critical", "high")) by RunId, Run = bin(TimeGenerated, 1d)
| order by Run asc`,good:`Both lines fall after each remediation sprint; High reaches zero before Findings does.`},{title:`Module coverage of the latest run`,visualisation:`grid`,table:`OnPremModuleCoverage_CL`,runsIn:`This product's workspace`,kql:`let latestOnPrem = toscalar(OnPremRun_CL | where Customer == "{Customer}" | where CommitState =~ "committed" | summarize arg_max(TimeGenerated, RunId) | project RunId);
OnPremModuleCoverage_CL
| where Customer == "{Customer}" and RunId == latestOnPrem
| summarize arg_max(TimeGenerated, *) by ModuleName
| project Module = ModuleName, State = tostring(column_ifexists("State", "")), Prerequisites = tostring(column_ifexists("Prerequisites", "")), Findings = toint(column_ifexists("Findings", 0)), Entities = toint(column_ifexists("Entities", 0))
| order by State asc`,good:`Every module collected; a skipped ADEvents or ADAcl row means the run account lacks a read right and the findings above are incomplete.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: Customer (text, default <customer id>); TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to onprem-ad-health.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "On-prem Active Directory health" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @onprem-ad-health.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A stacked bar of finding families (critical red, high orange) at the top, three KPI tiles for Tier 0, principals and paths, a grid of the week's DC event signals, a two-line trend across runs, and the module coverage grid at the foot.`}},{id:`tier0-change-log`,title:`Tier 0 change log`,purpose:`One scrolling log of every change to a Tier 0 object across Entra ID, Azure and on-prem AD, so the weekly review reads one page rather than three portals.`,audience:`Security lead; identity and directory teams`,what:`Role changes, Tier 0 application changes, broad Azure role assignments and protected on-prem object writes, in one time-ordered list with counts per source.`,requires:[`Cloud/Entra/DirectoryRoles`,`OnPrem/ActiveDirectory`,`Cloud/Defender`],parameters:[{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`},{name:`Subscription`,type:`subscription picker`,default:`All`,note:`Scopes AzureActivity and Defender tiles`}],tiles:[{title:`Changes per day by plane`,visualisation:`bar chart`,table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,kql:`union isfuzzy=true
  (AuditLogs | where TimeGenerated {TimeRange} | where Category == "RoleManagement" | project TimeGenerated, Plane = "Entra ID"),
  (AzureActivity | where TimeGenerated {TimeRange} | where OperationNameValue =~ "Microsoft.Authorization/roleAssignments/write" | project TimeGenerated, Plane = "Azure"),
  (SecurityEvent | where TimeGenerated {TimeRange} | where EventID in (4728, 4732, 4756, 5136) and (TargetUserName has_any ("Domain Admins", "Enterprise Admins", "Administrators", "Schema Admins") or ObjectDN has "AdminSDHolder") | project TimeGenerated, Plane = "On-prem AD")
| summarize Changes = count() by bin(TimeGenerated, 1d), Plane
| order by TimeGenerated asc`,good:`Low single digits per day with named change windows as the only spikes.`},{title:`Entra ID role changes`,visualisation:`grid`,table:`AuditLogs`,runsIn:`Sentinel / Log Analytics`,kql:`AuditLogs
| where TimeGenerated {TimeRange} and Category == "RoleManagement"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| mv-expand TargetResources
| extend Role = tostring(parse_json(tostring(TargetResources.modifiedProperties))[1].newValue), Target = tostring(TargetResources.userPrincipalName)
| where isnotempty(Role)
| project TimeGenerated, OperationName, Actor, Role, Target, Result
| order by TimeGenerated desc`,good:`Every row is a PIM activation with a justification or a change with a ticket.`},{title:`Azure broad-scope role assignments`,visualisation:`grid`,table:`AzureActivity`,runsIn:`Sentinel / Log Analytics`,kql:`AzureActivity
| where TimeGenerated {TimeRange}
| where OperationNameValue =~ "Microsoft.Authorization/roleAssignments/write" and ActivityStatusValue == "Success"
| extend Body = parse_json(tostring(parse_json(Properties).requestbody))
| extend Scope = tostring(Body.Properties.Scope), RoleDefinitionId = tostring(split(tostring(Body.Properties.RoleDefinitionId), "/")[-1]), PrincipalId = tostring(Body.Properties.PrincipalId)
| where Scope matches regex @"^/subscriptions/[^/]+$" or Scope startswith "/providers/Microsoft.Management/"
| project TimeGenerated, Caller, Scope, RoleDefinitionId, PrincipalId
| order by TimeGenerated desc`,good:`Only the landing-zone pipeline as Caller.`},{title:`On-prem protected group and AdminSDHolder changes`,visualisation:`grid`,table:`SecurityEvent`,runsIn:`Sentinel / Log Analytics`,kql:`SecurityEvent
| where TimeGenerated {TimeRange}
| where (EventID in (4728, 4732, 4756) and TargetUserName has_any ("Domain Admins", "Enterprise Admins", "Administrators", "Schema Admins", "Account Operators", "Backup Operators")) or (EventID == 5136 and ObjectDN has "CN=AdminSDHolder")
| project TimeGenerated, Computer, EventID, SubjectUserName, Group = TargetUserName, Member = MemberName, ObjectDN
| order by TimeGenerated desc`,good:`Empty on most days.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: TimeRange (time range picker, default Last 30 days); Subscription (subscription picker, default All). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to tier0-change-log.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Tier 0 change log" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @tier0-change-log.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A stacked bar per day (Entra ID blue, Azure teal, on-prem AD purple) across the top and three grids beneath it, one per plane, each sorted newest first.`}},{id:`secure-score-trend-vs-actions`,title:`Secure Score trend versus actions`,purpose:`Show the Microsoft Secure Score and the Defender for Cloud score over time next to the number of actions closed in this product each week, so the team sees which closures moved the score and which did not.`,audience:`Security lead; executive sponsor`,what:`Score lines from the posture snapshots this product keeps, against the weekly closure count from the ledger.`,requires:[`SecureScore`,`Cloud/DefenderForCloud/SecureScore`],parameters:[{name:`Customer`,type:`text`,default:`<customer id>`,note:`The Customer column in this product's tables`},{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Composite score per assessment`,visualisation:`line chart`,table:`PostureSnapshot_CL`,runsIn:`This product's workspace`,kql:`PostureSnapshot_CL
| where Customer == "{Customer}" and TimeGenerated {TimeRange}
| summarize Score = round(avg(CompositeScore), 1) by bin(TimeGenerated, 1d)
| order by TimeGenerated asc`,good:`A line that rises in steps aligned to the closure bars below; a flat score with many closures means the closed items were not score-bearing.`},{title:`Actions closed per week`,visualisation:`bar chart`,table:`ClosureLedger_CL`,runsIn:`This product's workspace`,kql:`ClosureLedger_CL
| where Customer == "{Customer}" and TimeGenerated {TimeRange}
| where ToState == "verified"
| summarize Closed = dcount(FindingId) by bin(TimeGenerated, 7d)
| order by TimeGenerated asc`,good:`A steady bar every week; an empty week is a question for the stand-up.`},{title:`Score controls still open (latest run)`,visualisation:`grid`,table:`Findings_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
Findings_CL
| where Customer == "{Customer}" and RunId == latestRun
| summarize arg_max(TimeGenerated, *) by FindingId
| where (FindingId startswith "SCORE-" or FindingId startswith "DFC-SCORE-") and Class == "actionable"
| project FindingId, Title, Severity, Owner, Priority
| order by Priority asc`,good:`P0 and P1 rows at zero; what remains are P2 items with a named owner.`},{title:`Standing Global Administrators per assessment`,visualisation:`line chart`,table:`PostureSnapshot_CL`,runsIn:`This product's workspace`,kql:`PostureSnapshot_CL
| where Customer == "{Customer}" and TimeGenerated {TimeRange}
| summarize StandingGA = max(StandingGlobalAdmins) by bin(TimeGenerated, 1d)
| order by TimeGenerated asc`,good:`A line at the number of break-glass accounts (usually two) and nowhere else.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: Customer (text, default <customer id>); TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to secure-score-trend-vs-actions.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Secure Score trend versus actions" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @secure-score-trend-vs-actions.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`Two line charts stacked (score, standing GA) sharing the time axis with a weekly closure bar chart beneath, and a grid of open score controls at the bottom sorted by priority.`}},{id:`vulnerability-exposure-by-owner`,title:`Vulnerability exposure by owner`,purpose:`Give each device owner their own slice of the Defender vulnerability findings: exposed devices, exploitable CVEs and the oldest unpatched item, so the patch meeting is a list of names and counts.`,audience:`Endpoint and server owners; security lead`,what:`TVM findings grouped by the owner recorded in this product, with the live CVE data from advanced hunting for the detail.`,requires:[`Cloud/Defender/TVM`,`Cloud/XDR/Hunting`],parameters:[{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`},{name:`Owner`,type:`drop down from query`,default:`All`,note:`Findings_CL | distinct Owner`}],tiles:[{title:`Open vulnerability findings by owner`,visualisation:`bar chart`,table:`Findings_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
Findings_CL
| where Customer == "{Customer}" and RunId == latestRun
| summarize arg_max(TimeGenerated, *) by FindingId
| where FindingId startswith "MDE-TVM-" and Class == "actionable"
| summarize Findings = count() by Owner = coalesce(Owner, "unassigned"), Severity
| order by Findings desc`,good:`No unassigned bar; critical segments empty for every owner.`},{title:`Exploitable CVEs by device, top 25`,visualisation:`grid`,table:`DeviceTvmSoftwareVulnerabilities`,runsIn:`Defender advanced hunting`,kql:`DeviceTvmSoftwareVulnerabilities
| join kind=inner (DeviceTvmSoftwareVulnerabilitiesKB | where IsExploitAvailable == true | project CveId) on CveId
| summarize ExploitableCves = dcount(CveId), Critical = dcountif(CveId, VulnerabilitySeverityLevel == "Critical"), Software = make_set(SoftwareName, 5) by DeviceName
| order by Critical desc, ExploitableCves desc
| take 25`,good:`Critical at zero on every row and ExploitableCves in single digits.`},{title:`Exposure score trend`,visualisation:`line chart`,table:`ExposureSnapshot_CL (written by the exposure-score-daily-snapshot automation)`,runsIn:`This product's workspace`,kql:`// The device exposure score is not an advanced-hunting table; use the automation 'exposure-score-daily-snapshot' to write it to a custom table, then read it here.
ExposureSnapshot_CL
| where TimeGenerated {TimeRange}
| summarize Score = avg(ExposureScore) by bin(TimeGenerated, 1d)
| order by TimeGenerated asc`,good:`A line falling toward the low band (under 30) and staying there.`},{title:`Days since oldest critical CVE first seen, per owner`,visualisation:`grid`,table:`DeviceTvmSoftwareVulnerabilities`,runsIn:`Defender advanced hunting`,kql:`DeviceTvmSoftwareVulnerabilities
| where VulnerabilitySeverityLevel == "Critical"
| summarize Oldest = min(todatetime(column_ifexists("FirstSeenTimestamp", now()))), Devices = dcount(DeviceId), Cves = dcount(CveId) by DeviceName
| extend DaysOpen = datetime_diff("day", now(), Oldest)
| order by DaysOpen desc
| take 25`,good:`DaysOpen under 30 for every row.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: TimeRange (time range picker, default Last 30 days); Owner (drop down from query, default All). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to vulnerability-exposure-by-owner.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Vulnerability exposure by owner" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @vulnerability-exposure-by-owner.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A horizontal stacked bar of findings per owner (critical red, high orange, medium amber) at the top, a grid of the 25 most exposed devices, a line of the exposure score, and a grid of days-open per device.`}},{id:`compliance-readiness-by-standard`,title:`Compliance readiness by standard`,purpose:`Show per standard how many controls have passing evidence, how many fail and how many have no evidence at all, from this product's compliance evidence and the regulatory compliance assessments in Defender for Cloud.`,audience:`Compliance owner; security lead`,what:`Readiness, not an audit result: the share of controls with evidence per standard and the trend across assessments.`,requires:[`Cloud/RegulatoryCompliance`,`Purview/ComplianceManager`],parameters:[{name:`Customer`,type:`text`,default:`<customer id>`,note:`The Customer column in this product's tables`},{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Controls by state per standard (latest run)`,visualisation:`bar chart`,table:`ComplianceSourceEvidence_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
ComplianceSourceEvidence_CL
| where Customer == "{Customer}" and RunId == latestRun
| project-rename Framework = FrameworkId, Control = ControlId, State = EvidenceState
| summarize arg_max(TimeGenerated, *) by Framework, Control
| summarize Controls = count() by Framework, State
| order by Framework asc`,good:`The passing segment is the largest for every standard and the no-evidence segment is shrinking run over run.`},{title:`Readiness percentage per standard`,visualisation:`tiles`,table:`ComplianceSourceEvidence_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
ComplianceSourceEvidence_CL
| where Customer == "{Customer}" and RunId == latestRun
| project-rename Framework = FrameworkId, Control = ControlId, State = EvidenceState
| summarize arg_max(TimeGenerated, *) by Framework, Control
| summarize Pct = round(100.0 * countif(State =~ "pass") / count(), 0), Controls = count() by Framework`,good:`Each tile above 80 with a Controls count that matches the standard's control list.`},{title:`Readiness trend per standard`,visualisation:`line chart`,table:`ComplianceSourceEvidence_CL`,runsIn:`This product's workspace`,kql:`ComplianceSourceEvidence_CL
| where Customer == "{Customer}" and TimeGenerated {TimeRange}
| project-rename Framework = FrameworkId, Control = ControlId, State = EvidenceState
| summarize arg_max(TimeGenerated, *) by RunId, Framework, Control
| summarize Pct = round(100.0 * countif(State =~ "pass") / count(), 0) by Framework, Run = bin(TimeGenerated, 1d)
| order by Run asc`,good:`One rising line per standard; a drop is a regression to explain, usually a source that stopped reporting.`},{title:`Failing controls with their owner`,visualisation:`grid`,table:`ComplianceSourceEvidence_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
ComplianceSourceEvidence_CL
| where Customer == "{Customer}" and RunId == latestRun
| project-rename Framework = FrameworkId, Control = ControlId, State = EvidenceState
| summarize arg_max(TimeGenerated, *) by Framework, Control
| where State !~ "pass"
| project Framework, Control, State, Source, Title = tostring(column_ifexists("Title", ""))
| order by Framework asc, Control asc`,good:`Every failing row has a source that can prove the fix; rows with State no_evidence are a connector to enable, not a control to fix.`},{title:`Defender for Cloud regulatory assessments by standard`,visualisation:`grid`,table:`SecurityRegulatoryCompliance`,runsIn:`Sentinel / Log Analytics`,kql:`SecurityRegulatoryCompliance
| where TimeGenerated {TimeRange}
| summarize arg_max(TimeGenerated, *) by ComplianceStandard, ComplianceControl, AssessmentName
| summarize Passed = countif(State == "Passed"), Failed = countif(State == "Failed"), Skipped = countif(State == "Skipped") by ComplianceStandard
| extend PassPct = round(100.0 * Passed / (Passed + Failed), 0)`,good:`PassPct within a few points of the readiness tile for the same standard; a wide gap means the two sources count different controls.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: Customer (text, default <customer id>); TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to compliance-readiness-by-standard.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Compliance readiness by standard" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @compliance-readiness-by-standard.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A row of percentage KPI tiles, one per standard, a stacked horizontal bar per standard (pass green, fail red, no evidence grey), a multi-line trend, and two grids: failing controls with owner, and the Defender for Cloud regulatory view for cross-check.`}},{id:`ca-mfa-posture`,title:`Conditional Access and MFA posture`,purpose:`Show who is signing in without MFA, which applications and which Conditional Access policies let them, and how MFA registration is progressing against the user population this product collects.`,audience:`Identity team; security lead`,what:`Sign-in logs sliced by authentication requirement and CA result, with MFA registration from the assessment.`,requires:[`Cloud/Entra/DirectoryRoles`,`IdentityProtection/RiskyUsers`],parameters:[{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Sign-ins by authentication requirement`,visualisation:`pie chart`,table:`SigninLogs`,runsIn:`Sentinel / Log Analytics`,kql:`SigninLogs
| where TimeGenerated {TimeRange} and ResultType == 0
| summarize SignIns = count() by AuthenticationRequirement`,good:`The multiFactorAuthentication slice is the overwhelming majority; singleFactorAuthentication is a sliver made of named service accounts.`},{title:`Single-factor sign-ins by application, top 20`,visualisation:`bar chart`,table:`SigninLogs`,runsIn:`Sentinel / Log Analytics`,kql:`SigninLogs
| where TimeGenerated {TimeRange} and ResultType == 0 and AuthenticationRequirement == "singleFactorAuthentication"
| summarize SignIns = count(), Users = dcount(UserPrincipalName) by AppDisplayName
| order by SignIns desc
| take 20`,good:`Legacy protocols absent; the top bars are applications with a documented exclusion.`},{title:`Conditional Access outcomes per day`,visualisation:`line chart`,table:`SigninLogs`,runsIn:`Sentinel / Log Analytics`,kql:`SigninLogs
| where TimeGenerated {TimeRange}
| summarize SignIns = count() by bin(TimeGenerated, 1d), ConditionalAccessStatus
| order by TimeGenerated asc`,good:`notApplied falls toward zero as policies cover every app; failure is a thin steady line (blocked attempts), not a growing one.`},{title:`Users without a strong method registered (latest assessment)`,visualisation:`grid`,table:`Findings_CL`,runsIn:`This product's workspace`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
Findings_CL
| where Customer == "{Customer}" and RunId == latestRun
| summarize arg_max(TimeGenerated, *) by FindingId
| where FindingId startswith "ENTRA-RISK-" or Title has "MFA registration"
| project FindingId, Title, Severity, AffectedEntities, Owner`,good:`Zero rows for privileged users; a short list of standard users with a registration campaign date.`},{title:`Sign-in countries map`,visualisation:`map`,table:`SigninLogs`,runsIn:`Sentinel / Log Analytics`,kql:`SigninLogs
| where TimeGenerated {TimeRange} and ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| summarize SignIns = count(), Users = dcount(UserPrincipalName) by Country`,good:`Bubbles only on the countries with offices or known travel; a bubble elsewhere is a question.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to ca-mfa-posture.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Conditional Access and MFA posture" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @ca-mfa-posture.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`A pie of authentication requirement top left, a world map of sign-in countries top right, a horizontal bar of single-factor apps, a three-line CA outcome chart (success, failure, notApplied) and the registration grid beneath.`}},{id:`cost-of-exposure`,title:`Cost of exposure (findings times SLA)`,purpose:`Turn the open findings into one number the sponsor understands: open items weighted by severity and by days past their SLA, broken down by owner and by source, so the backlog has a price.`,audience:`Executive sponsor; security lead`,what:`An exposure index from this product's action queue: weight per severity, multiplied by days past SLA, summed per owner and per source.`,requires:[`Cloud/Defender`,`Cloud/Entra/DirectoryRoles`],parameters:[{name:`Customer`,type:`text`,default:`<customer id>`,note:`The Customer column in this product's tables`},{name:`TimeRange`,type:`time range picker`,default:`Last 30 days`,note:`Drives every tile; tiles below read it as {TimeRange}`}],tiles:[{title:`Exposure index (latest run)`,visualisation:`tiles`,table:`CurrentActionQueue_CL`,runsIn:`This product's workspace`,kql:`let weights = datatable(Severity:string, Weight:int, SlaDays:int) ["critical", 10, 3, "high", 5, 14, "medium", 2, 30, "low", 1, 90];
let latestQueue = toscalar(CurrentActionQueue_CL | where Customer == "{Customer}" | summarize arg_max(TimeGenerated, RunId) | project RunId);
CurrentActionQueue_CL
| where Customer == "{Customer}" and RunId == latestQueue
| extend Severity = tolower(Severity)
| join kind=leftouter weights on Severity
| extend DaysOpen = datetime_diff("day", now(), todatetime(coalesce(column_ifexists("FirstSeen", ""), tostring(TimeGenerated))))
| extend PastSla = max_of(0, DaysOpen - SlaDays)
| summarize Items = count(), ExposureIndex = sum(Weight * (1 + PastSla)), PastSlaItems = countif(PastSla > 0)`,good:`ExposureIndex falling every assessment and PastSlaItems at zero.`},{title:`Exposure index by owner`,visualisation:`bar chart`,table:`CurrentActionQueue_CL`,runsIn:`This product's workspace`,kql:`let weights = datatable(Severity:string, Weight:int, SlaDays:int) ["critical", 10, 3, "high", 5, 14, "medium", 2, 30, "low", 1, 90];
let latestQueue = toscalar(CurrentActionQueue_CL | where Customer == "{Customer}" | summarize arg_max(TimeGenerated, RunId) | project RunId);
CurrentActionQueue_CL
| where Customer == "{Customer}" and RunId == latestQueue
| extend Severity = tolower(Severity)
| join kind=leftouter weights on Severity
| extend DaysOpen = datetime_diff("day", now(), todatetime(coalesce(column_ifexists("FirstSeen", ""), tostring(TimeGenerated))))
| extend PastSla = max_of(0, DaysOpen - SlaDays)
| summarize ExposureIndex = sum(Weight * (1 + PastSla)) by Owner = coalesce(Owner, "unassigned")
| order by ExposureIndex desc`,good:`No unassigned bar; the longest bar is less than twice the median.`},{title:`Exposure index by source`,visualisation:`pie chart`,table:`CurrentActionQueue_CL`,runsIn:`This product's workspace`,kql:`let weights = datatable(Severity:string, Weight:int, SlaDays:int) ["critical", 10, 3, "high", 5, 14, "medium", 2, 30, "low", 1, 90];
let latestQueue = toscalar(CurrentActionQueue_CL | where Customer == "{Customer}" | summarize arg_max(TimeGenerated, RunId) | project RunId);
CurrentActionQueue_CL
| where Customer == "{Customer}" and RunId == latestQueue
| extend Severity = tolower(Severity)
| join kind=leftouter weights on Severity
| extend DaysOpen = datetime_diff("day", now(), todatetime(coalesce(column_ifexists("FirstSeen", ""), tostring(TimeGenerated))))
| extend PastSla = max_of(0, DaysOpen - SlaDays)
| summarize ExposureIndex = sum(Weight * (1 + PastSla)) by Source`,good:`A pie with no slice above half; one dominant slice is the source to put the next sprint on.`},{title:`Exposure index trend`,visualisation:`line chart`,table:`WeeklyFindingState_CL`,runsIn:`This product's workspace`,kql:`let weights = datatable(Severity:string, Weight:int) ["critical", 10, "high", 5, "medium", 2, "low", 1];
WeeklyFindingState_CL
| where Customer == "{Customer}" and TimeGenerated {TimeRange}
| where CurrentState in~ ("open", "in_progress", "regressed")
| extend Severity = tolower(Severity)
| join kind=leftouter weights on Severity
| summarize ExposureIndex = sum(Weight) by bin(TimeGenerated, 7d)
| order by TimeGenerated asc`,good:`A line that falls week over week; a step up is a regression or a new source enabled, both worth naming on the chart.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: Customer (text, default <customer id>); TimeRange (time range picker, default Last 30 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to cost-of-exposure.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "Cost of exposure (findings times SLA)" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @cost-of-exposure.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`Three large KPI tiles (index, items, past SLA) across the top, a horizontal bar per owner, a pie per source, and a weekly line of the index with annotations for sprint boundaries.`}},{id:`soc-daily-brief`,title:`SOC analyst daily brief`,purpose:`The first page an analyst opens: new high incidents since yesterday, incidents touching Tier 0 identities, devices with repeat alerts, and the three numbers the shift hands over.`,audience:`SOC analysts; shift lead`,what:`A 24-hour view of incidents enriched with this product's Tier 0 list, built to be read in two minutes at the start of a shift.`,requires:[`Cloud/XDR/SocIncidents`,`Cloud/XDR/Hunting`,`Cloud/IdentityGraph`],parameters:[{name:`Customer`,type:`text`,default:`<customer id>`,note:`The Customer column in this product's tables`},{name:`Severity`,type:`drop down (multi-select)`,default:`High, Medium`,note:`Values: High, Medium, Low, Informational`},{name:`TimeRange`,type:`time range picker`,default:`Last 7 days`,note:`Used by the hour-of-creation tile; the brief tiles are fixed at 24 hours on purpose`}],tiles:[{title:`Last 24 hours at a glance`,visualisation:`tiles`,table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,kql:`let lookback = 1d;
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| summarize NewIncidents = countif(CreatedTime > now() - lookback), NewHigh = countif(CreatedTime > now() - lookback and Severity == "High"), OpenUnassigned = countif(Status in ("New", "Active") and isempty(Owner.assignedTo)), ClosedYesterday = countif(ClosedTime > now() - lookback)`,good:`NewHigh at zero, OpenUnassigned at zero, ClosedYesterday at or above NewIncidents.`},{title:`New incidents since yesterday`,visualisation:`grid`,table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,kql:`let lookback = 1d;
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where CreatedTime > now() - lookback and Severity in ({Severity})
| project CreatedTime, IncidentNumber, Title, Severity, Status, Owner = tostring(Owner.assignedTo), IncidentUrl
| order by Severity asc, CreatedTime desc`,good:`A list short enough to read aloud; every High row with an owner.`},{title:`Incidents naming a Tier 0 identity`,visualisation:`grid`,table:`SecurityAlert`,runsIn:`Sentinel / Log Analytics together with this product's workspace (select both workspaces in the workbook)`,kql:`let latestRun = toscalar(CollectorRun_CL | where Customer == "{Customer}" | where Status in~ ("success", "partial") | summarize arg_max(TimeGenerated, RunId) | project RunId);
let tier0 = IdentityGraphNode_CL | where Customer == "{Customer}" and RunId == latestRun and Tier0 == true | project Name = tolower(Label);
SecurityAlert
| where TimeGenerated > now() - 7d
| mv-expand Entity = todynamic(Entities)
| where tostring(Entity.Type) =~ "account"
| extend Name = tolower(strcat(tostring(Entity.Name), "@", tostring(Entity.UPNSuffix)))
| where Name in (tier0) or tolower(tostring(Entity.Name)) in (tier0)
| summarize Alerts = count(), Titles = make_set(AlertName, 5), Last = max(TimeGenerated) by Name
| order by Last desc`,good:`Empty. One row is the first thing to open today.`},{title:`Devices with three or more alerts this week`,visualisation:`grid`,table:`AlertEvidence`,runsIn:`Defender advanced hunting`,kql:`let lookback = 7d;
AlertEvidence
| where Timestamp > now() - lookback and EntityType == "Machine"
| summarize Alerts = dcount(AlertId), Titles = make_set(Title, 5), Last = max(Timestamp) by DeviceName
| where Alerts >= 3
| order by Alerts desc`,good:`Nothing above five; repeat devices are either a noisy rule or a host to isolate.`},{title:`Incidents by hour of creation`,visualisation:`bar chart`,table:`SecurityIncident`,runsIn:`Sentinel / Log Analytics`,kql:`SecurityIncident
| where TimeGenerated {TimeRange}
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| summarize Incidents = count() by Hour = hourofday(CreatedTime), Severity
| order by Hour asc`,good:`A daytime hump that matches user activity; a night-time cluster of High is either an attacker's time zone or a scheduled job to tune.`}],howToCreate:{steps:[`Azure portal > Monitor > Workbooks > + New (or Microsoft Sentinel > Workbooks > Add workbook; both save to the Log Analytics workspace).`,`Add > Add parameters: Customer (text, default <customer id>); Severity (drop down (multi-select), default High, Medium); TimeRange (time range picker, default Last 7 days). Tick "Required" for the time range and let the others default to All.`,`For each tile below: Add > Add query. Pick the data source (Logs; resource type Log Analytics; the product workspace for *_CL tables, the Sentinel workspace for SecurityIncident/AuditLogs/SigninLogs/SecurityEvent; "Microsoft Defender" data source for advanced-hunting tables where your tenant exposes it, otherwise run those tiles in the Defender portal).`,`Paste the tile KQL. Replace {TimeRange} with the TimeRange parameter from the parameter picker above the editor, {Customer} with the Customer parameter, and {Severity} with the Severity parameter.`,`Visualization: choose the type named on the tile (Grid, Bar chart, Line chart, Pie chart, Tiles, Graph, Map, Honey Comb). For Tiles set the title field and the value field; for Graph set source and target columns; for Map set the country column as the location field; for bar and line charts set the x-axis to the time or category column and stack by Severity where present.`,`Size: set each tile's width to 50 percent for grids and charts, 25 percent for tiles, so the layout matches the example below. Give each tile the title shown.`,`Done editing > Save: name the workbook, choose the subscription, resource group and location of the workspace, and save as Shared so the team can open it.`,`Pin the KPI tiles to an Azure dashboard if the team uses one; share the workbook link in the SOC channel.`],importSnippet:`# Import an exported workbook definition (Edit > Advanced editor > Gallery template JSON saved to soc-daily-brief.workbook)
az monitor app-insights workbook create --resource-group <rg> --name $(uuidgen) --location <region> \\
  --display-name "SOC analyst daily brief" --category workbook --kind shared \\
  --source-id "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>" \\
  --serialized-data @soc-daily-brief.workbook
# ARM: resource type Microsoft.Insights/workbooks, apiVersion 2022-04-01, properties.serializedData = the same JSON as a string.`,example:`Four KPI tiles in a row, a grid of new incidents sorted High first, a red-bordered grid of Tier 0 hits (usually empty), a grid of repeat devices, and a 24-column bar chart of incidents by hour stacked by severity.`}}],automations:[{id:`past-sla-tickets`,title:`Timer Function that files a ticket for every incident past its triage SLA`,platform:`Azure Function (timer)`,goal:`Nothing older than its SLA sits without an owner-visible ticket. The Function reads; the only write is to the ticketing system.`,trigger:`Azure Function, timer trigger, every 4 hours (0 0 */4 * * *).`,mutates:`Creates tickets in the ticketing system. Never changes an incident.`,permissions:[`Graph application permission SecurityIncident.Read.All (already consented for this product's app; reuse the same app or create a dedicated one)`,`Ticketing API token scoped to create-only in the SOC queue`],serves:{finding:`SOC-STALE-*`,source:`Cloud/XDR/Incidents`,view:`soc`,label:`SOC: open past triage SLA`},steps:[`Create a Function App (Node or PowerShell) with a system-assigned managed identity; store the ticketing token in Key Vault and reference it from app settings.`,`On each run, call GET /v1.0/security/incidents?$filter=status eq 'active'&$select=id,displayName,severity,createdDateTime,assignedTo,incidentWebUrl and page through @odata.nextLink.`,`Compute age = now - createdDateTime and compare with the SLA table {high: 3, medium: 7, low: 14} days.`,`For each incident past SLA, look up an existing ticket by the incident id (search the ticket title for "XDR-<id>"). If none exists, create one: title "XDR-<id> <displayName> (<severity>, open <age>d)", body with the incidentWebUrl and assignee, priority mapped from severity.`,`Write one summary line per run to the Function log (incidents read, past SLA, tickets created, tickets already present).`,`Dry-run first: set CREATE_TICKETS=false and read the log for a week before enabling writes.`],guard:`Idempotent by incident id; CREATE_TICKETS flag; cap of 25 new tickets per run with an alert when the cap is hit.`,guardrails:[`Never changes an incident; the only write is the ticket.`,`CREATE_TICKETS=false until a week of dry-run logs has been read.`,`Cap of 25 new tickets per run; the 26th raises an alert instead.`,`Idempotent on the incident id: one ticket per incident, ever.`],rollback:`Disable the timer; tickets already created stay as a record.`,snippet:{language:`javascript`,code:`// Azure Functions v4, Node 20 — timer every 4 hours
const { app } = require('@azure/functions');
const SLA = { high: 3, medium: 7, low: 14, informational: 14 };
app.timer('pastSlaTickets', { schedule: '0 0 */4 * * *', handler: async (timer, ctx) => {
  const token = await getGraphToken(); // managed identity → Graph, SecurityIncident.Read.All
  let url = "GET https://graph.microsoft.com/v1.0/security/incidents?$filter=status eq 'active'&$select=id,displayName,severity,createdDateTime,assignedTo,incidentWebUrl";
  let created = 0, pastSla = 0, read = 0;
  while (url) {
    const page = await (await fetch(url, { headers: { Authorization: 'Bearer ' + token } })).json();
    for (const inc of page.value) {
      read++;
      const ageDays = (Date.now() - Date.parse(inc.createdDateTime)) / 86400000;
      if (ageDays <= (SLA[inc.severity] ?? 14)) continue;
      pastSla++;
      if (await ticketExists('XDR-' + inc.id)) continue;
      if (process.env.CREATE_TICKETS !== 'true') continue;
      if (created >= 25) { ctx.warn('ticket cap reached'); break; }
      await createTicket({ title: 'XDR-' + inc.id + ' ' + inc.displayName + ' (' + inc.severity + ', open ' + Math.round(ageDays) + 'd)', url: inc.incidentWebUrl, assignee: inc.assignedTo });
      created++;
    }
    url = page['@odata.nextLink'];
  }
  ctx.log({ read, pastSla, created });
} });`},customerBenefit:`No incident sits past its SLA without a ticket an owner can see, and the SOC view's past-SLA tile stops being news.`},{id:`assign-by-product`,title:`Logic App that assigns new incidents by product`,platform:`Logic App (Sentinel incident trigger) or Azure Function (15-minute poll)`,goal:`Every new incident has an owner within minutes, chosen by the product that raised its first alert.`,trigger:`Logic App on the Microsoft Sentinel incident-created trigger, or a Defender XDR streaming-API event; alternatively poll Graph every 15 minutes for status eq 'active' and assignedTo eq null.`,mutates:`Sets assignedTo on the incident (Graph PATCH /security/incidents/{id}). Does not change status or classification.`,permissions:[`Graph application permission SecurityIncident.ReadWrite.All on a DEDICATED app for this automation (do not widen the assessment app, which stays read-only)`,`A routing table (Logic App parameter or SharePoint list): serviceSource → on-call UPN`],serves:{finding:`SOC-INCIDENT-*`,source:`Cloud/XDR/Incidents`,view:`soc`,label:`SOC: open incidents, unassigned`},steps:[`Create the dedicated app registration with SecurityIncident.ReadWrite.All; grant admin consent; store its secret in Key Vault.`,`Create the Logic App with a managed identity; add a Key Vault reference for the secret.`,`Trigger: incident created (or the 15-minute poll). Read the incident with $expand=alerts and take serviceSource of the first alert.`,`Look up the on-call UPN for that serviceSource in the routing table; default to the SOC lead when the product is not listed.`,`PATCH the incident with {"assignedTo": "<upn>"} and add a comment "auto-assigned by product routing: <serviceSource>".`,`Send a Teams message to the assignee with the incident link.`],guard:`Only assign when assignedTo is empty; never reassign. Skip incidents tagged "no-auto-assign".`,guardrails:[`Assign only when assignedTo is empty; never reassign.`,`Skip incidents tagged no-auto-assign.`,`A dedicated app registration with SecurityIncident.ReadWrite.All; the assessment app stays read-only.`],rollback:`Disable the Logic App; analysts reassign by hand as before.`,snippet:{language:`json`,code:`{
  "actions": [
    { "name": "Get_incident", "type": "Http", "inputs": { "method": "GET", "uri": "https://graph.microsoft.com/v1.0/security/incidents/@{triggerBody()?['id']}?$expand=alerts", "authentication": { "type": "ManagedServiceIdentity", "audience": "https://graph.microsoft.com" } } },
    { "name": "Skip_if_assigned_or_tagged", "type": "If", "expression": { "or": [ { "not": { "equals": [ "@body('Get_incident')?['assignedTo']", null ] } }, { "contains": [ "@body('Get_incident')?['tags']", "no-auto-assign" ] } ] }, "actions": { "Terminate": { "type": "Terminate", "inputs": { "runStatus": "Succeeded" } } } },
    { "name": "Lookup_oncall", "type": "Compose", "inputs": "@coalesce(parameters('routing')[first(body('Get_incident')?['alerts'])?['serviceSource']], parameters('socLead'))" },
    { "name": "Patch_incident", "type": "Http", "inputs": { "method": "PATCH", "uri": "https://graph.microsoft.com/v1.0/security/incidents/@{triggerBody()?['id']}", "body": { "assignedTo": "@outputs('Lookup_oncall')" }, "authentication": { "type": "ManagedServiceIdentity", "audience": "https://graph.microsoft.com" } } },
    { "name": "Post_to_Teams", "type": "ApiConnection", "inputs": { "host": { "connection": { "name": "@parameters('$connections')['teams']['connectionId'] } }, "method": "post", "path": "/v3/beta/teams/conversation/message/poster/Flow bot/location/Chat with Flow bot", "body": { "recipient": "@outputs('Lookup_oncall')", "messageBody": "Assigned to you: @{body('Get_incident')?['displayName']} @{body('Get_incident')?['incidentWebUrl']}" } } }
  ]
}`},customerBenefit:`Every new incident has a named owner within fifteen minutes, so the unassigned count on the SOC strip reads zero.`},{id:`guarded-auto-close-test-alerts`,title:`Guarded auto-close of benign detection-test alerts`,platform:`Defender XDR alert tuning rule (preferred) or Logic App`,goal:`Detection tests on the named test devices stop consuming analyst time, without hiding a real alert that happens to share the title.`,trigger:`Logic App on incident created; or an alert-tuning rule in the Defender portal when the condition can be expressed there (preferred when it can).`,mutates:`Resolves the incident with classification falsePositive / determination securityTesting. Only within the guard.`,permissions:[`Graph application permission SecurityIncident.ReadWrite.All on a dedicated automation app`,`A watchlist of test device names and the test window calendar`],serves:{finding:`SOC-TUNE-*`,source:`Cloud/XDR/SocIncidents`,view:`soc`,label:`SOC: tuning candidates`},steps:[`First try the portal: Settings > Microsoft Defender XDR > Alert tuning > new rule scoped to the test devices and the test alert titles, action Resolve with classification. If the condition fits, stop here; no code to maintain.`,`Otherwise: read the incident with $expand=alerts; require that every alert's evidence device is in the test-device watchlist and every alert title is in the approved test-title list.`,`Require the incident createdDateTime to fall inside a scheduled test window from the calendar; outside a window, do nothing and notify the detection engineer.`,`PATCH status resolved, classification falsePositive, determination securityTesting, and add a comment naming the test run id.`,`Log every decision (closed / skipped and why) to a table so the weekly review can audit the automation.`],guard:`All three conditions (device list, title list, test window) must hold; any extra device or title leaves the incident open. Weekly review of the audit log.`,guardrails:[`All three conditions must hold: every evidence device in the test watchlist, every alert title in the approved list, creation time inside a scheduled test window.`,`Any extra device or title leaves the incident open and notifies the detection engineer.`,`Every decision is logged to a table and reviewed weekly.`,`Never closes an incident with a Tier 0 identity in its evidence, regardless of the other conditions.`],rollback:`Disable the Logic App and reopen any incident closed in the last 7 days from the audit log.`,snippet:{language:`json`,code:`{
  "comment": "Sentinel automation rule equivalent — scoped to the test devices; prefer the Defender XDR alert tuning rule when the condition fits",
  "properties": {
    "displayName": "Guarded auto-close: detection tests",
    "order": 10,
    "triggeringLogic": { "isEnabled": true, "triggersOn": "Incidents", "triggersWhen": "Created",
      "conditions": [
        { "conditionType": "Property", "conditionProperties": { "propertyName": "IncidentTitle", "operator": "Contains", "propertyValues": ["[TEST]"] } },
        { "conditionType": "Property", "conditionProperties": { "propertyName": "HostName", "operator": "Contains", "propertyValues": ["dettest-01", "dettest-02"] } },
        { "conditionType": "Property", "conditionProperties": { "propertyName": "AccountName", "operator": "DoesNotContain", "propertyValues": ["breakglass", "adm-"] } }
      ] },
    "actions": [
      { "order": 1, "actionType": "ModifyProperties", "actionConfiguration": { "status": "Closed", "classification": "BenignPositive", "classificationReason": "SuspiciousButExpected", "classificationComment": "Scheduled detection test; auto-closed by rule, audited weekly" } },
      { "order": 2, "actionType": "AddTags", "actionConfiguration": { "tags": ["auto-closed-test"] } }
    ]
  }
}`},customerBenefit:`Detection tests stop consuming analyst time while a real alert that shares a title stays open.`},{id:`identity-graph-enrichment`,title:`Identity-graph enrichment comment on new incidents`,platform:`Logic App or Azure Function (incident created)`,goal:`When an incident names a user or device, the analyst sees whether that object has a path to Tier 0 before deciding priority.`,trigger:`Logic App or Function on incident created (or 15-minute poll).`,mutates:`Adds a comment to the incident. Reads this product's collected identity graph. Nothing else changes.`,permissions:[`Log Analytics Reader on this product's workspace (reads IdentityGraphNode_CL / IdentityGraphEdge_CL)`,`Graph application permission SecurityIncident.ReadWrite.All on a dedicated automation app, used only for the comment`],serves:{finding:`IDPATH-*`,source:`Cloud/IdentityGraph`,view:`attack-paths`,label:`Attack paths: principals with a path to Tier 0`},steps:[`Read the incident with $expand=alerts and collect userEvidence UPNs and deviceEvidence names.`,`Query the workspace for the latest run: IdentityGraphNode_CL | where RunId == toscalar(IdentityGraphNode_CL | summarize arg_max(TimeGenerated, RunId) | project RunId) | where Label in (<names>) | project NodeId, Kind, Tier0.`,`For each matched node, run the same path search the Attack paths view uses (or call /api/identity-paths from this product with the customer scope) and count paths to Tier 0 and the shortest hop count.`,`Post one comment: "Identity graph: <name> — <n> paths to Tier 0, shortest <k> hops; standing roles: <list>" or "no path to Tier 0 in the latest assessment".`,`Include the assessment run id and time so the comment is dated evidence, not a live claim.`],guard:`Comment only; one comment per incident per run id.`,guardrails:[`Comment only; never changes severity, status or owner.`,`One comment per incident per assessment run id.`,`The comment states the run id and time so it reads as dated evidence.`],rollback:`Disable the automation; comments remain as dated context.`,snippet:{language:`kql`,code:`// Run against this product's workspace with the incident's UPNs in names
let names = dynamic(["user@contoso.com"]);
let latestRun = toscalar(IdentityGraphNode_CL | summarize arg_max(TimeGenerated, RunId) | project RunId);
let nodes = IdentityGraphNode_CL | where RunId == latestRun | where tolower(Label) in (names) | project NodeId, Label, Kind, Tier0;
let tier0 = IdentityGraphNode_CL | where RunId == latestRun and Tier0 == true | project TargetId = NodeId;
IdentityGraphEdge_CL
| where RunId == latestRun
| join kind=inner nodes on $left.SourceId == $right.NodeId
| join kind=inner tier0 on TargetId
| summarize DirectEdgesToTier0 = count(), EdgeKinds = make_set(Kind, 5) by Label, NodeKind = Kind1
| extend RunId = latestRun`},customerBenefit:`The analyst sees whether the user in the incident can reach Tier 0 before deciding what to open first.`},{id:`weekly-tuning-digest`,title:`Weekly tuning digest from the noise ledger`,platform:`Logic App (recurrence)`,goal:`The detection engineer gets one message a week listing the alert titles that crossed the tuning threshold, with the KQL to inspect them.`,trigger:`Logic App recurrence, Monday 08:00.`,mutates:`Sends a Teams or mail message. No tenant change.`,permissions:[`Log Analytics Reader on this product's workspace (FindingEvidence_CL rows with FindingId startswith 'xdr:tuning')`,`Teams webhook or Graph Mail.Send on a dedicated app`],serves:{finding:`SOC-TUNE-*`,source:`Cloud/XDR/SocIncidents`,view:`soc`,label:`SOC: tuning candidates`},steps:[`Query FindingEvidence_CL for the latest RunId where SourceSystem == 'Cloud/XDR/SocIncidents' and FindingId startswith 'xdr:tuning'.`,`Parse RawRef (JSON) for title, count, benignRate, topEntity and kql.`,`Compose one message with a line per suggestion and the KQL in a code block; add the link to this SOC view.`,`Send; record the run id in a variable so the same suggestions are not re-sent until the assessment changes.`],guard:`Read-only; the engineer decides what to tune.`,guardrails:[`Read-only: the engineer decides what to tune.`,`The same suggestions are not re-sent until the assessment run id changes.`],rollback:`Disable the recurrence.`,snippet:{language:`kql`,code:`let latestRun = toscalar(FindingEvidence_CL | where SourceSystem == "Cloud/XDR/SocIncidents" | summarize arg_max(TimeGenerated, RunId) | project RunId);
FindingEvidence_CL
| where SourceSystem == "Cloud/XDR/SocIncidents" and RunId == latestRun and FindingId startswith "xdr:tuning"
| extend S = parse_json(RawRef)
| project Title = tostring(S.title), Count = toint(S.count), BenignRate = todouble(S.benignRate), TopEntity = tostring(S.topEntity), Kql = tostring(S.kql)
| order by Count desc`},customerBenefit:`The detection engineer gets one Monday message with the rules to tune and the KQL to inspect them, instead of finding out from the queue.`},{id:`weekly-outbrief-mail`,title:`Weekly outbrief mail to finding owners`,platform:`Logic App (recurrence) or Azure Function (timer)`,goal:`Every owner receives one mail on Monday listing their open actions from this product with priority, SLA state and the Workbench link, so the week starts from the list rather than from a meeting.`,trigger:`Recurrence, Monday 07:30 local time.`,mutates:`Sends mail. No tenant or product change.`,permissions:[`Log Analytics Reader on this product's workspace (CurrentActionQueue_CL)`,`Graph Mail.Send on a dedicated app, restricted to the SOC mailbox with an application access policy`],serves:{finding:`all actionable`,source:`CurrentActionQueue_CL`,view:`workbench`,label:`Workbench: open actions by owner`},steps:[`Query the latest CurrentActionQueue_CL run and group rows by Owner (unassigned rows go to the security lead).`,`For each owner, compose a mail: a table of FindingId, Title, Priority, DaysOpen, past-SLA flag, plus a link to /workbench?owner=<owner>.`,`Send from the SOC mailbox through Graph; cap at one mail per owner per week.`,`Log each send (owner, item count) to a table so the next run can skip owners with no change.`,`Dry-run with SEND=false for one week and read the composed mails from the log.`],guard:`Read-only on the product; one mail per owner per week; no attachments, links only.`,guardrails:[`Never sends to external domains; the recipient must be a tenant user.`,`No finding detail beyond title and id in the mail body; the Workbench link carries the rest behind sign-in.`,`One mail per owner per week, even if the Function runs twice.`],rollback:`Disable the recurrence.`,snippet:{language:`kql`,code:`let latestQueue = toscalar(CurrentActionQueue_CL | where Customer == "<customer>" | summarize arg_max(TimeGenerated, RunId) | project RunId);
CurrentActionQueue_CL
| where Customer == "<customer>" and RunId == latestQueue
| extend Owner = coalesce(Owner, "security-lead@contoso.com")
| summarize Items = count(), P0 = countif(Priority == "P0"), P1 = countif(Priority == "P1"), Rows = make_list(pack("id", FindingId, "title", Title, "priority", Priority), 50) by Owner`},customerBenefit:`Owners act on their list without opening the product, and the security lead stops forwarding screenshots.`},{id:`critical-finding-to-ticket`,title:`Critical findings become Jira or Azure DevOps work items`,platform:`Azure Function (timer) or Logic App`,goal:`Every critical or P0 finding from the latest assessment exists as a work item in the team's tracker, linked back to the Workbench row, within an hour of the run.`,trigger:`Timer, hourly; acts only when a new committed run id appears.`,mutates:`Creates work items in Jira or Azure DevOps. Never changes a finding.`,permissions:[`Log Analytics Reader on this product's workspace`,`Jira API token or Azure DevOps PAT scoped to create work items in one project`],serves:{finding:`P0 / critical`,source:`CurrentActionQueue_CL`,view:`workbench`,label:`Workbench: P0 and critical actions`},steps:[`Read the latest committed RunId from CollectorRun_CL; compare with the last processed run id stored in a Function app setting or a small table.`,`Query CurrentActionQueue_CL for that run where Priority == "P0" or Severity =~ "critical".`,`For each finding, search the tracker for an item whose title contains the FindingId; create one only when none exists.`,`Work item fields: title "<FindingId> <Title>", description with Fix and Validate text and the link /workbench?drawer=finding:<FindingId>, priority mapped from Priority, labels source and domain.`,`Store the processed run id; log created and skipped counts.`,`The Workbench bulk action "Create tickets" does the same by hand; use this automation when the team wants it to happen without a click.`],guard:`Idempotent on FindingId; cap 50 items per run; critical and P0 only.`,guardrails:[`Never closes or edits an existing work item; closure is proven by the next assessment, not by the tracker.`,`Cap of 50 new items per run; above that, one summary item is created instead.`,`Lower severities are left to the Workbench bulk action so the tracker does not fill with P2 noise.`],rollback:`Disable the timer; work items remain.`,snippet:{language:`powershell`,code:`# Azure Functions, PowerShell 7, timer 0 0 * * * *
param($Timer)
$ws = $env:WORKSPACE_ID
$kql = @"
let latestQueue = toscalar(CurrentActionQueue_CL | summarize arg_max(TimeGenerated, RunId) | project RunId);
CurrentActionQueue_CL | where RunId == latestQueue | where Priority == "P0" or Severity =~ "critical" | project FindingId, Title, Priority, Severity, Fix, Validate, Owner
"@
$rows = (Invoke-AzOperationalInsightsQuery -WorkspaceId $ws -Query $kql).Results
$created = 0
foreach ($r in $rows) {
  if ($created -ge 50) { break }
  if (Find-WorkItem -Query "$($r.FindingId)") { continue }
  New-WorkItem -Title "$($r.FindingId) $($r.Title)" -Description "$($r.Fix)\`n\`nValidate: $($r.Validate)\`n\`nhttps://<product-host>/workbench?drawer=finding:$($r.FindingId)" -Priority $r.Priority -Tags @("rrsecure", $r.Severity)
  $created++
}
Write-Host "rows=$($rows.Count) created=$created"`},customerBenefit:`Critical work lands in the tool the engineers already use, with the evidence link, the same hour the assessment finishes.`},{id:`tier0-change-to-teams`,title:`Tier 0 change notification to a Teams channel`,platform:`Sentinel automation rule + Logic App (Teams connector)`,goal:`Every alert from the Tier 0 rules in this catalog (new Global Administrator, AdminSDHolder change, DCSync rights, Tier 0 app credential) posts to the security channel within minutes with the actor and the target.`,trigger:`Sentinel automation rule on incident created where the analytic rule name starts with "RR Tier0:".`,mutates:`Posts a Teams message and adds a tag to the incident. Nothing else.`,permissions:[`Microsoft Sentinel Responder for the Logic App managed identity (tag only)`,`Teams connector authorized by a service account that is a member of the channel`],serves:{finding:`IDPATH-*, ONPREM-ACL-*`,source:`Cloud/IdentityGraph`,view:`attack-paths`,label:`Attack paths: Tier 0 targets`},steps:[`Name the Tier 0 analytic rules with the prefix "RR Tier0:" when deploying them (the CLI snippet on each rule uses it).`,`Create a Logic App with the Sentinel incident trigger; add Teams "Post adaptive card in a chat or channel".`,`Card content: rule name, severity, the Actor and Target entities, the incident link, and the assessment link from the rule (for example On-prem > ACL findings).`,`Create a Sentinel automation rule: trigger incident created, condition analytic rule name contains "RR Tier0:", action run playbook, then add tag tier0.`,`Test with the break-glass drill: the drill sign-in must post a card.`],guard:`Notification only; the incident is not closed, reassigned or re-prioritized by the automation.`,guardrails:[`Never posts entity values beyond actor and target names; no secrets, no full SDDL strings.`,`Rate limit: if more than ten Tier 0 incidents fire in an hour, post one summary card instead of ten.`],rollback:`Disable the automation rule.`,snippet:{language:`json`,code:`{
  "properties": {
    "displayName": "Tier 0 change → Teams",
    "order": 5,
    "triggeringLogic": { "isEnabled": true, "triggersOn": "Incidents", "triggersWhen": "Created",
      "conditions": [ { "conditionType": "Property", "conditionProperties": { "propertyName": "IncidentRelatedAnalyticRuleIds", "operator": "Contains", "propertyValues": ["/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<law>/providers/Microsoft.SecurityInsights/alertRules/new-global-admin"] } } ] },
    "actions": [
      { "order": 1, "actionType": "RunPlaybook", "actionConfiguration": { "logicAppResourceId": "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Logic/workflows/rr-tier0-teams", "tenantId": "<tenant>" } },
      { "order": 2, "actionType": "AddTags", "actionConfiguration": { "tags": ["tier0"] } }
    ]
  }
}`},customerBenefit:`The people who own Tier 0 hear about a change to it in the channel they already read, not at the next assessment.`},{id:`new-ga-revert-to-pim`,title:`New standing Global Administrator: approval workflow to convert to eligible`,platform:`Logic App with Teams or mail approval`,goal:`When a standing Global Administrator assignment appears outside PIM, the identity lead approves one of two outcomes: convert the assignment to PIM-eligible, or record a justification. Nothing is removed without a human choosing it.`,trigger:`Sentinel incident from the rule new-global-admin, or a daily poll of directory role members.`,mutates:`Only after approval: removes the permanent assignment and creates an eligible one through the PIM API. Before approval: nothing.`,permissions:[`Graph RoleManagement.ReadWrite.Directory on a dedicated app, consented only after the approval step is tested`,`Teams or Office 365 Outlook connector for the approval`],serves:{finding:`IDENT-standing-global-admins`,source:`Cloud/Entra/DirectoryRoles`,view:`workbench`,label:`Workbench: standing Global Administrators`},steps:[`Trigger on the incident; read the Target UPN and the Actor from the entities.`,`Check the break-glass watchlist; if the target is break-glass, close the branch and post a note only.`,`Send an approval (Teams adaptive card or mail) to the identity lead with three options: Convert to eligible, Keep with justification, Escalate.`,`On Convert: POST /roleManagement/directory/roleEligibilityScheduleRequests (adminAssign, the GA role, the principal, duration 1 year) and then POST /roleManagement/directory/roleAssignmentScheduleRequests with action adminRemove for the permanent assignment. Order matters: eligible first.`,`On Keep: add the justification as an incident comment and tag the incident standing-ga-approved.`,`Post the outcome to the security channel and close the incident as BenignPositive with the reason.`],guard:`No write without an explicit approval; break-glass accounts are never touched; the approver cannot be the actor who made the assignment.`,guardrails:[`The approval card goes to a named person, not a group, and times out to "no action" after 24 hours.`,`The actor who created the assignment is excluded as an approver (compared by UPN).`,`Break-glass accounts from the watchlist are never converted.`,`The Logic App never holds the role itself; it uses the dedicated app, whose consent is reviewed quarterly.`],rollback:`Re-create the permanent assignment from the incident comment; disable the Logic App.`,snippet:{language:`http`,code:`POST https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleRequests
{
  "action": "adminAssign",
  "justification": "Converted from standing assignment after approval; incident <id>",
  "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10",
  "directoryScopeId": "/",
  "principalId": "<principal object id>",
  "scheduleInfo": { "startDateTime": "<now>", "expiration": { "type": "afterDuration", "duration": "P365D" } }
}

POST https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleRequests
{
  "action": "adminRemove",
  "justification": "Permanent assignment replaced by eligibility; incident <id>",
  "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10",
  "directoryScopeId": "/",
  "principalId": "<principal object id>"
}`},customerBenefit:`Standing Global Administrator count returns to the break-glass number within a day of each new assignment, with a human decision recorded each time.`},{id:`app-credential-expiry-reminder`,title:`Application credential expiry and staleness reminder`,platform:`Azure Function (timer, PowerShell)`,goal:`Owners of applications hear thirty days before a secret or certificate expires, and the security lead hears about credentials older than the rotation policy, so rotation is planned and stale secrets are removed.`,trigger:`Timer, daily 06:00.`,mutates:`Sends mail or Teams messages. Never removes a credential.`,permissions:[`Graph Application.Read.All on the assessment app (already consented) or a dedicated reader app`,`Graph Mail.Send restricted to the SOC mailbox`],serves:{finding:`ENTRA-APP-*`,source:`Cloud/Entra/AppCredentials`,view:`workbench`,label:`Workbench: application credential findings`},steps:[`GET /applications?$select=id,displayName,passwordCredentials,keyCredentials,owners and page through.`,`For each credential compute daysToExpiry and ageDays; classify: expiring (under 30 days), stale (older than 365 days), long-lived (end date more than 2 years after start).`,`Resolve owners through /applications/{id}/owners; apps without an owner go to the security lead.`,`Send one message per owner per day listing their apps and credentials with the class and the Workbench link filtered to the source Cloud/Entra/AppCredentials.`,`Write a summary row (counts per class) to a table so the trend is visible in the privileged activity workbook.`],guard:`Read and notify only. The removal is a human change with a record.`,guardrails:[`Never displays or logs the credential value or its hint.`,`Never deletes or adds credentials; the fix is a human change.`,`One message per owner per day.`],rollback:`Disable the timer.`,snippet:{language:`powershell`,code:`# Azure Functions, PowerShell 7, timer 0 0 6 * * *
param($Timer)
$apps = Invoke-GraphPaged -Uri "https://graph.microsoft.com/v1.0/applications?\`$select=id,displayName,passwordCredentials,keyCredentials"
$now = Get-Date
$rows = foreach ($a in $apps) {
  foreach ($c in @($a.passwordCredentials) + @($a.keyCredentials)) {
    $end = [datetime]$c.endDateTime; $start = [datetime]$c.startDateTime
    $class = if (($end - $now).TotalDays -lt 30) { "expiring" } elseif (($now - $start).TotalDays -gt 365) { "stale" } elseif (($end - $start).TotalDays -gt 730) { "long-lived" } else { $null }
    if ($class) { [pscustomobject]@{ App = $a.displayName; AppId = $a.id; KeyId = $c.keyId; Class = $class; Ends = $end } }
  }
}
$rows | Group-Object AppId | ForEach-Object { Send-OwnerMessage -AppId $_.Name -Rows $_.Group }
Write-Host ("expiring={0} stale={1} long-lived={2}" -f ($rows | ? Class -eq expiring).Count, ($rows | ? Class -eq stale).Count, ($rows | ? Class -eq long-lived).Count)`},customerBenefit:`Expired-secret outages and forgotten long-lived secrets both stop, and the credential findings in the next assessment shrink without a scramble.`},{id:`keyvault-secret-expiry-reminder`,title:`Key Vault secret and certificate expiry reminder`,platform:`Azure Function (timer) or Event Grid (SecretNearExpiry) + Logic App`,goal:`The vault owner hears thirty days before a secret, key or certificate expires, and the security lead hears about objects with no expiry set.`,trigger:`Event Grid events Microsoft.KeyVault.SecretNearExpiry / CertificateNearExpiry (preferred), with a daily timer sweep for objects without expiry.`,mutates:`Sends messages. Never changes a vault.`,permissions:[`Key Vault Reader (control plane) and the list permission on each vault (data plane) for the Function managed identity`,`Event Grid subscription on each vault pointing at the Function`],serves:{finding:`MDC-*`,source:`Cloud/Defender`,view:`workbench`,label:`Workbench: Defender for Cloud assessments (Key Vault)`},steps:[`Enable the Event Grid system topic on each vault and subscribe SecretNearExpiry, KeyNearExpiry and CertificateNearExpiry to the Function (the default near-expiry window is 30 days).`,`On event, resolve the vault's owner tag; message the owner with the vault, object name and expiry date.`,`Daily sweep: for each vault in scope list secrets, keys and certificates; report objects with no expiry attribute to the security lead (the Defender for Cloud recommendation lists the same vaults).`,`Write one summary row per day (vaults, objects, expiring, no expiry) to a table.`],guard:`List and notify only; no secret value is ever read (list returns attributes, not values).`,guardrails:[`Uses the list operation only; never get, never set.`,`Vaults with Defender for Key Vault alerts are skipped by the sweep until the alert is closed, to keep the audit log clean during an investigation.`],rollback:`Remove the Event Grid subscriptions; disable the timer.`,snippet:{language:`javascript`,code:`// Azure Functions v4, Node 20 — Event Grid trigger
const { app } = require('@azure/functions');
app.eventGrid('kvNearExpiry', { handler: async (event, ctx) => {
  if (!/NearExpiry$/.test(event.eventType)) return;
  const { VaultName, ObjectType, ObjectName, EXP } = event.data;
  const owner = await vaultOwnerTag(VaultName);
  await notify(owner || process.env.SECURITY_LEAD, \`\${ObjectType} \${ObjectName} in \${VaultName} expires \${new Date(EXP * 1000).toISOString().slice(0, 10)}\`);
  ctx.log({ VaultName, ObjectType, ObjectName, notified: owner || 'security-lead' });
} });`},customerBenefit:`Expiry outages stop, and the Key Vault findings in the assessment close because every object has an expiry and an owner.`},{id:`onprem-collector-stale-reminder`,title:`On-prem collector run reminder when the last run is older than 7 days`,platform:`Logic App (recurrence) or Azure Monitor scheduled query alert`,goal:`The directory team is reminded to run the on-prem collector when the latest committed run is older than seven days, so the On-prem view and the attack-path graph never go stale without someone knowing.`,trigger:`Daily 08:00 recurrence, or a scheduled query alert on OnPremRun_CL.`,mutates:`Sends a message. Never runs the collector itself.`,permissions:[`Log Analytics Reader on this product's workspace (OnPremRun_CL)`,`Teams connector or Mail.Send`],serves:{finding:`ONPREM-*`,source:`OnPrem/ActiveDirectory`,view:`onprem`,label:`On-prem: latest run and Collect & upload`},steps:[`Query OnPremRun_CL for the latest committed run per customer and compute the age in days.`,`If age is over 7 days (or no run exists), post to the directory team with the link /onprem?view=collect, the last run date and the module list of the last run.`,`Repeat daily while stale; stop as soon as a new committed run appears.`,`For the alert-rule variant: create a scheduled query alert in the product workspace with the KQL below, frequency 1 day, threshold greater than 0, action group the directory team.`],guard:`Read and notify; the collector stays a human-run, read-only script.`,guardrails:[`Never executes the collector remotely; the collector is run by an administrator on a domain-joined host.`,`Never includes finding detail in the reminder; the link is enough.`],rollback:`Disable the recurrence or the alert rule.`,snippet:{language:`kql`,code:`OnPremRun_CL
| where Customer == "<customer>" and CommitState =~ "committed"
| summarize arg_max(TimeGenerated, RunId, ModulesCollected) by Customer
| extend AgeDays = datetime_diff("day", now(), TimeGenerated)
| where AgeDays > 7
| project Customer, RunId, LastRun = TimeGenerated, AgeDays`},customerBenefit:`The on-prem picture stays current, so the attack-path graph and the Tier 0 list the SOC rules depend on are never more than a week old.`},{id:`defender-recommendation-drift-digest`,title:`Defender for Cloud recommendation drift digest`,platform:`Azure Function (timer) or Logic App`,goal:`Each week the cloud team sees which Defender for Cloud assessments went from healthy to unhealthy since last week (drift), which were fixed, and which new resources arrived unhealthy.`,trigger:`Weekly, Monday 07:00.`,mutates:`Sends a message and writes one summary row. No resource change.`,permissions:[`Security Reader on the subscriptions (Resource Graph query of securityresources)`,`Log Analytics Reader on this product's workspace for the previous assessment`],serves:{finding:`MDC-*`,source:`Cloud/Defender`,view:`workbench`,label:`Workbench: Defender for Cloud assessments`},steps:[`Query Azure Resource Graph: securityresources | where type == "microsoft.security/assessments" | project assessmentKey, resourceId, status = properties.status.code, displayName = properties.displayName.`,`Compare with the snapshot stored from the previous run (a blob or a table): classify each (assessmentKey, resourceId) as drifted (healthy → unhealthy), fixed (unhealthy → healthy), new-unhealthy, or unchanged.`,`Compose the digest: counts per class, then the top 20 drifted rows by severity with the resource owner tag.`,`Post to Teams or mail; store the new snapshot.`,`Cross-check against this product's MDC-* findings: a drifted row that is not yet a finding will appear at the next assessment.`],guard:`Read-only; the digest is information for the owner.`,guardrails:[`Never triggers Defender for Cloud "Fix" actions automatically.`,`Resource owner tags are read, not written.`],rollback:`Disable the timer.`,snippet:{language:`kql`,code:`// Azure Resource Graph (az graph query -q "...")
securityresources
| where type == "microsoft.security/assessments"
| extend status = tostring(properties.status.code), severity = tostring(properties.metadata.severity), displayName = tostring(properties.displayName), assessmentKey = tostring(name)
| extend resourceId = tolower(tostring(properties.resourceDetails.Id))
| where status in ("Healthy", "Unhealthy")
| project assessmentKey, resourceId, status, severity, displayName, subscriptionId`},customerBenefit:`Regressions in cloud posture are caught the week they happen instead of at the next assessment, and the fixed list shows the team its own progress.`},{id:`secure-score-regression-alert`,title:`Secure Score regression alert`,platform:`Azure Monitor scheduled query alert on this product's workspace, or Azure Function (timer)`,goal:`The security lead is told the day the Microsoft Secure Score or the composite score drops by more than two points against the previous assessment, with the controls that moved.`,trigger:`Scheduled query alert, daily; or a timer Function after each collector run.`,mutates:`Sends an alert. No change.`,permissions:[`Log Analytics Reader on this product's workspace (PostureSnapshot_CL, Findings_CL)`,`An action group with the security lead`],serves:{finding:`SCORE-*`,source:`SecureScore`,view:`workbench`,label:`Workbench: Secure Score controls`},steps:[`Create a scheduled query alert in the product workspace with the KQL below; frequency 1 day, period 2 days, threshold: rows greater than 0.`,`Action group: mail and Teams to the security lead.`,`In the alert description, link the Secure Score trend workbook and the Workbench filtered to source SecureScore.`,`Optional Function variant: after each run, also list the SCORE-* findings that are new in this run versus the previous one (set difference on FindingId) and attach them.`],guard:`Alert only.`,guardrails:[`Never changes a control or a Secure Score action state.`,`Suppresses for 7 days after firing so the same drop is not re-sent daily.`],rollback:`Disable the alert rule.`,snippet:{language:`kql`,code:`let runs = PostureSnapshot_CL
| where Customer == "<customer>"
| summarize Score = round(avg(CompositeScore), 1) by RunId, Time = bin(TimeGenerated, 1d)
| order by Time desc
| take 2;
let latest = toscalar(runs | top 1 by Time desc | project Score);
let previous = toscalar(runs | top 1 by Time asc | project Score);
print Latest = latest, Previous = previous, Drop = previous - latest
| where Drop > 2`},customerBenefit:`A score drop is explained the day it happens, usually a new user population or a license change, not discovered at the quarterly review.`},{id:`exposure-score-daily-snapshot`,title:`Exposure score daily snapshot to a table`,platform:`Azure Function (timer) writing through the Logs Ingestion API`,goal:`The Defender exposure score and the device secure score are stored once a day in a custom table in the customer's own workspace, so the vulnerability workbook can draw a trend that the portal does not keep.`,trigger:`Timer, daily 05:00.`,mutates:`Writes one row per day to ExposureSnapshot_CL in the customer's workspace. Nothing in Defender changes.`,permissions:[`Defender for Endpoint API Score.Read.All on a dedicated app`,`Monitoring Metrics Publisher on the data collection rule for the Function managed identity`],serves:{finding:`MDE-TVM-*`,source:`Cloud/Defender/TVM`,view:`workbench`,label:`Workbench: Defender vulnerability findings`},steps:[`Create a custom table ExposureSnapshot_CL (TimeGenerated, ExposureScore real, DeviceSecureScore real, MaxDeviceSecureScore real) with a data collection endpoint and rule in the customer's workspace.`,`Function reads GET https://api.securitycenter.microsoft.com/api/exposureScore and GET /api/configurationScore.`,`POST the row to the DCE logs ingestion URL for the DCR stream Custom-ExposureSnapshot_CL.`,`Point the vulnerability workbook's trend tile at ExposureSnapshot_CL.`,`Alert on a 10-point rise in a week with a scheduled query alert if wanted.`],guard:`One row a day; the table is the customer's own; nothing is written to this product's tables.`,guardrails:[`Writes only to the customer's own custom table, never to this product's workspace tables.`,`Fails closed: if either API call fails the day is skipped and logged, no partial row is written.`],rollback:`Disable the timer; the table keeps its history.`,snippet:{language:`javascript`,code:`// Azure Functions v4, Node 20 — timer 0 0 5 * * *
const { app } = require('@azure/functions');
app.timer('exposureSnapshot', { schedule: '0 0 5 * * *', handler: async (t, ctx) => {
  const mde = await mdeToken(); // Score.Read.All
  const [exposure, config] = await Promise.all([
    (await fetch('https://api.securitycenter.microsoft.com/api/exposureScore', { headers: { Authorization: 'Bearer ' + mde } })).json(),
    (await fetch('https://api.securitycenter.microsoft.com/api/configurationScore', { headers: { Authorization: 'Bearer ' + mde } })).json(),
  ]);
  const row = { TimeGenerated: new Date().toISOString(), ExposureScore: exposure.score, DeviceSecureScore: config.score, MaxDeviceSecureScore: config.maxScore ?? null };
  const dcr = await monitorToken(); // https://monitor.azure.com/.default
  const r = await fetch(\`\${process.env.DCE_URL}/dataCollectionRules/\${process.env.DCR_ID}/streams/Custom-ExposureSnapshot_CL?api-version=2023-01-01\`, { method: 'POST', headers: { Authorization: 'Bearer ' + dcr, 'Content-Type': 'application/json' }, body: JSON.stringify([row]) });
  if (!r.ok) throw new Error('ingest failed ' + r.status);
  ctx.log(row);
} });`},customerBenefit:`The team can show the exposure score going down over months, which the portal only shows for the recent window.`},{id:`alert-storm-throttle`,title:`Alert storm throttle: group and tag incidents from one rule`,platform:`Sentinel automation rule`,goal:`When one analytic rule creates more than its threshold of incidents in an hour, new incidents from that rule are tagged storm and assigned to the detection engineer rather than spread across the shift.`,trigger:`Sentinel automation rule on incident created, paired with the alert-storm-per-rule analytic rule.`,mutates:`Adds a tag and sets the owner on incidents from the stormed rule. Never closes.`,permissions:[`Microsoft Sentinel Responder for the automation rule`],serves:{finding:`SOC-TUNE-*`,source:`Cloud/XDR/SocIncidents`,view:`soc`,label:`SOC: tuning candidates`},steps:[`Deploy the alert-storm-per-rule analytic rule so the storm itself is an incident.`,`Create an automation rule: trigger incident created; condition analytic rule name equals the stormed rule (edit the rule name when a storm is confirmed, or keep one rule per noisy detection).`,`Actions: add tag storm, assign owner detection-engineer@, set severity Informational.`,`Set the rule to expire after 24 hours so the throttle does not outlive the storm.`,`In Sentinel, also set event grouping on the noisy rule to one incident per entity (Alert grouping) so the storm collapses at the source.`],guard:`Tag and assign only; expires in 24 hours; never closes an incident.`,guardrails:[`Never closes incidents; a storm can contain the real one.`,`Expiry is mandatory (24 hours) so a throttle is never forgotten.`,`Severity is lowered to Informational only for incidents created during the storm window.`],rollback:`Delete the automation rule; remove the storm tag with the bulk action.`,snippet:{language:`json`,code:`{
  "properties": {
    "displayName": "Storm throttle: <rule name>",
    "order": 1,
    "triggeringLogic": { "isEnabled": true, "expirationTimeUtc": "<now + 24h>", "triggersOn": "Incidents", "triggersWhen": "Created",
      "conditions": [ { "conditionType": "Property", "conditionProperties": { "propertyName": "IncidentRelatedAnalyticRuleIds", "operator": "Contains", "propertyValues": ["<analytic rule resource id>"] } } ] },
    "actions": [
      { "order": 1, "actionType": "AddTags", "actionConfiguration": { "tags": ["storm"] } },
      { "order": 2, "actionType": "ModifyProperties", "actionConfiguration": { "owner": { "objectId": "<detection engineer object id>", "assignedTo": "detection-engineer@contoso.com", "ownerType": "User" }, "severity": "Informational" } }
    ]
  }
}`},customerBenefit:`A noisy rule stops flooding the whole shift, and the person who can fix the rule owns every incident it made.`}],nextAssessment:[`Open incidents past their triage SLA: count now versus count at the next assessment, by severity.`,`Alert titles over the tuning threshold (5 or more incidents in 30 days with 80 percent or more resolved benign): count now versus next assessment.`,`Defender products contributing at least one alert in the window: list now versus next assessment, against the products licensed.`],coverageLegend:{custom:`Custom: no equivalent built-in Sentinel or Defender XDR rule; this detection exists only if you build it.`,"extends-builtin":`Extends built-in: a built-in alert covers the behavior; this rule adds tuning, scope or context from the assessment.`},visualisationTypes:[`grid`,`bar chart`,`line chart`,`pie chart`,`tiles`,`graph`,`map`,`honey comb`]},t=[`Reconnaissance`,`ResourceDevelopment`,`InitialAccess`,`Execution`,`Persistence`,`PrivilegeEscalation`,`DefenseEvasion`,`CredentialAccess`,`Discovery`,`LateralMovement`,`Collection`,`CommandAndControl`,`Exfiltration`,`Impact`,`SocHygiene`],n=`SocHygiene`,r={custom:`Custom`,"extends-builtin":`Extends built-in`},i=(n=e.rules)=>{let r=new Map;for(let e of t)r.set(e,[]);for(let e of n)r.has(e.tactic)||r.set(e.tactic,[]),r.get(e.tactic).push(e);return[...r.entries()].filter(([,e])=>e.length)},a=e=>/^T\d{4}(\.\d{3})?$/.test(String(e||``)),o=e=>`https://attack.mitre.org/techniques/${String(e||``).replace(`.`,`/`)}/`,s=e=>e.deploy.cli.replace(`"<KQL>"`,JSON.stringify(e.kql)).replace(`<KQL>`,e.kql),c=new Set([`SecureScore`,`DataGap`,`Cost`]),l=e=>e.includes(`/`)||c.has(e);function u(e,t){return t||!/^Sentinel \/ Log Analytics\b/.test(String(e||``))?e:`Written for Microsoft Sentinel, which this tenant does not have; deploy it as a Defender XDR custom detection`}function d(e){switch(e.view){case`workbench`:return l(e.source)?`/workbench?source=${encodeURIComponent(e.source)}`:`/workbench`;case`onprem`:return`/onprem`;case`attack-paths`:return`/attack-paths?view=identity`;default:return`/soc`}}var f=e=>[e.title,e.what,e.purpose,e.goal,e.technique,e.tactic,e.table,e.platform,e.assessmentLink?.finding,e.assessmentLink?.source,e.serves?.finding,e.serves?.source].filter(Boolean).join(` `).toLowerCase();export{o as a,f as c,d as i,i as l,n,s as o,e as r,a as s,r as t,u};