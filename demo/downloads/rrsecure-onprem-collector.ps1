# RoadRunner Secure customer-owned Active Directory collector
# Version 3.8.0 | Windows PowerShell 5.1+ | read-only against Active Directory
#
# This script writes one local JSON file. It never changes directory objects, installs software,
# creates scheduled tasks, opens inbound ports, or uploads data. The customer chooses whether to
# upload the resulting file to their own RoadRunner Secure application.
#
# An in-depth on-prem assessment: LDAP/ACL review of every Tier-0 object (ADAcl), protocol and
# account hardening on each domain controller (ADHardening), certificate-service abuse indicators (ADCS),
# directory health from dcdiag/repadmin/DFSR/time/DNS/backup (ADHealth), a seven-day review of the security
# and system event logs plus the audit policy (ADEvents), and account/computer hygiene (ADHygiene). Every
# check that passes is recorded as a positive so the application can show what is right, not only what is
# wrong. Modules are selectable (-Modules) and each one is isolated: a failure becomes a module error.
# v3.4.3  -  fixes the run-stopping 'Cannot convert value "ADAttackPath" to type System.Int32' error in 3.4.x: the
# results dictionary shared its name with the -Modules parameter (see $moduleResults below). No check changed.
# v3.5.0  -  hardening and best-practice review widened against the Microsoft AD security best practices, the enterprise
# access model, the CIS Windows Server benchmark (domain controller items), the ASD/NSA/CISA 'Detecting and mitigating
# Active Directory compromises' guidance and the NSA/CISA top-ten misconfigurations. New read-only checks: authentication
# policy silos, inactive / stale-password / mailbox-bearing Tier-0 accounts, Schema Admins membership, non-user Tier-0
# members, lockout and password-age policy, passwords left in account descriptions, stale machine-account passwords,
# gMSA adoption, selective authentication on trusts, ESC5 (PKI container ACLs), Group Policy Preferences cpassword in
# SYSVOL, SYSVOL/NETLOGON share permissions, sensitive user rights in the domain controller policies, Kerberos ticket
# policy, DNS zone transfer and dynamic-update settings, DnsUpdateProxy and authorised DHCP servers, DCShadow-style
# replication SPNs, constrained delegation to domain controllers, AdminSDHolder inheritance on Tier-0 accounts, and
# fifteen more domain controller registry settings (NoLMHash, hardened UNC paths, Netlogon sealing, KDC PAC and
# certificate-binding enforcement, DSRM network logon, LSA packages, application control, script-block logging).
# Every finding now carries references[] (named learn.microsoft.com / CIS / CISA / ATT&CK links).
# v3.5.1  -  LAPS semantics: when no LAPS schema attribute exists only ONPREM-LAPS-SCHEMA-001 is raised (the 0% coverage
# finding was redundant and read as a contradiction); when the schema exists (Windows Server 2025 forests carry the
# msLAPS attributes natively) but no computer exposes an expiration attribute, ONPREM-LAPS-001 says LAPS is not deployed;
# ONPREM-POS-LAPS-DEPLOYED is recorded at 95% coverage or better. Every finding now carries rollback (how to put the
# observed value back, or the honest sentence when a change cannot be undone) and adversary_play (the technique, what
# the attacker does with it and the event ids to watch). Explicit text per check wins; otherwise the family catalogue
# below fills both from the finding id, the Observed text and the evidence. No check was added or removed.
# The Entra Connect connector account (MSOL_<id>, or the account named with -SyncAccount) is expected to hold
# replication rights on the domain root: password hash sync does not work without them. It is now reported as
# ONPREM-ACL-DCSYNC-SYNC-<account> (high, "expected") with Tier 0 protection steps instead of a critical "remove the
# rights" finding; a connector account whose sync server no longer exists or has not signed in within -InactiveDays
# stays critical, because that account is the stale one to remove. The Tier-0 ACL findings (ONPREM-ACL-001) now carry
# the target's distinguished name in their evidence so the fix procedure can name the right object.
# ADEvents stores the complete advanced audit policy listing of the domain controller (every subcategory and
# its setting, not only the 7 baseline categories) so the application's Coverage -> ATT&CK map can say which Windows
# events this domain controller can write at all and which logs to switch on.
# LAPS: one finding (ONPREM-LAPS-001) for every way LAPS is missing: no schema, a schema with no computer
# covered, only expired passwords, or part of the member computers covered. ONPREM-LAPS-SCHEMA-001 is no longer raised
# (the application reads an earlier one as the same item) and the schema alone is no longer recorded as a check that
# passed. A computer is covered only while its LAPS password is current (30 days), and coverage is measured on member
# computers; domain controllers are counted apart.
# A read that failed or was refused is a named gap, never a check that passed. ADEvents: each of the 17
# event-log reads per domain controller that fails is named in the module errors and listed in the summary
# (reads_failed: check and domain controller), and a check whose read failed on any reviewed domain controller
# records no 'nothing found' positive.
# ADTier0: a Tier-0 or operator group that could not be read is named in the module errors, and the checks that
# speak for it (Enterprise Admins, Schema Admins, user-only membership, empty operator groups) record no positive.
# ADAcl: an object is counted as checked only after its security descriptor was read; each Tier-0 account that
# could not be read is named, and a 'no non-default principal' positive needs every object it speaks for.
# Finding ids: two principals whose names give the same slug (two accented names, svc_sql and svc-sql) no longer
# share one finding id; each gets the slug and a short hash of its SID. A name whose slug is its own keeps its id.
# ADHealth: dcdiag and repadmin pass their check only when they ran, exited 0 and read what they were asked; a run
# that failed, a non-zero exit code, output that names no test or link, and a DnsUpdateProxy group that could not be
# read are named in the module errors and record no positive.
# ADCS: a CA is assessable only when certutil exited 0 and printed the policy module's EditFlags value and the CA
# security; a refused read leaves SAN editing unknown, records no positive for the CA and is named with what
# certutil said.
# ADHardening: a Pre-Windows 2000 Compatible Access group or a dSHeuristics value that could not be read is named
# and records no positive; 'no application control policy' is raised only for a domain controller whose registry
# was read (a refused registry read is 'not readable', a key that does not exist is still 'no policy').
# GroupPolicy: a SYSVOL that could not be listed, in whole or in part, a preference file that could not be read and a
# scan that stopped at its 2000-file cap are named in the module errors and record no 'no stored password' positive.
# ADHealth (time, Recycle Bin): a w32tm query that was refused, exited non-zero or printed no stratum and no source,
# and an optional-feature read that failed or returned nothing, are named in the module errors and raise neither
# ONPREM-TIMESYNC-001 nor ONPREM-RECYCLEBIN-001 (and record no positive). A stopped Windows Time service, a local
# clock and a Recycle Bin read as not enabled are still findings.
# ADEvents: a reachable domain controller beyond the ten that are read is named as not read (module errors, summary
# domain_controllers_not_reviewed, and the title and evidence of every event positive). A read that returned its cap
# is listed in the summary (reads_capped, with the oldest event read); after such a read the failed-logon and the
# privileged-group positives, which speak for the whole window, are not recorded and the covered window is stated.

[CmdletBinding()]
param(
    [ValidateSet('Quick', 'Full')]
    [string]$Mode = 'Full',

    [string]$OutputPath = '',

    [switch]$ValidateOnly,

    [ValidateRange(30, 730)]
    [int]$InactiveDays = 90,

    # Subset of modules to run (default: every module for the selected mode). Names as in the manifest.
    [string[]]$Modules = @(),

    # Optional domain controller to bind the Active Directory cmdlets to (host name). Default: site-local discovery.
    [string]$DomainController = '',

    # Event log review window (ADEvents), in days.
    [ValidateRange(1, 30)]
    [int]$EventWindowDays = 7,

    # Additional Entra Connect connector account(s) when a custom account was chosen in the Entra Connect
    # wizard instead of the default MSOL_<id> account (sAMAccountName or DOMAIN\sAMAccountName). The default accounts
    # are recognised from their directory description without this parameter.
    [string[]]$SyncAccount = @()
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$startedAt = [DateTime]::UtcNow
$collectorVersion = '3.8.0'

$allModules = @('ADAttackPath', 'ADTier0', 'ADPolicy', 'LAPS', 'ADHygiene', 'ADTrusts', 'ADCS', 'GroupPolicy', 'ADHardening', 'ADHealth', 'ADTopology', 'ADAcl', 'ADEvents')
$quickModules = @('ADAttackPath', 'ADTier0', 'ADPolicy')

function Get-RRFinding {
    param(
        [string]$Id,
        [ValidateSet('critical', 'high', 'medium', 'low', 'informational')]
        [string]$Severity,
        [string]$Title,
        [string]$Description,
        [string]$Remediation,
        [string]$Verify,
        [object]$Evidence,
        [string[]]$Controls = @(),
        [string]$Observed = '',
        [string]$Expected = '',
        [string]$WhyItMatters = '',
        [object[]]$References = @(),
        [string]$Rollback = '',
        [string]$AdversaryPlay = ''
    )
    # Every finding cites its sources. Explicit references win; otherwise the catalogue below is matched on
    # the finding id, and the generic Microsoft / CISA pair is the floor so no finding ships without a citation.
    $refs = @($References | Where-Object { $null -ne $_ })
    if ($refs.Count -eq 0) { $refs = @(Get-RRReferences -Id $Id) }
    $observedText = $(if ($Observed) { $Observed } else { $Description })
    # Rollback and adversary play: explicit text wins, otherwise the family catalogue fills them in.
    $rollbackText = $Rollback
    if (-not $rollbackText) { $rollbackText = Get-RRRollback -Id $Id -Observed $observedText -Evidence $Evidence }
    $playText = $AdversaryPlay
    if (-not $playText) { $playText = Get-RRAdversaryPlay -Id $Id }
    [pscustomobject]@{
        finding_id = $Id
        severity = $Severity
        title = $Title
        description = $Description
        observed = $observedText
        expected = $Expected
        why_it_matters = $(if ($WhyItMatters) { $WhyItMatters } else { $Description })
        remediation = $Remediation
        verify = $Verify
        rollback = $rollbackText
        adversary_play = $playText
        evidence = $Evidence
        controls = $Controls
        references = @($refs)
    }
}

# ---- Rollback and adversary-play catalogue ------------------------------------------------------------------
# Rollback: how to put the observed value back, written with the observed principal / right / object / value where the
# evidence carries one. Where a change cannot be undone (a password reset, a removed sIDHistory value, a schema
# extension) the sentence says so instead of being left blank. Adversary play: the technique, what an attacker does with
# the exposure and the event ids that show it happening (the application splits the text on 'Signal:').
function Get-RRShortObserved {
    param([string]$Observed, [int]$Max = 200)
    $t = ([string]$Observed).Trim().TrimEnd('.')
    if ($t.Length -le $Max) { return $t }
    return ($t.Substring(0, $Max - 3) + '...')
}
function Get-RREvidenceText {
    param([object]$Evidence, [string]$Name)
    if ($null -eq $Evidence) { return '' }
    try {
        $v = $null
        if ($Evidence -is [System.Collections.IDictionary]) { if ($Evidence.Contains($Name)) { $v = $Evidence[$Name] } }
        else { $p = $Evidence.PSObject.Properties[$Name]; if ($null -ne $p) { $v = $p.Value } }
        if ($null -eq $v) { return '' }
        if ($v -is [string]) { return $v }
        if ($v -is [System.Collections.IEnumerable]) { return ((@($v | ForEach-Object { [string]$_ } | Select-Object -First 10)) -join ', ') }
        return [string]$v
    } catch { return '' }
}
function Get-RRRollback {
    param([string]$Id, [string]$Observed, [object]$Evidence)
    $obs = Get-RRShortObserved $Observed
    $principal = Get-RREvidenceText $Evidence 'principal'
    $rights = Get-RREvidenceText $Evidence 'rights'
    $target = Get-RREvidenceText $Evidence 'target'
    $accounts = Get-RREvidenceText $Evidence 'accounts'
    if (-not $accounts) { $accounts = Get-RREvidenceText $Evidence 'holders' }
    $account = Get-RREvidenceText $Evidence 'account'
    $computer = Get-RREvidenceText $Evidence 'computer'
    $noPasswordRollback = 'No rollback: a password reset cannot be undone. Keep the previous secret in the sealed change record until every dependent service is confirmed healthy, and plan the change with the service owner so the configuration that holds the password is updated in the same window.'
    if ($Id -match '^ONPREM-ACL-DCSYNC-SYNC-') { return 'None: nothing is removed. The replication rights stay in place; the protection steps (Tier 0 handling of the sync server, logon restrictions, a password rotation through the Entra Connect wizard, an alert) are each reversible on their own and do not affect synchronization.' }
    if ($Id -match '^ONPREM-ACL-OU-') { return "Re-add the create-object and link-policy entries for $principal on the listed organizational units exactly as observed ($obs) through Active Directory Users and Computers > Security > Advanced; the entries take effect at the next replication." }
    if ($Id -match '^ONPREM-ACL-OWNER-') { return "Set the owner of each listed object back to the principal recorded under Observed ($obs) through Security > Advanced > Owner; ownership changes replicate like any other attribute write." }
    if ($Id -match '^ONPREM-ACL-INHERITANCE-') { return 'No rollback needed: AdminSDHolder re-applies the protected template on its own schedule; to undo a manual change, re-enable inheritance on the account under Security > Advanced. The account keeps its membership and password throughout.' }
    if ($Id -match '^ONPREM-ACL-' -and $principal -and $rights) { return "Re-add the access control entry exactly as observed: an explicit Allow entry for $principal granting $rights on $(if ($target) { $target } else { 'the object recorded under Observed' }) (Active Directory Users and Computers > Security > Advanced, or dsacls with the same principal, right and object). The entry takes effect at the next replication and nothing else changes." }
    if ($Id -match '^ONPREM-ACL-') { return "Re-add the access control entry exactly as recorded under Observed ($obs) through Security > Advanced; nothing else changes." }
    if ($Id -match '^ONPREM-DELEG-001-') { return "Re-enable 'Trust this computer for delegation to any service (Kerberos only)' on the Delegation tab of $(if ($computer) { $computer } else { 'the listed computer' }); the observed state is $obs." }
    if ($Id -match '^ONPREM-RBCD-') { return "Restore msDS-AllowedToActOnBehalfOfOtherIdentity on $(if ($target) { $target } else { 'the listed computer' }) with the principals recorded under Observed ($obs); the attribute is a security descriptor, so restore it from the export taken before the change." }
    if ($Id -match '^ONPREM-DELEG-') { return "Re-add the delegation entries on each listed account as recorded under Observed ($obs): the Delegation tab (msDS-AllowedToDelegateTo) or the 'Trusted to authenticate for delegation' option. Tickets issued before the change are unaffected." }
    if ($Id -match '^ONPREM-KRBTGT-|^ONPREM-KERB-KRBTGT-RC4-') { return 'No rollback: a krbtgt password reset cannot be undone; plan the double reset with at least one replication interval between the two resets so tickets issued before the first reset keep working, and take a system state backup first.' }
    if ($Id -match '^ONPREM-KERB-OLDPW-|^ONPREM-OLDPASSWORD-|^ONPREM-TIER0-OLDPASSWORD-|^ONPREM-BUILTINADMIN-002|^ONPREM-COMPUTER-OLDPASSWORD-|^ONPREM-SMARTCARD-STALEHASH-') { return $noPasswordRollback }
    if ($Id -match '^ONPREM-KERB-001-|^ONPREM-DUPSPN-') { return "If a service principal name was removed, re-add it with setspn -S exactly as recorded under Observed ($obs); a password rotation cannot be undone, so keep the previous password in the sealed change record until the service is confirmed healthy." }
    if ($Id -match '^ONPREM-KERB-AES-|^ONPREM-KERB-DES-') { return "Set msDS-SupportedEncryptionTypes on each listed account back to the value recorded under Observed ($obs); new tickets use the restored types after the next logon." }
    if ($Id -match '^ONPREM-ASREP-') { return "Re-enable 'Do not require Kerberos preauthentication' under Account options on $(if ($account) { $account } else { 'the listed account' }); the observed state is $obs. The flag applies at the next authentication." }
    if ($Id -match '^ONPREM-SIDHISTORY-') { return 'No rollback: a removed sIDHistory value cannot be re-added through the normal tools. Export the values (Get-ADUser -Properties sIDHistory) before removal and keep the export in the change record; access that depended on the old SID must be re-granted on the resource.' }
    if ($Id -match '^ONPREM-TIER0-HOLDERS-|^ONPREM-TIER0-SCHEMA-ADMINS-|^ONPREM-TIER0-NONUSER-MEMBER-|^ONPREM-TIER0-OPERATORS-|^ONPREM-DISABLEDPRIV-') { return "Re-add the removed member to the same group through Active Directory Users and Computers > group > Members; the members observed were: $(if ($accounts) { $accounts } else { $obs }). Membership is effective at the member's next logon." }
    if ($Id -match '^ONPREM-TIER0-MAILBOX-') { return "Re-add the original account to the Tier-0 group ($obs); the separate administrative account can be disabled. The mailbox is never touched." }
    if ($Id -match '^ONPREM-TIER0-INACTIVE-|^ONPREM-STALE-|^ONPREM-NEVERLOGON-') { return 'Re-enable the disabled account; it keeps its group membership and password. A deleted account is recoverable from the Active Directory Recycle Bin only while the Recycle Bin is enabled and within the deleted-object lifetime, so disable first and delete later.' }
    if ($Id -match '^ONPREM-PROTUSERS-') { return "Remove the account from Protected Users or clear 'Account is sensitive and cannot be delegated' ($obs); both revert at the account's next logon and existing tickets are unaffected." }
    if ($Id -match '^ONPREM-AUTHSILO-') { return 'Switch the authentication policy silo from Enforce back to audit mode, or unassign the policy from the accounts; existing tickets expire on their own and no password changes.' }
    if ($Id -match '^ONPREM-ADMINCOUNT-') { return 'Set adminCount back to 1 and block inheritance again on the account; AdminSDHolder does not re-apply its template to accounts outside the protected groups, so restore the access control list from the export taken before the change.' }
    if ($Id -match '^ONPREM-ORPHANSID-') { return 'No rollback: an unresolvable SID removed from a group cannot be re-added by name. Record the SID values and the group they were in before removal; re-add the raw SID with dsmod or the ADSI editor only if a resource still depends on it.' }
    if ($Id -match '^ONPREM-EMPTYGROUPS-') { return 'Restore a deleted group from the Active Directory Recycle Bin (same SID) while the deleted-object lifetime allows; a group created again by hand has a new SID and does not restore the permissions that referenced the old one.' }
    if ($Id -match '^ONPREM-PASSWORD-REVERSIBLE-|^ONPREM-UAC-REVERSIBLE-') { return 'Re-enable the setting in the same policy or on the same accounts; passwords changed while it was disabled stay hashed only and cannot be recovered in clear text.' }
    if ($Id -match '^ONPREM-PASSWORD-|^ONPREM-LOCKOUT-|^ONPREM-FGPP-|^ONPREM-KERBEROS-POLICY-') { return "Set the policy values back to the ones recorded under Observed ($obs) in the same Group Policy object (Default Domain Policy or the fine-grained policy); the change applies at the next policy refresh and does not change any existing password." }
    if ($Id -match '^ONPREM-LAPS-') { return 'No rollback needed: deploying LAPS adds a managed password; removing the policy stops rotation and leaves the last managed password in the directory for the support role to read. Where the schema had to be extended first, that extension is permanent by design (schema attributes cannot be removed) and adds attributes only.' }
    if ($Id -match '^ONPREM-UAC-') { return "Re-enable the userAccountControl flag on the listed accounts under Account options as recorded under Observed ($obs)." }
    if ($Id -match '^ONPREM-DESCRIPTION-PASSWORD-') { return 'No rollback needed: the cleared description or notes text is not read by any system, and the rotated password is a one-way change kept in the sealed change record.' }
    if ($Id -match '^ONPREM-GMSA-') { return 'Reconfigure the service to run under the original user account with its recorded password; the group managed service account can stay in place unused until it is removed under change control.' }
    if ($Id -match '^ONPREM-OLDOS-') { return 'No rollback: an upgraded or decommissioned host is not reverted. Keep the system backup and the computer account (disabled, not deleted) until the replacement is signed off.' }
    if ($Id -match '^ONPREM-PRIMARYGROUP-') { return "Set primaryGroupID on each listed account back to the value recorded under Observed ($obs) through the Member Of tab > Set Primary Group." }
    if ($Id -match '^ONPREM-BUILTINADMIN-001') { return 'No rollback needed: the finding asks for a process change (named Tier-0 accounts, a sealed password, an alert on logon); no object attribute changes.' }
    if ($Id -match '^ONPREM-GUEST-') { return 'Re-enable the Guest account under Account options (not recommended; the default is disabled).' }
    if ($Id -match '^ONPREM-TRUST-') { return "Put the trust attribute back as recorded under Observed ($obs): netdom trust with /quarantine:No, /EnableTGTDelegation:Yes or /EnableSIDHistory, or Domain-wide authentication in Active Directory Domains and Trusts. A trust password that was reset cannot be reverted, only reset again on both sides." }
    if ($Id -match '^ONPREM-ADCS-ESC8-') { return "Re-enable the web enrollment endpoint or turn Extended Protection for Authentication back to the observed state ($obs) in IIS on the certification authority; issued certificates are unaffected." }
    if ($Id -match '^ONPREM-ADCS-') { return "Re-add the enrollment or edit entries on the template, certification authority or PKI container as recorded under Observed ($obs) through the Certificate Templates console > Security or the CA Properties > Security tab; a template published again keeps its OID." }
    if ($Id -match '^ONPREM-GPO-CPASSWORD-') { return 'No rollback: the cpassword value is removed from SYSVOL and the password it protected is rotated; keep the XML backup in the sealed change record only until the rotation is confirmed, then destroy it.' }
    if ($Id -match '^ONPREM-SYSVOL-ACL-') { return "Re-add the NTFS entry on the SYSVOL or NETLOGON folder exactly as recorded under Observed ($obs); the default for Authenticated Users is Read and execute only." }
    if ($Id -match '^ONPREM-GPO-DC-USERRIGHTS-') { return "Re-add the principal to the right in the same GPO (Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > User Rights Assignment) as recorded under Observed ($obs); it applies at the next policy refresh on the domain controllers." }
    if ($Id -match '^ONPREM-GPO-PERMS-') { return "Re-add the delegation entry on the Group Policy object (Group Policy Management > GPO > Delegation) for the principal and permission recorded under Observed ($obs)." }
    if ($Id -match '^ONPREM-GPO-ORPHANED-|^ONPREM-GPO-CLEANUP-') { return 'Restore the Group Policy object from the backup taken in Group Policy Management before it was deleted (GPO context menu > Restore from Backup) and re-link it where it was linked; links are recorded under Observed.' }
    if ($Id -match '^ONPREM-GPO-') { return "Put the Group Policy setting back to the value recorded under Observed ($obs) in the same GPO; it applies at the next policy refresh." }
    if ($Id -match '^ONPREM-DCHARDEN-NBTNS') { return "Set NetbiosOptions back to the observed value on the listed interfaces (0 = use the DHCP setting, 1 = enabled) under HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces, or re-enable NetBIOS over TCP/IP on the adapter ($obs)." }
    if ($Id -match '^ONPREM-DCHARDEN-PRINT-SPOOLER') { return "Set the Print Spooler service startup type back to Automatic and start it on the listed domain controllers ($obs); nothing else changes." }
    if ($Id -match '^ONPREM-DCHARDEN-LSA-PACKAGES') { return "Re-add the package name to the Security Packages or Authentication Packages value under HKLM\SYSTEM\CurrentControlSet\Control\Lsa as recorded under Observed ($obs) and reboot; do this only for a package whose publisher was confirmed." }
    if ($Id -match '^ONPREM-DCHARDEN-APPCONTROL') { return 'Switch the AppLocker or App Control for Business policy to Audit only, or unlink the GPO that carries it; nothing else on the domain controller changes.' }
    if ($Id -match '^ONPREM-DCHARDEN-') { return "Set the registry value back to the observed value on each listed domain controller ($obs) through the same Group Policy object; the domain controllers pick it up at the next policy refresh." }
    if ($Id -match '^ONPREM-DCSHADOW-') { return "Re-add the service principal names on the listed object with setspn -S exactly as recorded under Observed ($obs); only a genuine domain controller should carry them." }
    if ($Id -match '^ONPREM-MAQ-') { return "Set ms-DS-MachineAccountQuota on the domain object back to the observed value ($obs) with the ADSI editor or the Attribute Editor tab." }
    if ($Id -match '^ONPREM-PREWIN2K-') { return 'Re-add Authenticated Users (or the observed member) to Pre-Windows 2000 Compatible Access; the change is effective at the next logon.' }
    if ($Id -match '^ONPREM-ANONLDAP-|^ONPREM-DSHEURISTICS-') { return "Set dSHeuristics on CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration back to the observed string ($obs) with the ADSI editor; the value is forest-wide." }
    if ($Id -match '^ONPREM-FUNCTIONAL-LEVEL-') { return 'No rollback: a functional level raise cannot be lowered again (apart from the documented 2008 R2 to 2008 case); take a system state backup of every domain controller before raising it.' }
    if ($Id -match '^ONPREM-TOMBSTONE-') { return "Set tombstoneLifetime on CN=Directory Service back to the observed value ($obs); objects already past the shorter lifetime are not recovered." }
    if ($Id -match '^ONPREM-RECYCLEBIN-') { return 'No rollback: the Active Directory Recycle Bin cannot be disabled once enabled; it adds no risk and only changes how deleted objects are kept.' }
    if ($Id -match '^ONPREM-SYSVOL-FRS-') { return 'No rollback once the DFSR migration reaches the Eliminated state; the Prepared and Redirected states can be rolled back with dfsrmig /setglobalstate 0 before that point.' }
    if ($Id -match '^ONPREM-DCDIAG-|^ONPREM-REPL-|^ONPREM-BACKUP-|^ONPREM-SYSVOL-DFSR-|^ONPREM-TIMESYNC-|^ONPREM-FSMO-|^ONPREM-TOPO-') { return 'Not applicable: this is a directory health repair rather than a security setting; the previous state is recorded under Observed for the change record and nothing is removed from the directory.' }
    if ($Id -match '^ONPREM-DNSUPDATEPROXY-') { return "Re-add the DHCP server computer account(s) recorded under Observed ($obs) to DnsUpdateProxy and remove the dedicated update credential from the DHCP server." }
    if ($Id -match '^ONPREM-DNS-') { return "In DNS Manager set the zone property back to the value recorded under Observed ($obs): Zone Transfers, Dynamic updates or Aging on the zone Properties page. Records already registered are unaffected." }
    if ($Id -match '^ONPREM-AUDITPOL-') { return "Set the audit subcategory back to the observed setting ($obs) in the Default Domain Controllers Policy (Advanced Audit Policy Configuration); existing log entries are kept." }
    if ($Id -match '^ONPREM-EVT-') { return 'Not applicable: an event finding is an indicator to investigate, not a setting to change; the response actions (password resets, service removal) are governed by the incident record.' }
    return "No rollback text from the collector for this check; revert the setting to the value recorded under Observed ($obs)."
}
function Get-RRAdversaryPlay {
    param([string]$Id)
    if ($Id -match '^ONPREM-ACL-DCSYNC-SYNC-') { return 'DCSync by design (T1003.006): the Entra Connect connector account replicates password hashes as part of password hash sync, so whoever controls the sync server or this account can request every password hash in the domain. Signal: event 4662 on the domain naming context with the replication GUIDs 1131f6aa or 1131f6ad from this account on any host other than the sync server; an interactive, RDP or batch logon by this account anywhere.' }
    if ($Id -match '^ONPREM-ACL-DCSYNC-') { return 'DCSync (T1003.006): the holder asks a domain controller to replicate password hashes, including krbtgt, and forges tickets offline without touching the DC disk. Signal: event 4662 on the domain naming context with the replication GUIDs 1131f6aa or 1131f6ad from a source that is not a domain controller.' }
    if ($Id -match '^ONPREM-ACL-GPO-') { return 'Group Policy modification (T1484.001): the holder edits a policy linked to the domain or the Domain Controllers OU and pushes a scheduled task, a service or a user right onto every domain controller. Signal: event 5136 on the groupPolicyContainer object, 4663 on the SYSVOL policy files, and a GPO version change without a change ticket.' }
    if ($Id -match '^ONPREM-ACL-INHERITANCE-') { return 'Inherited rights (T1098): an entry inherited from the OU reaches the administrative account, so an OU administrator resets a Domain Admin password or writes a key credential. Signal: event 4724 (password reset) or 5136 on a Tier-0 account from a caller outside Tier 0.' }
    if ($Id -match '^ONPREM-ACL-OWNER-') { return 'Ownership abuse (T1222.001): the owner can rewrite the DACL at any time, so a non-Tier-0 owner is one step from any right on the object. Signal: event 4670 (permissions changed) and 5136 on the object from the owner account.' }
    if ($Id -match '^ONPREM-ACL-') { return 'Access control entry abuse (T1222.001 / T1098): the holder writes what the entry allows (group membership, a password reset, msDS-KeyCredentialLink, a delegation attribute) and becomes Tier 0 without ever appearing in a privileged group. Signal: events 5136 and 4662 on the target object; 4728, 4732 or 4756 if a group gains a member; 4724 for a reset.' }
    if ($Id -match '^ONPREM-DELEG-001-') { return 'Unconstrained delegation (T1550.003 / T1187): an attacker on the host coerces a domain controller to authenticate to it (printer bug, EFS coercion) and lifts the DC ticket from memory. Signal: event 4624 logon type 3 on the host from a domain controller machine account, followed by 4769 requests the host never makes in normal use.' }
    if ($Id -match '^ONPREM-RBCD-|^ONPREM-DELEG-') { return 'Constrained delegation abuse (T1550.003): whoever controls a listed principal requests a service ticket for any user (S4U2Self then S4U2Proxy) to the target, a domain controller included. Signal: event 4769 with the transited services field populated from an account that does not normally delegate.' }
    if ($Id -match '^ONPREM-KERB-001-|^ONPREM-KERB-OLDPW-|^ONPREM-KERB-AES-|^ONPREM-KERB-DES-|^ONPREM-DUPSPN-|^ONPREM-GMSA-|^ONPREM-EVT-4769') { return 'Kerberoasting (T1558.003): any domain user requests a service ticket for the SPN and cracks the service password offline; RC4 and an old password make it quick. Signal: event 4769 with ticket encryption type 0x17 (RC4) for the account, or many 4769 requests from one source within seconds.' }
    if ($Id -match '^ONPREM-KRBTGT-|^ONPREM-KERB-KRBTGT-RC4-|^ONPREM-KERBEROS-POLICY-') { return 'Golden ticket (T1558.001): with the krbtgt secret the attacker mints ticket-granting tickets for any account that stay valid until the secret has changed twice. Signal: events 4769 or 4624 for an account with no matching 4768, ticket lifetimes outside policy, and 4672 for accounts that should never be privileged.' }
    if ($Id -match '^ONPREM-ASREP-') { return 'AS-REP roasting (T1558.004): without pre-authentication anyone can request the account''s AS-REP and crack the password offline. Signal: event 4768 with pre-authentication type 0 for the account from an unexpected source.' }
    if ($Id -match '^ONPREM-SIDHISTORY-|^ONPREM-EVT-SIDHISTORY|^ONPREM-TRUST-') { return 'SID-History injection and trust abuse (T1134.005 / T1484.002): a partner domain under attacker control, or a writer of sIDHistory, puts a privileged SID into a token and is treated as that group everywhere. Signal: events 4765 and 4766 (SID history added or failed), and inter-realm 4769 tickets carrying a SID from another domain.' }
    if ($Id -match '^ONPREM-TIER0-OPERATORS-') { return 'Operator group abuse (T1078.002 / T1574): Backup Operators copy NTDS.dit, Server Operators create a service on a domain controller, Account Operators take over most accounts, DnsAdmins load a DLL into the DNS service as SYSTEM. Signal: event 4672 listing SeBackupPrivilege for a non-admin, 7045 on a domain controller, DNS Server event 770 (ServerLevelPluginDll changed).' }
    if ($Id -match '^ONPREM-TIER0-|^ONPREM-ADMINCOUNT-|^ONPREM-DISABLEDPRIV-|^ONPREM-PROTUSERS-|^ONPREM-AUTHSILO-|^ONPREM-BUILTINADMIN-|^ONPREM-EVT-PRIV|^ONPREM-EVT-TIER0|^ONPREM-EVT-4672|^ONPREM-EVT-4648') { return 'Standing administrator credential theft (T1078.002 / T1003.001): phish the administrator or dump LSASS on any machine the account signed in to, then act as Domain Admin from an ordinary workstation. Signal: events 4624 and 4672 for the account on hosts outside the administrative tier, 4768 from unexpected workstations, 4648 explicit-credential logons.' }
    if ($Id -match '^ONPREM-PASSWORD-|^ONPREM-LOCKOUT-|^ONPREM-FGPP-|^ONPREM-EVT-4625') { return 'Password spraying (T1110.003): one or two common passwords against every account, slow enough to stay under the lockout threshold, until one works. Signal: bursts of events 4625 and 4771 across many accounts from one source, 4740 lockouts when the threshold trips.' }
    if ($Id -match '^ONPREM-LAPS-') { return 'Local administrator password reuse (T1550.002 / T1078.003): a hash dumped from one workstation is replayed to every other machine that shares the same local administrator password. Signal: event 4624 logon type 3 with the local Administrator account across many hosts from one source address.' }
    if ($Id -match '^ONPREM-DNSUPDATEPROXY-|^ONPREM-DNS-') { return 'DNS poisoning and reconnaissance (T1557): an insecure zone accepts a record that redirects hosts to the attacker (wpad, a domain controller alias), and a zone transfer hands over the whole host inventory. Signal: DNS Server audit events 516 and 519 for dynamic updates from unexpected clients, and AXFR requests (event 6001) from hosts that are not name servers.' }
    if ($Id -match '^ONPREM-GPO-CPASSWORD-') { return 'Group Policy Preferences credentials (T1552.006): any domain user reads the XML in SYSVOL and decrypts the password with the published AES key. Signal: events 4663 or 5145 on the Preferences XML files from accounts that are not domain controllers.' }
    if ($Id -match '^ONPREM-GPO-DC-USERRIGHTS-') { return 'User right abuse (T1003.003 / T1134): with SeBackupPrivilege the holder copies NTDS.dit; with SeDebugPrivilege it reads LSASS; with SeEnableDelegationPrivilege it sets up delegation. Signal: event 4672 listing the privilege for a non-administrator and 4673 or 4674 privileged service calls on the domain controller.' }
    if ($Id -match '^ONPREM-SYSVOL-ACL-|^ONPREM-GPO-') { return 'Group Policy modification (T1484.001): write access to SYSVOL or a policy object lets the attacker plant a script or edit a setting that every computer applies at the next refresh. Signal: event 4663 on files under SYSVOL and 5136 on groupPolicyContainer objects, and GPO version changes without a change ticket.' }
    if ($Id -match '^ONPREM-DCHARDEN-LDAP-|^ONPREM-DCHARDEN-SMB|^ONPREM-DCHARDEN-NTLM-|^ONPREM-DCHARDEN-NO-LM-HASH|^ONPREM-DCHARDEN-LLMNR-|^ONPREM-DCHARDEN-NBTNS|^ONPREM-DCHARDEN-HARDENED-UNC-|^ONPREM-DCHARDEN-PRINT-SPOOLER') { return 'NTLM relay and poisoning (T1557.001 / T1187): the attacker answers a broadcast name query or coerces the domain controller to authenticate, then relays the credential to LDAP or SMB on a domain controller. Signal: event 4624 logon type 3 with NTLM from the domain controller''s own address, LDAP events 2889 (unsigned binds), and 4776 for accounts that never use NTLM.' }
    if ($Id -match '^ONPREM-DCHARDEN-WDIGEST-|^ONPREM-DCHARDEN-LSA-PROTECTION|^ONPREM-DCHARDEN-LSA-PACKAGES|^ONPREM-DCHARDEN-RESTRICT-ANONYMOUS|^ONPREM-DCHARDEN-EVERYONE-|^ONPREM-DCHARDEN-RESTRICT-REMOTE-SAM|^ONPREM-DCHARDEN-NULL-SESSION-|^ONPREM-DCHARDEN-LIMIT-BLANK-') { return 'Credential access on the domain controller (T1003.001 / T1547.005 / T1087.002): read clear-text or hashed credentials from LSASS, register a security package that sees every logon, or enumerate accounts anonymously to feed a spray. Signal: events 4656 and 4663 with lsass.exe as the object, 4610 or 4622 (a security package loaded), and 4624 anonymous logons.' }
    if ($Id -match '^ONPREM-DCHARDEN-NETLOGON-|^ONPREM-DCHARDEN-MACHINE-PASSWORD-|^ONPREM-DCHARDEN-KDC-') { return 'Authentication protocol downgrade (T1556): a Zerologon-style secure-channel reset, a forged PAC or a weak certificate-to-account mapping lets the attacker authenticate as a machine or a user without its secret. Signal: Netlogon events 5827 to 5829 (vulnerable secure channel connections) and Kerberos-Key-Distribution-Center events 39, 41 and 42.' }
    if ($Id -match '^ONPREM-DCHARDEN-') { return 'Domain controller hardening gap (T1210 / T1543.003): an attacker with a foothold uses the unprotected service, setting or logon path to run code on the domain controller or to hide what ran. Signal: event 4688 process creation on the domain controller with unexpected parent processes, 7045 new services, 4104 script blocks, and RDP 4624 logon type 10 from unexpected hosts.' }
    if ($Id -match '^ONPREM-DCSHADOW-') { return 'DCShadow (T1207): a host that advertises replication service principal names registers itself as a domain controller and pushes changes (group membership, sIDHistory) directly into the directory without the usual events. Signal: event 4742 adding GC or E3514235-4B06-11D1-AB04-00C04FC2DCD2 SPNs to a non-DC computer, and 4928 or 4929 (replica source added or removed).' }
    if ($Id -match '^ONPREM-ADCS-ESC8-') { return 'Certificate enrollment relay (T1649 / T1557.001): coerce a domain controller to authenticate to the attacker and relay that NTLM session to the web enrollment endpoint to obtain a certificate for the domain controller account. Signal: CA event 4887 issuing a machine certificate to a request from an unexpected address, and 4768 with certificate pre-authentication for a machine account.' }
    if ($Id -match '^ONPREM-ADCS-') { return 'Certificate abuse (T1649): enrol a certificate for another user through a template that lets the requester supply the subject, or edit the template to allow it, then authenticate as that user for the certificate''s lifetime, surviving password resets. Signal: CA events 4886 and 4887 with a subject that differs from the requester, 5136 on a pKICertificateTemplate object, and 4768 with certificate pre-authentication.' }
    if ($Id -match '^ONPREM-MAQ-|^ONPREM-PREWIN2K-|^ONPREM-ANONLDAP-|^ONPREM-DSHEURISTICS-|^ONPREM-GUEST-|^ONPREM-UAC-|^ONPREM-DESCRIPTION-PASSWORD-|^ONPREM-STALE-|^ONPREM-NEVERLOGON-|^ONPREM-OLDPASSWORD-|^ONPREM-SMARTCARD-|^ONPREM-COMPUTER-OLDPASSWORD-|^ONPREM-OLDOS-|^ONPREM-PRIMARYGROUP-|^ONPREM-ORPHANSID-|^ONPREM-EMPTYGROUPS-|^ONPREM-FUNCTIONAL-LEVEL-') { return 'Account discovery and weak-account abuse (T1087.002 / T1078.002): enumerate the directory anonymously or as any user, pick the accounts nobody watches (stale, legacy flags, passwords in descriptions, machine accounts anyone can create) and use them to move without tripping an alert. Signal: events 4624 and 4625 for the listed accounts, 4741 computer account creation by ordinary users, and LDAP query logging (event 1644) from workstations.' }
    if ($Id -match '^ONPREM-EVT-|^ONPREM-AUDITPOL-') { return 'Not an attack path by itself: the recorded events are the signal. An audit gap is what an attacker relies on to clear or avoid the log. Signal: the event ids listed under Observed; 1102 and 104 (log cleared), 4719 (audit policy changed).' }
    if ($Id -match '^ONPREM-DCDIAG-|^ONPREM-REPL-|^ONPREM-BACKUP-|^ONPREM-SYSVOL-|^ONPREM-TIMESYNC-|^ONPREM-FSMO-|^ONPREM-TOMBSTONE-|^ONPREM-RECYCLEBIN-|^ONPREM-TOPO-') { return 'Not an attack path by itself: a replication, backup or time gap turns a security incident into an outage (no clean copy to restore, Kerberos failing on skew). Signal: n/a; directory health events (1311, 1388, 2042) in the Directory Service log.' }
    return 'Directory setting outside the baseline (T1078.002): an attacker with a foothold uses the weaker setting to extend access. Signal: review the events named in the finding references (Appendix L, events to monitor).'
}

# ---- Reference catalogue -----------------------------------------------------------------------------------
# Named sources the application shows next to each finding: the Microsoft Active Directory security guidance, the
# enterprise access model, the CIS Windows Server benchmark, the ASD/NSA/CISA Active Directory guidance, the NSA/CISA
# top-ten misconfigurations advisory (AA23-278A) and the MITRE ATT&CK technique the finding corresponds to.
function Get-RRReference { param([string]$Label, [string]$Url) return [pscustomobject]@{ label = $Label; url = $Url } }
$RR = @{
    BP = Get-RRReference 'Microsoft: Best practices for securing Active Directory' 'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory'
    EAM = Get-RRReference 'Microsoft: Enterprise access model (securing privileged access)' 'https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model'
    SURFACE = Get-RRReference 'Microsoft: Reducing the Active Directory attack surface' 'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/reducing-the-active-directory-attack-surface'
    APPB = Get-RRReference 'Microsoft: Appendix B, privileged accounts and groups in Active Directory' 'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory'
    APPC = Get-RRReference 'Microsoft: Appendix C, protected accounts and groups (AdminSDHolder)' 'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory'
    APPL = Get-RRReference 'Microsoft: Appendix L, events to monitor' 'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-l--events-to-monitor'
    AUDIT = Get-RRReference 'Microsoft: Audit policy recommendations' 'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations'
    PROTUSERS = Get-RRReference 'Microsoft: Protected Users security group' 'https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group'
    AUTHPOL = Get-RRReference 'Microsoft: Authentication policies and authentication policy silos' 'https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos'
    KRBTGT = Get-RRReference 'Microsoft: Resetting the krbtgt password (forest recovery guide)' 'https://learn.microsoft.com/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-resetting-the-krbtgt-password'
    LAPS = Get-RRReference 'Microsoft: Windows LAPS overview' 'https://learn.microsoft.com/windows-server/identity/laps/laps-overview'
    KCD = Get-RRReference 'Microsoft: Kerberos constrained delegation overview' 'https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview'
    GMSA = Get-RRReference 'Microsoft: Group managed service accounts overview' 'https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview'
    PWPOL = Get-RRReference 'Microsoft: Password policy settings' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/password-policy'
    LOCKOUT = Get-RRReference 'Microsoft: Account lockout policy settings' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/account-lockout-policy'
    LDAPSIGN = Get-RRReference 'Microsoft: How to enable LDAP signing in Windows Server' 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server'
    LDAPCBT = Get-RRReference 'Microsoft: 2020 LDAP channel binding and LDAP signing requirements' 'https://support.microsoft.com/topic/2020-ldap-channel-binding-and-ldap-signing-requirements-for-windows-ef185fb8-00f7-167d-744c-f299a66fc00a'
    SMBSIGN = Get-RRReference 'Microsoft: Overview of Server Message Block signing' 'https://learn.microsoft.com/troubleshoot/windows-server/networking/overview-server-message-block-signing'
    SMB1 = Get-RRReference 'Microsoft: How to detect, enable and disable SMBv1' 'https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3'
    NTLM = Get-RRReference 'Microsoft: Network security, restrict NTLM (incoming traffic)' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic'
    LMLEVEL = Get-RRReference 'Microsoft: Network security, LAN Manager authentication level' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level'
    NOLMHASH = Get-RRReference 'Microsoft: Network security, do not store LAN Manager hash value' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change'
    NTLMSSP = Get-RRReference 'Microsoft: Network security, minimum session security for NTLM SSP' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-minimum-session-security-for-ntlm-ssp-based-including-secure-rpc-servers'
    LSAPPL = Get-RRReference 'Microsoft: Configure added LSA protection' 'https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection'
    CREDPROT = Get-RRReference 'Microsoft: Credentials protection and management' 'https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/credentials-protection-and-management'
    ANON = Get-RRReference 'Microsoft: Network access, do not allow anonymous enumeration of SAM accounts and shares' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-access-do-not-allow-anonymous-enumeration-of-sam-accounts-and-shares'
    BLANKPW = Get-RRReference 'Microsoft: Accounts, limit local account use of blank passwords' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/accounts-limit-local-account-use-of-blank-passwords-to-console-logon-only'
    REMOTESAM = Get-RRReference 'Microsoft: Network access, restrict clients allowed to make remote calls to SAM' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-access-restrict-clients-allowed-to-make-remote-sam-calls'
    NULLFALLBACK = Get-RRReference 'Microsoft: Network security, allow LocalSystem NULL session fallback' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-allow-localsystem-null-session-fallback'
    RDPNLA = Get-RRReference 'Microsoft: Configure Network Level Authentication for Remote Desktop' 'https://learn.microsoft.com/troubleshoot/windows-server/remote/configure-network-level-authentication-for-remote-desktop-services'
    FIREWALL = Get-RRReference 'Microsoft: Windows Firewall with Advanced Security best practices' 'https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/best-practices-configuring'
    HARDENEDUNC = Get-RRReference 'Microsoft: MS15-011, hardened UNC paths for SYSVOL and NETLOGON' 'https://support.microsoft.com/topic/ms15-011-vulnerability-in-group-policy-could-allow-remote-code-execution-february-10-2015-91b4bda2-945d-455b-ebbb-01d1ec191328'
    SECCHANNEL = Get-RRReference 'Microsoft: Domain member, digitally encrypt or sign secure channel data (always)' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/domain-member-digitally-encrypt-or-sign-secure-channel-data-always'
    MACHINEPW = Get-RRReference 'Microsoft: Domain member, disable machine account password changes' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/domain-member-disable-machine-account-password-changes'
    ZEROLOGON = Get-RRReference 'Microsoft: Netlogon secure channel changes for CVE-2020-1472' 'https://support.microsoft.com/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e'
    RPCSEAL = Get-RRReference 'Microsoft: KB5021130, Netlogon RPC sealing (CVE-2022-38023)' 'https://support.microsoft.com/topic/kb5021130-how-to-manage-the-netlogon-protocol-changes-related-to-cve-2022-38023-46ea3067-3989-4d40-963c-680fd9e8ee25'
    PACSIG = Get-RRReference 'Microsoft: KB5020805, Kerberos PAC signature changes (CVE-2022-37967)' 'https://support.microsoft.com/topic/kb5020805-how-to-manage-kerberos-protocol-changes-related-to-cve-2022-37967-997e9acc-67c5-48e1-8d0d-190269bf4efb'
    KRBENC = Get-RRReference 'Microsoft: KB5021131, Kerberos encryption changes (CVE-2022-37966)' 'https://support.microsoft.com/topic/kb5021131-how-to-manage-the-kerberos-protocol-changes-related-to-cve-2022-37966-fd837ac3-cdec-4e76-a6ec-86e67501407d'
    CERTBIND = Get-RRReference 'Microsoft: KB5014754, certificate-based authentication changes on domain controllers' 'https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16'
    FORESTREC = Get-RRReference 'Microsoft: Active Directory forest recovery guide' 'https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery-guide'
    APPLOCKER = Get-RRReference 'Microsoft: AppLocker overview' 'https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview'
    PSLOG = Get-RRReference 'Microsoft: about_Logging_Windows (script block logging)' 'https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows'
    USERRIGHTS = Get-RRReference 'Microsoft: User rights assignment' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/user-rights-assignment'
    KERBPOL = Get-RRReference 'Microsoft: Kerberos policy settings' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/kerberos-policy'
    DNS = Get-RRReference 'Microsoft: Domain Name System (DNS) in Windows Server' 'https://learn.microsoft.com/windows-server/networking/dns/dns-top'
    DNSUPDATE = Get-RRReference 'Microsoft: How to configure DNS dynamic updates' 'https://learn.microsoft.com/troubleshoot/windows-server/networking/configure-dns-dynamic-updates-windows-server-2003'
    DHCP = Get-RRReference 'Microsoft: DHCP in Windows Server' 'https://learn.microsoft.com/windows-server/networking/technologies/dhcp/dhcp-top'
    TRUSTS = Get-RRReference 'Microsoft: Security considerations for trusts' 'https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc755321(v=ws.10)'
    MAQ = Get-RRReference 'Microsoft: Default limit to the number of workstations a user can join to the domain' 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain'
    ANONLDAP = Get-RRReference 'Microsoft: Anonymous LDAP operations to Active Directory are disabled' 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/anonymous-ldap-operations-active-directory-disabled'
    FLEVEL = Get-RRReference 'Microsoft: Forest and domain functional levels' 'https://learn.microsoft.com/windows-server/identity/ad-ds/active-directory-functional-levels'
    FGPP = Get-RRReference 'Microsoft: Fine-grained password policies (AD Administrative Center)' 'https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-'
    GUEST = Get-RRReference 'Microsoft: Accounts, Guest account status' 'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/accounts-guest-account-status'
    LIFECYCLE = Get-RRReference 'Microsoft: Product lifecycle (end of support dates)' 'https://learn.microsoft.com/lifecycle/'
    REPL = Get-RRReference 'Microsoft: Troubleshooting Active Directory replication problems' 'https://learn.microsoft.com/windows-server/identity/ad-ds/manage/troubleshoot/troubleshooting-active-directory-replication-problems'
    DFSR = Get-RRReference 'Microsoft: Migrate SYSVOL replication to DFS Replication' 'https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr'
    TIME = Get-RRReference 'Microsoft: Windows Time service' 'https://learn.microsoft.com/windows-server/networking/windows-time-service/windows-time-service-top'
    SITES = Get-RRReference 'Microsoft: Creating a site design' 'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/creating-a-site-design'
    ADCS = Get-RRReference 'Microsoft: Active Directory Certificate Services overview' 'https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview'
    ESC = Get-RRReference 'SpecterOps: Certified Pre-Owned (ESC1 to ESC8)' 'https://posts.specterops.io/certified-pre-owned-d95910965cd2'
    CIS = Get-RRReference 'CIS Microsoft Windows Server benchmark' 'https://www.cisecurity.org/benchmark/microsoft_windows_server'
    ASD = Get-RRReference 'ASD/NSA/CISA: Detecting and mitigating Active Directory compromises (2024)' 'https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-hardening/detecting-and-mitigating-active-directory-compromises'
    CISA = Get-RRReference 'NSA/CISA AA23-278A: Top ten cybersecurity misconfigurations' 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a'
    T_VALIDACCT = Get-RRReference 'MITRE ATT&CK T1078.002 Valid Accounts: Domain Accounts' 'https://attack.mitre.org/techniques/T1078/002/'
    T_ACCTMANIP = Get-RRReference 'MITRE ATT&CK T1098 Account Manipulation' 'https://attack.mitre.org/techniques/T1098/'
    T_PERMS = Get-RRReference 'MITRE ATT&CK T1222.001 File and Directory Permissions Modification: Windows' 'https://attack.mitre.org/techniques/T1222/001/'
    T_DCSYNC = Get-RRReference 'MITRE ATT&CK T1003.006 OS Credential Dumping: DCSync' 'https://attack.mitre.org/techniques/T1003/006/'
    ENTRACONNECT = Get-RRReference 'Microsoft: Microsoft Entra Connect accounts and permissions' 'https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions'
    ENTRACONNECTHARDEN = Get-RRReference 'Microsoft: Harden the Microsoft Entra Connect server' 'https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-install-prerequisites#harden-your-microsoft-entra-connect-server'
    T_NTDS = Get-RRReference 'MITRE ATT&CK T1003.003 OS Credential Dumping: NTDS' 'https://attack.mitre.org/techniques/T1003/003/'
    T_LSASS = Get-RRReference 'MITRE ATT&CK T1003.001 OS Credential Dumping: LSASS Memory' 'https://attack.mitre.org/techniques/T1003/001/'
    T_KERBEROAST = Get-RRReference 'MITRE ATT&CK T1558.003 Kerberoasting' 'https://attack.mitre.org/techniques/T1558/003/'
    T_ASREP = Get-RRReference 'MITRE ATT&CK T1558.004 AS-REP Roasting' 'https://attack.mitre.org/techniques/T1558/004/'
    T_GOLDEN = Get-RRReference 'MITRE ATT&CK T1558.001 Golden Ticket' 'https://attack.mitre.org/techniques/T1558/001/'
    T_TICKETS = Get-RRReference 'MITRE ATT&CK T1558 Steal or Forge Kerberos Tickets' 'https://attack.mitre.org/techniques/T1558/'
    T_PTT = Get-RRReference 'MITRE ATT&CK T1550.003 Pass the Ticket' 'https://attack.mitre.org/techniques/T1550/003/'
    T_PTH = Get-RRReference 'MITRE ATT&CK T1550.002 Pass the Hash' 'https://attack.mitre.org/techniques/T1550/002/'
    T_SIDHIST = Get-RRReference 'MITRE ATT&CK T1134.005 SID-History Injection' 'https://attack.mitre.org/techniques/T1134/005/'
    T_CERTS = Get-RRReference 'MITRE ATT&CK T1649 Steal or Forge Authentication Certificates' 'https://attack.mitre.org/techniques/T1649/'
    T_GPO = Get-RRReference 'MITRE ATT&CK T1484.001 Domain Policy Modification: Group Policy Modification' 'https://attack.mitre.org/techniques/T1484/001/'
    T_TRUST = Get-RRReference 'MITRE ATT&CK T1484.002 Domain Policy Modification: Trust Modification' 'https://attack.mitre.org/techniques/T1484/002/'
    T_GPP = Get-RRReference 'MITRE ATT&CK T1552.006 Unsecured Credentials: Group Policy Preferences' 'https://attack.mitre.org/techniques/T1552/006/'
    T_CREDS = Get-RRReference 'MITRE ATT&CK T1552 Unsecured Credentials' 'https://attack.mitre.org/techniques/T1552/'
    T_ROGUEDC = Get-RRReference 'MITRE ATT&CK T1207 Rogue Domain Controller (DCShadow)' 'https://attack.mitre.org/techniques/T1207/'
    T_SSP = Get-RRReference 'MITRE ATT&CK T1547.005 Security Support Provider' 'https://attack.mitre.org/techniques/T1547/005/'
    T_SPRAY = Get-RRReference 'MITRE ATT&CK T1110.003 Password Spraying' 'https://attack.mitre.org/techniques/T1110/003/'
    T_POISON = Get-RRReference 'MITRE ATT&CK T1557.001 LLMNR/NBT-NS Poisoning and SMB Relay' 'https://attack.mitre.org/techniques/T1557/001/'
    T_FORCEAUTH = Get-RRReference 'MITRE ATT&CK T1187 Forced Authentication' 'https://attack.mitre.org/techniques/T1187/'
    T_MODAUTH = Get-RRReference 'MITRE ATT&CK T1556 Modify Authentication Process' 'https://attack.mitre.org/techniques/T1556/'
    T_DISABLELOG = Get-RRReference 'MITRE ATT&CK T1562.002 Impair Defenses: Disable Windows Event Logging' 'https://attack.mitre.org/techniques/T1562/002/'
    T_CLEARLOG = Get-RRReference 'MITRE ATT&CK T1070.001 Indicator Removal: Clear Windows Event Logs' 'https://attack.mitre.org/techniques/T1070/001/'
    T_SERVICE = Get-RRReference 'MITRE ATT&CK T1543.003 Create or Modify System Process: Windows Service' 'https://attack.mitre.org/techniques/T1543/003/'
    T_TASK = Get-RRReference 'MITRE ATT&CK T1053.005 Scheduled Task' 'https://attack.mitre.org/techniques/T1053/005/'
    T_RDP = Get-RRReference 'MITRE ATT&CK T1021.001 Remote Desktop Protocol' 'https://attack.mitre.org/techniques/T1021/001/'
    T_DNS = Get-RRReference 'MITRE ATT&CK T1557 Adversary-in-the-Middle' 'https://attack.mitre.org/techniques/T1557/'
    T_EXPLOIT = Get-RRReference 'MITRE ATT&CK T1210 Exploitation of Remote Services' 'https://attack.mitre.org/techniques/T1210/'
    T_LOCALACCT = Get-RRReference 'MITRE ATT&CK T1078.003 Valid Accounts: Local Accounts' 'https://attack.mitre.org/techniques/T1078/003/'
    T_DESTROY = Get-RRReference 'MITRE ATT&CK T1485 Data Destruction' 'https://attack.mitre.org/techniques/T1485/'
    T_DISCOVERY = Get-RRReference 'MITRE ATT&CK T1087.002 Account Discovery: Domain Account' 'https://attack.mitre.org/techniques/T1087/002/'
}
# First matching row wins (most specific first). Ids not listed fall back to the Microsoft guidance + AA23-278A pair.
$script:referenceCatalog = @(
    @{ match = '^ONPREM-ACL-DCSYNC-SYNC-'; refs = @($RR.ENTRACONNECT, $RR.ENTRACONNECTHARDEN, $RR.T_DCSYNC, $RR.ASD) },
    @{ match = '^ONPREM-ACL-DCSYNC-'; refs = @($RR.T_DCSYNC, $RR.APPC, $RR.ASD) },
    @{ match = '^ONPREM-ACL-INHERITANCE-'; refs = @($RR.APPC, $RR.T_PERMS, $RR.BP) },
    @{ match = '^ONPREM-ACL-'; refs = @($RR.APPC, $RR.T_PERMS, $RR.T_ACCTMANIP, $RR.CISA) },
    @{ match = '^ONPREM-DELEG-CONSTRAINED-DC-'; refs = @($RR.KCD, $RR.T_PTT, $RR.ASD) },
    @{ match = '^ONPREM-DELEG-'; refs = @($RR.KCD, $RR.T_PTT, $RR.ASD) },
    @{ match = '^ONPREM-RBCD-'; refs = @($RR.KCD, $RR.T_PTT, $RR.ASD) },
    @{ match = '^ONPREM-KERB-OLDPW-|^ONPREM-KERB-001'; refs = @($RR.T_KERBEROAST, $RR.GMSA, $RR.ASD) },
    @{ match = '^ONPREM-KERB-AES-|^ONPREM-KERB-KRBTGT-RC4-|^ONPREM-KERB-DES-'; refs = @($RR.KRBENC, $RR.T_KERBEROAST, $RR.CIS) },
    @{ match = '^ONPREM-ASREP-'; refs = @($RR.T_ASREP, $RR.ASD, $RR.BP) },
    @{ match = '^ONPREM-SIDHISTORY-|^ONPREM-EVT-SIDHISTORY'; refs = @($RR.T_SIDHIST, $RR.TRUSTS, $RR.ASD) },
    @{ match = '^ONPREM-TIER0-HOLDERS-|^ONPREM-TIER0-OPERATORS-|^ONPREM-TIER0-SCHEMA-ADMINS-|^ONPREM-TIER0-NONUSER-MEMBER-'; refs = @($RR.APPB, $RR.EAM, $RR.CISA) },
    @{ match = '^ONPREM-TIER0-INACTIVE-|^ONPREM-TIER0-OLDPASSWORD-'; refs = @($RR.APPB, $RR.T_VALIDACCT, $RR.CISA) },
    @{ match = '^ONPREM-TIER0-MAILBOX-'; refs = @($RR.EAM, $RR.CISA, $RR.BP) },
    @{ match = '^ONPREM-ADMINCOUNT-'; refs = @($RR.APPC, $RR.BP) },
    @{ match = '^ONPREM-KRBTGT-'; refs = @($RR.KRBTGT, $RR.T_GOLDEN, $RR.ASD) },
    @{ match = '^ONPREM-PROTUSERS-'; refs = @($RR.PROTUSERS, $RR.T_PTT, $RR.EAM) },
    @{ match = '^ONPREM-AUTHSILO-'; refs = @($RR.AUTHPOL, $RR.EAM, $RR.PROTUSERS) },
    @{ match = '^ONPREM-PASSWORD-REVERSIBLE-|^ONPREM-UAC-REVERSIBLE-'; refs = @($RR.PWPOL, $RR.T_CREDS, $RR.CIS) },
    @{ match = '^ONPREM-PASSWORD-'; refs = @($RR.PWPOL, $RR.T_SPRAY, $RR.CIS) },
    @{ match = '^ONPREM-LOCKOUT-'; refs = @($RR.LOCKOUT, $RR.T_SPRAY, $RR.CIS) },
    @{ match = '^ONPREM-FGPP-'; refs = @($RR.FGPP, $RR.PWPOL, $RR.T_SPRAY) },
    @{ match = '^ONPREM-LAPS-'; refs = @($RR.LAPS, $RR.T_PTH, $RR.CISA) },
    @{ match = '^ONPREM-STALE-|^ONPREM-NEVERLOGON-|^ONPREM-DISABLEDPRIV-|^ONPREM-ORPHANSID-|^ONPREM-EMPTYGROUPS-'; refs = @($RR.BP, $RR.T_VALIDACCT, $RR.CISA) },
    @{ match = '^ONPREM-OLDPASSWORD-|^ONPREM-SMARTCARD-STALEHASH-'; refs = @($RR.PWPOL, $RR.T_PTH, $RR.CISA) },
    @{ match = '^ONPREM-COMPUTER-OLDPASSWORD-'; refs = @($RR.MACHINEPW, $RR.T_VALIDACCT, $RR.CIS) },
    @{ match = '^ONPREM-UAC-'; refs = @($RR.PWPOL, $RR.BP, $RR.CISA) },
    @{ match = '^ONPREM-DESCRIPTION-PASSWORD-'; refs = @($RR.T_CREDS, $RR.CISA, $RR.ASD) },
    @{ match = '^ONPREM-GMSA-'; refs = @($RR.GMSA, $RR.T_KERBEROAST, $RR.BP) },
    @{ match = '^ONPREM-DUPSPN-'; refs = @($RR.GMSA, $RR.BP) },
    @{ match = '^ONPREM-OLDOS-'; refs = @($RR.LIFECYCLE, $RR.CISA, $RR.T_EXPLOIT) },
    @{ match = '^ONPREM-PRIMARYGROUP-'; refs = @($RR.APPB, $RR.T_ACCTMANIP, $RR.BP) },
    @{ match = '^ONPREM-BUILTINADMIN-'; refs = @($RR.APPB, $RR.EAM, $RR.BP) },
    @{ match = '^ONPREM-GUEST-'; refs = @($RR.GUEST, $RR.CIS) },
    @{ match = '^ONPREM-TRUST-'; refs = @($RR.TRUSTS, $RR.T_TRUST, $RR.T_SIDHIST) },
    @{ match = '^ONPREM-ADCS-ESC5-'; refs = @($RR.ESC, $RR.T_CERTS, $RR.ADCS) },
    @{ match = '^ONPREM-ADCS-ESC8-'; refs = @($RR.ESC, $RR.T_CERTS, $RR.CERTBIND, $RR.T_FORCEAUTH) },
    @{ match = '^ONPREM-ADCS-'; refs = @($RR.ESC, $RR.T_CERTS, $RR.CERTBIND, $RR.ASD) },
    @{ match = '^ONPREM-GPO-CPASSWORD-'; refs = @($RR.T_GPP, $RR.ASD, $RR.CISA) },
    @{ match = '^ONPREM-GPO-DC-USERRIGHTS-'; refs = @($RR.USERRIGHTS, $RR.APPB, $RR.CIS) },
    @{ match = '^ONPREM-SYSVOL-ACL-'; refs = @($RR.T_GPO, $RR.SURFACE, $RR.CISA) },
    @{ match = '^ONPREM-GPO-'; refs = @($RR.T_GPO, $RR.SURFACE, $RR.BP) },
    @{ match = '^ONPREM-KERBEROS-POLICY-'; refs = @($RR.KERBPOL, $RR.T_GOLDEN, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-LDAP-'; refs = @($RR.LDAPSIGN, $RR.LDAPCBT, $RR.T_POISON, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-SMB1'; refs = @($RR.SMB1, $RR.T_EXPLOIT, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-SMB-'; refs = @($RR.SMBSIGN, $RR.T_POISON, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-NTLM-MIN-'; refs = @($RR.NTLMSSP, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-NTLM-'; refs = @($RR.NTLM, $RR.LMLEVEL, $RR.T_PTH, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-NO-LM-HASH'; refs = @($RR.NOLMHASH, $RR.T_PTH, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-KDC-SUPPORTED-ENC-TYPES'; refs = @($RR.KRBENC, $RR.T_KERBEROAST, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-KDC-'; refs = @($RR.PACSIG, $RR.CERTBIND, $RR.T_GOLDEN) },
    @{ match = '^ONPREM-DCHARDEN-LLMNR-|^ONPREM-DCHARDEN-NBTNS'; refs = @($RR.T_POISON, $RR.CIS, $RR.ASD) },
    @{ match = '^ONPREM-DCHARDEN-WDIGEST-|^ONPREM-DCHARDEN-LSA-PROTECTION'; refs = @($RR.LSAPPL, $RR.CREDPROT, $RR.T_LSASS) },
    @{ match = '^ONPREM-DCHARDEN-LSA-PACKAGES'; refs = @($RR.T_SSP, $RR.ASD, $RR.LSAPPL) },
    @{ match = '^ONPREM-DCHARDEN-RESTRICT-ANONYMOUS|^ONPREM-DCHARDEN-EVERYONE-INCLUDES-ANONYMOUS'; refs = @($RR.ANON, $RR.T_DISCOVERY, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-RESTRICT-REMOTE-SAM'; refs = @($RR.REMOTESAM, $RR.T_DISCOVERY, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-LIMIT-BLANK-'; refs = @($RR.BLANKPW, $RR.T_LOCALACCT, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-NULL-SESSION-'; refs = @($RR.NULLFALLBACK, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-RDP-'; refs = @($RR.RDPNLA, $RR.T_RDP, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-FIREWALL-'; refs = @($RR.FIREWALL, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-PRINT-SPOOLER'; refs = @($RR.SURFACE, $RR.T_EXPLOIT, $RR.T_FORCEAUTH) },
    @{ match = '^ONPREM-DCHARDEN-HARDENED-UNC-'; refs = @($RR.HARDENEDUNC, $RR.T_GPO, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-NETLOGON-SECURE-CHANNEL-'; refs = @($RR.ZEROLOGON, $RR.T_MODAUTH, $RR.CISA) },
    @{ match = '^ONPREM-DCHARDEN-NETLOGON-RPC-SEAL'; refs = @($RR.RPCSEAL, $RR.T_MODAUTH) },
    @{ match = '^ONPREM-DCHARDEN-NETLOGON-'; refs = @($RR.SECCHANNEL, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-MACHINE-PASSWORD-'; refs = @($RR.MACHINEPW, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-DSRM-'; refs = @($RR.FORESTREC, $RR.T_LOCALACCT, $RR.ASD) },
    @{ match = '^ONPREM-DCHARDEN-SERVER-OPERATORS-'; refs = @($RR.APPB, $RR.T_TASK, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-AUDIT-'; refs = @($RR.AUDIT, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-POWERSHELL-'; refs = @($RR.PSLOG, $RR.ASD, $RR.CIS) },
    @{ match = '^ONPREM-DCHARDEN-APPCONTROL'; refs = @($RR.APPLOCKER, $RR.CISA, $RR.EAM) },
    @{ match = '^ONPREM-DCHARDEN-'; refs = @($RR.CIS, $RR.SURFACE, $RR.BP) },
    @{ match = '^ONPREM-DCSHADOW-'; refs = @($RR.T_ROGUEDC, $RR.ASD, $RR.APPL) },
    @{ match = '^ONPREM-MAQ-'; refs = @($RR.MAQ, $RR.ASD, $RR.CISA) },
    @{ match = '^ONPREM-PREWIN2K-'; refs = @($RR.APPB, $RR.T_DISCOVERY, $RR.CISA) },
    @{ match = '^ONPREM-ANONLDAP-'; refs = @($RR.ANONLDAP, $RR.T_DISCOVERY, $RR.CIS) },
    @{ match = '^ONPREM-DSHEURISTICS-'; refs = @($RR.APPC, $RR.BP) },
    @{ match = '^ONPREM-FUNCTIONAL-LEVEL-'; refs = @($RR.FLEVEL, $RR.PROTUSERS, $RR.BP) },
    @{ match = '^ONPREM-DCDIAG-|^ONPREM-REPL-|^ONPREM-FSMO-'; refs = @($RR.REPL, $RR.BP) },
    @{ match = '^ONPREM-BACKUP-|^ONPREM-TOMBSTONE-|^ONPREM-RECYCLEBIN-'; refs = @($RR.FORESTREC, $RR.T_DESTROY, $RR.CISA) },
    @{ match = '^ONPREM-SYSVOL-FRS-|^ONPREM-SYSVOL-DFSR-'; refs = @($RR.DFSR, $RR.T_GPO) },
    @{ match = '^ONPREM-TIMESYNC-'; refs = @($RR.TIME, $RR.KERBPOL) },
    @{ match = '^ONPREM-DNS-ZONETRANSFER-|^ONPREM-DNS-INSECUREUPDATE-'; refs = @($RR.DNSUPDATE, $RR.DNS, $RR.T_DNS, $RR.CIS) },
    @{ match = '^ONPREM-DNSUPDATEPROXY-'; refs = @($RR.DHCP, $RR.DNSUPDATE, $RR.T_DNS) },
    @{ match = '^ONPREM-DNS-'; refs = @($RR.DNS, $RR.T_DNS) },
    @{ match = '^ONPREM-TOPO-'; refs = @($RR.SITES, $RR.REPL) },
    @{ match = '^ONPREM-EVT-1102|^ONPREM-EVT-104'; refs = @($RR.T_CLEARLOG, $RR.APPL, $RR.AUDIT) },
    @{ match = '^ONPREM-EVT-4719|^ONPREM-AUDITPOL-'; refs = @($RR.AUDIT, $RR.T_DISABLELOG, $RR.CISA) },
    @{ match = '^ONPREM-EVT-7045|^ONPREM-EVT-4697'; refs = @($RR.T_SERVICE, $RR.T_TASK, $RR.APPL) },
    @{ match = '^ONPREM-EVT-4794'; refs = @($RR.FORESTREC, $RR.T_LOCALACCT, $RR.APPL) },
    @{ match = '^ONPREM-EVT-4769'; refs = @($RR.T_KERBEROAST, $RR.APPL, $RR.KRBENC) },
    @{ match = '^ONPREM-EVT-4625'; refs = @($RR.T_SPRAY, $RR.APPL, $RR.LOCKOUT) },
    @{ match = '^ONPREM-EVT-'; refs = @($RR.APPL, $RR.AUDIT, $RR.ASD) }
)
function Get-RRReferences {
    param([string]$Id)
    foreach ($row in $script:referenceCatalog) {
        if ($Id -match $row.match) { return @($row.refs) }
    }
    return @($RR.BP, $RR.CISA)
}

# A check that passed. Positives are context for the application (never work items).
function Get-RRPositive {
    param([string]$Id, [string]$Title, [object]$Evidence)
    [pscustomobject]@{
        positive_id = $Id
        title = $Title
        evidence = $Evidence
    }
}

function Get-RRModuleResult {
    param([object[]]$Items, [object[]]$Findings, [string[]]$Errors, [object[]]$Positives = @(), [object]$Summary = $null)
    [pscustomobject]@{
        items = @($Items)
        findings = @($Findings)
        positives = @($Positives)
        errors = @($Errors)
        summary = $Summary
    }
}

function Get-RRSafeName {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    return [string]$Value
}

# Two names never share one id. The slug keeps only A-Z, a-z and 0-9, so two different names of one run
# (two accented names, svc_sql and svc-sql, two names in another script) can give the same slug. A name whose slug no
# other name of the run has keeps the plain slug, as before. A name whose slug another name already has gets the
# slug and the first 8 hex digits of the SHA-256 of its SID (of its lower-case name when no SID is known).
# Get-RRNonDefaultRights registers every principal of an access list before an id is built from that list, so both
# names on one object get the suffix, whichever is read first. Names are compared without case (one account).
# The collision is decided per scope, never for the whole run: the scope is the access list the id is built from
# (Get-RRNonDefaultRights makes its list the current scope) or the id family named with -Scope. A name read for
# another id family, on another object or by another module therefore never changes an id.
function Get-RRSlug {
    param([string]$Value, [string]$Scope)
    $text = ([string]$Value).Trim()
    $slug = ($text -replace '[^A-Za-z0-9]+', '-').Trim('-')
    if (-not $text) { return $slug }
    if ($null -eq $script:rrSlugNames) { $script:rrSlugNames = @{} }
    $name = $text.ToLowerInvariant()
    $listKey = ($(if ($PSBoundParameters.ContainsKey('Scope')) { [string]$Scope } else { [string]$script:rrSlugScope })).ToLowerInvariant() + '|' + $slug
    if (-not $script:rrSlugNames.ContainsKey($listKey)) { $script:rrSlugNames[$listKey] = New-Object System.Collections.ArrayList }
    if (-not $script:rrSlugNames[$listKey].Contains($name)) { [void]$script:rrSlugNames[$listKey].Add($name) }
    if ($script:rrSlugNames[$listKey].Count -le 1) { return $slug }
    $key = $name
    if ($null -ne $script:rrSlugSids -and $script:rrSlugSids.ContainsKey($name)) { $key = [string]$script:rrSlugSids[$name] }
    # the CNG-backed provider first: it is the one a server with the FIPS policy switched on allows under .NET Framework 4.7 and earlier
    $sha = $null
    try { $sha = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider } catch { $sha = [System.Security.Cryptography.SHA256]::Create() }
    try { $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($key)) } finally { $sha.Dispose() }
    $suffix = ''
    foreach ($b in $digest[0..3]) { $suffix += $b.ToString('x2') }
    return ($slug + '-' + $suffix)
}

# Makes a principal known to Get-RRSlug before an id is built from it (and its SID, when it has one).
function Register-RRSlugName {
    param([string]$Value, [string]$Sid = '', [string]$Scope)
    $text = ([string]$Value).Trim()
    if (-not $text) { return }
    $slug = ($text -replace '[^A-Za-z0-9]+', '-').Trim('-')
    $name = $text.ToLowerInvariant()
    if ($null -eq $script:rrSlugNames) { $script:rrSlugNames = @{} }
    if ($null -eq $script:rrSlugSids) { $script:rrSlugSids = @{} }
    $listKey = ($(if ($PSBoundParameters.ContainsKey('Scope')) { [string]$Scope } else { [string]$script:rrSlugScope })).ToLowerInvariant() + '|' + $slug
    if (-not $script:rrSlugNames.ContainsKey($listKey)) { $script:rrSlugNames[$listKey] = New-Object System.Collections.ArrayList }
    if (-not $script:rrSlugNames[$listKey].Contains($name)) { [void]$script:rrSlugNames[$listKey].Add($name) }
    if ($Sid -and -not $script:rrSlugSids.ContainsKey($name)) { $script:rrSlugSids[$name] = $Sid }
}

function Get-RRIso {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    try { return ([DateTime]$Value).ToUniversalTime().ToString('o') } catch { return '' }
}

# Principal names the directory grants Tier-0 control to by default. ACEs held by these are never reported.
$knownAdminPattern = '(?i)(^|\\)(SYSTEM|SELF|Enterprise Admins|Domain Admins|Administrators|CREATOR OWNER|Key Admins|Enterprise Key Admins|Schema Admins|Domain Controllers|ENTERPRISE DOMAIN CONTROLLERS|Read-only Domain Controllers|Enterprise Read-only Domain Controllers|Cloneable Domain Controllers|krbtgt|Cert Publishers|Group Policy Creator Owners)$'
$broadPrincipalPattern = '(?i)(^|\\)(Authenticated Users|Everyone|Domain Users|Domain Computers|Users|ANONYMOUS LOGON|Pre-Windows 2000 Compatible Access)$'
$exchangePattern = '(?i)(^|\\)(Exchange Trusted Subsystem|Exchange Windows Permissions|Organization Management|Exchange Servers|Exchange Enterprise Servers)$'

function Test-RRModule {
    param([string]$Name)
    return ($script:selectedModules -contains $Name)
}

# Resolves an ACE identity (NTAccount or raw SID) to a readable name; unresolvable SIDs stay as SIDs.
function Resolve-RRPrincipal {
    param([object]$Identity)
    $text = Get-RRSafeName $Identity
    if ($text -match '^S-1-\d+(-\d+)+$') {
        try { $text = ([System.Security.Principal.SecurityIdentifier]$text).Translate([System.Security.Principal.NTAccount]).Value } catch { }
    }
    return $text
}

# TCP reachability probe with a short timeout (read-only; nothing is sent).
function Test-RRPort {
    param([string]$ComputerName, [int]$Port, [int]$TimeoutMs = 1500)
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $client.EndConnect($async)
        return $true
    } catch { return $false } finally { if ($client) { $client.Close() } }
}

function Test-RRLocalHost {
    param([string]$HostName)
    if ([string]::IsNullOrWhiteSpace($HostName)) { return $false }
    if ($HostName -ieq $env:COMPUTERNAME) { return $true }
    try { if ($HostName -ieq $script:localFqdn) { return $true } } catch { }
    return ($HostName.Split('.')[0] -ieq $env:COMPUTERNAME)
}

# Registry read: local when the collector runs on that host, otherwise the Remote Registry service (read-only).
function Get-RRRegistryValue {
    param([string]$ComputerName, [string]$KeyPath, [string]$ValueName)
    try {
        if (Test-RRLocalHost $ComputerName) {
            $item = Get-ItemProperty -Path ("HKLM:\" + $KeyPath) -Name $ValueName -ErrorAction Stop
            return [pscustomobject]@{ ok = $true; value = $item.$ValueName }
        }
        $base = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $ComputerName)
        $key = $base.OpenSubKey($KeyPath)
        if ($null -eq $key) { return [pscustomobject]@{ ok = $true; value = $null } }
        return [pscustomobject]@{ ok = $true; value = $key.GetValue($ValueName, $null) }
    } catch {
        if ($_.Exception -is [System.Management.Automation.ItemNotFoundException] -or $_.Exception.Message -match 'does not exist|Property .* does not exist') { return [pscustomobject]@{ ok = $true; value = $null } }
        return [pscustomobject]@{ ok = $false; value = $null; error = $_.Exception.Message }
    }
}

# A key that does not exist has no subkeys (an empty list, as before); a read that was refused or failed
# throws, so a caller never takes a registry it could not read for one that holds nothing.
function Get-RRRegistrySubKeys {
    param([string]$ComputerName, [string]$KeyPath)
    try {
        if (Test-RRLocalHost $ComputerName) {
            return @(Get-ChildItem -Path ("HKLM:\" + $KeyPath) -ErrorAction Stop | ForEach-Object { $_.PSChildName })
        }
        $base = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $ComputerName)
        $key = $base.OpenSubKey($KeyPath)
        if ($null -eq $key) { return @() }
        return @($key.GetSubKeyNames())
    } catch {
        if ($_.Exception -is [System.Management.Automation.ItemNotFoundException] -or $_.Exception.Message -match 'does not exist|Cannot find path') { return @() }
        throw
    }
}

# Classifies one access control entry into the qualified rights that matter for Tier-0 control.
$sensitiveWriteGuids = @{
    'bf9679c0-0de6-11d0-a285-00aa003049e2' = 'member'
    '5b47d60f-6090-40b2-9f37-2a4de88f3063' = 'msDS-KeyCredentialLink'
    '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79' = 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    'f3a64788-5306-11d1-a9c5-0000f80367c1' = 'servicePrincipalName'
    'bf9679a8-0de6-11d0-a285-00aa003049e2' = 'scriptPath'
    'bf967a68-0de6-11d0-a285-00aa003049e2' = 'userAccountControl'
    'f30e3bbe-9ff0-11d1-b603-0000f80367c1' = 'gPLink'
    '00fbf30c-91fe-11d1-aebc-0000f80367c1' = 'altSecurityIdentities'
    '888eedd6-ce04-df40-b462-b8a50e41ba38' = 'msDS-GroupMSAMembership'
}
$dangerousExtendedGuids = @{
    '00299570-246d-11d0-a768-00aa006e0529' = 'Reset Password'
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes'
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes-All'
    '89e95b76-444d-4c62-991a-0facbeda640c' = 'DS-Replication-Get-Changes-In-Filtered-Set'
}
$emptyGuid = '00000000-0000-0000-0000-000000000000'
$memberGuid = 'bf9679c0-0de6-11d0-a285-00aa003049e2'
$gpoContainerClassGuid = 'f30e3bbe-9ff0-11d1-b603-0000f80367c1'
$ouClassGuid = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
function Get-RRAceRights {
    param($ace, [switch]$IncludeInherited)
    $granted = @()
    if ($ace.IsInherited -and -not $IncludeInherited) { return $granted }
    if ((Get-RRSafeName $ace.AccessControlType) -ne 'Allow') { return $granted }
    $tokens = @(([string]$ace.ActiveDirectoryRights) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $objType = ''
    try { $objType = ([string]$ace.ObjectType).ToLowerInvariant() } catch { }
    if (-not $objType) { $objType = $emptyGuid }
    if ($tokens -contains 'GenericAll') { $granted += 'GenericAll'; return $granted }
    if ($tokens -contains 'WriteDacl') { $granted += 'WriteDacl' }
    if ($tokens -contains 'WriteOwner') { $granted += 'WriteOwner' }
    if ($tokens -contains 'GenericWrite') { $granted += 'GenericWrite' }
    elseif ($tokens -contains 'WriteProperty') {
        if ($objType -eq $emptyGuid) { $granted += 'WriteProperty (all)' }
        elseif ($sensitiveWriteGuids.ContainsKey($objType)) { $granted += ('WriteProperty (' + $sensitiveWriteGuids[$objType] + ')') }
    }
    if ($tokens -contains 'Self' -and $objType -eq $memberGuid) { $granted += 'Self (member)' }
    if ($tokens -contains 'ExtendedRight') {
        if ($objType -eq $emptyGuid) { $granted += 'ExtendedRight (All)' }
        elseif ($dangerousExtendedGuids.ContainsKey($objType)) { $granted += ('ExtendedRight (' + $dangerousExtendedGuids[$objType] + ')') }
    }
    return $granted
}

# Groups a security descriptor's qualified rights by principal, skipping the default administrative set.
function Get-RRNonDefaultRights {
    param([string]$DistinguishedName, [switch]$IncludeInherited, [string]$SkipPattern = '')
    $acl = Get-Acl -Path ('AD:\' + $DistinguishedName)
    # A read that returned no descriptor throws, like a refused read: the caller names the object and records
    # no positive for it. An empty result always means the descriptor was read and holds no non-default right.
    if ($null -eq $acl) { throw "no security descriptor was returned for $DistinguishedName" }
    $byPrincipal = @{}
    $inheritedBy = @{}
    $sidOf = @{}
    foreach ($ace in $acl.Access) {
        $principal = Resolve-RRPrincipal $ace.IdentityReference
        if (-not $principal -or $principal -match $knownAdminPattern) { continue }
        if ($SkipPattern -and $principal -match $SkipPattern) { continue }
        $granted = @(Get-RRAceRights $ace -IncludeInherited:$IncludeInherited)
        if ($granted.Count -eq 0) { continue }
        if (-not $byPrincipal.ContainsKey($principal)) {
            $byPrincipal[$principal] = New-Object System.Collections.ArrayList; $inheritedBy[$principal] = $true
            # The SID is what tells two principals with one slug apart (Get-RRSlug); a name that has none is told apart by the name
            $sidText = ''
            try { $sidText = [string]$ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sidText = '' }
            if ($sidText -notmatch '^S-1-\d+(-\d+)+$') { $sidText = '' }
            $sidOf[$principal] = $sidText
        }
        foreach ($g in $granted) { if (-not $byPrincipal[$principal].Contains($g)) { [void]$byPrincipal[$principal].Add($g) } }
        if (-not $ace.IsInherited) { $inheritedBy[$principal] = $false }
    }
    $owner = ''
    try { $owner = Resolve-RRPrincipal $acl.Owner } catch { }
    # Whether inheritance is blocked on the object (AdminSDHolder-protected objects always have it blocked)
    $protected = $null
    try { if ($null -ne $acl.AreAccessRulesProtected) { $protected = [bool]$acl.AreAccessRulesProtected } } catch { }
    $rows = @()
    $script:rrSlugScope = 'acl:' + $DistinguishedName # the ids built next are built from this access list
    foreach ($principal in @($byPrincipal.Keys | Sort-Object)) {
        Register-RRSlugName $principal ([string]$sidOf[$principal])
        $rows += [pscustomobject]@{ principal = $principal; rights = (@($byPrincipal[$principal]) -join ', '); inherited = [bool]$inheritedBy[$principal]; ace_count = $byPrincipal[$principal].Count; unresolved_sid = ($principal -match '^S-1-') }
    }
    return [pscustomobject]@{ owner = $owner; entries = @($rows); inheritance_blocked = $protected }
}

# Reads events with a hard cap and a time window; returns rows with the EventData fields by name.
# A read that returns as many events as it was allowed (its cap) is a sample of the newest events, not the
# whole window. Get-RREvents keeps each such read here with the oldest event it returned, so the caller can state the
# window that was covered and claim no more than that.
$script:rrEventReadsCapped = @()
function Get-RREvents {
    param([string]$ComputerName, [string]$LogName, [int[]]$Ids, [DateTime]$Start, [int]$MaxEvents = 500, [string]$ProviderName = '', [switch]$CountById)
    $filter = @{ LogName = $LogName; Id = $Ids; StartTime = $Start }
    if ($ProviderName) { $filter['ProviderName'] = $ProviderName }
    $rows = @()
    try {
        $events = @()
        if (Test-RRLocalHost $ComputerName) { $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop) }
        else { $events = @(Get-WinEvent -ComputerName $ComputerName -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop) }
        $unread = 0
        foreach ($e in $events) {
            $data = @{}
            try {
                [xml]$x = $e.ToXml()
                if ($null -eq $x -or $x.DocumentElement.LocalName -ne 'Event') { throw 'Unreadable event XML' }
                foreach ($d in @($x.Event.EventData.Data)) { if ($null -ne $d -and $d.Name) { $data[[string]$d.Name] = [string]$d.'#text' } }
                if (-not $CountById) {
                    foreach ($field in $evRequiredFields[[int]$e.Id]) {
                        if ([string]::IsNullOrWhiteSpace([string]$data[$field])) { throw "Missing event field: $field" }
                    }
                }
            } catch { $unread++; if (-not $CountById) { continue }; $data = @{} }
            $rows += [pscustomobject]@{ id = [int]$e.Id; time = $e.TimeCreated.ToUniversalTime(); computer = $ComputerName; data = $data }
        }
    } catch {
        # Windows translates the message but not the error id, so 'no event matches' is recognised by either
        if ($_.Exception.Message -notmatch 'No events were found' -and [string]$_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw }
    }
    if ($unread -gt 0) {
        $check = $evCheckByIds[($Ids -join '/')]
        $script:evReadFailed += [pscustomobject]@{ check = $check; domain_controller = $ComputerName; parsed = $events.Count - $unread; unread = $unread }
        $script:evErrors += "$check on ${ComputerName}: $unread event(s) had unreadable event fields."
    }
    if ($MaxEvents -gt 0 -and $events.Count -ge $MaxEvents) {
        $script:rrEventReadsCapped = @($script:rrEventReadsCapped) + @([pscustomobject]@{ ids = ($Ids -join '/'); domain_controller = $ComputerName; cap = $MaxEvents; oldest_event = ($events | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated.ToUniversalTime() })
    }
    return @($rows)
}

if ($PSVersionTable.PSVersion.Major -lt 5) {
    throw 'Windows PowerShell 5.1 or later is required.'
}
if (-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core') {
    throw 'Run the collector on a domain-connected Windows system.'
}

foreach ($m in $Modules) { if ($allModules -notcontains $m) { throw "Unknown module '$m'. Known modules: $($allModules -join ', ')" } }
if ($Modules.Count -gt 0) { $script:selectedModules = @($allModules | Where-Object { $Modules -contains $_ }) }
elseif ($Mode -eq 'Quick') { $script:selectedModules = @($quickModules) }
else { $script:selectedModules = @($allModules) }

if (-not [string]::IsNullOrWhiteSpace($DomainController)) {
    $PSDefaultParameterValues['*-AD*:Server'] = $DomainController
}

Import-Module ActiveDirectory -ErrorAction Stop
$rootDse = Get-ADRootDSE
$domain = Get-ADDomain
$forest = Get-ADForest
$script:localFqdn = $env:COMPUTERNAME
try { $script:localFqdn = ([System.Net.Dns]::GetHostByName($env:COMPUTERNAME)).HostName } catch { }
$script:hostIsDc = $null
try {
    $listedDcs = @(Get-ADDomainController -Filter * -ErrorAction Stop)
    if ($listedDcs.Count -gt 0) { $script:hostIsDc = @($listedDcs | Where-Object { Test-RRLocalHost $_.HostName }).Count -gt 0 }
} catch { $script:hostIsDc = $null }
$hostRoleGap = if ($null -eq $script:hostIsDc) { 'The host role could not be determined from the list of domain controllers.' } else { $null }

$preflight = [pscustomobject]@{
    ready = $true
    powershell = [string]$PSVersionTable.PSVersion
    active_directory_module = [string](Get-Module ActiveDirectory).Version
    domain = $domain.DNSRoot
    forest = $forest.Name
    domain_controller = $rootDse.DnsHostName
    host_is_domain_controller = $script:hostIsDc
    host_role_gap = $hostRoleGap
    mode = $Mode.ToLowerInvariant()
    modules = @($script:selectedModules)
    read_only = $true
}

if ($ValidateOnly) {
    $preflight | ConvertTo-Json -Depth 5
    exit 0
}

# The per-module results live in $moduleResults, never in a variable named like the -Modules parameter:
# PowerShell variable names are not case-sensitive, so the 3.4.x '$modules' dictionary collided with [string[]]$Modules
# (the dictionary was converted to an empty string array and the first module assignment failed with 'Cannot convert
# value "ADAttackPath" to type System.Int32' on every PowerShell version). Ordered dictionaries are also always
# indexed with an explicit [string] key so Windows PowerShell 5.1 never picks the Int32 indexer for a pipeline-wrapped string.
$moduleResults = [ordered]@{}

# Shared, memoised Tier-0 membership (users in the protected groups) for modules that need it.
$script:tier0UserCache = $null
# The groups this list could not read, so a caller never takes a group that was not read for an empty one
$script:tier0GroupsUnread = @()
# the unread groups that this domain does not hold at all (a child domain has no Enterprise Admins): they have no accounts here.
# 'Cannot find' is also the answer for a group that is hidden from the account running the collector, so only a group a
# domain can lack counts as absent: the two Key Admins groups (they come with the first 2016 domain controller) and,
# outside the forest root domain, Enterprise Admins and Schema Admins. Domain Admins, Administrators and the operator
# groups are in every domain: 'cannot find' there is a group that was not read.
$script:tier0GroupsAbsent = @()
$script:tier0GroupsMayBeAbsent = @('Key Admins', 'Enterprise Key Admins')
function Get-RRTier0Users {
    if ($null -ne $script:tier0UserCache) { return $script:tier0UserCache }
    $names = @()
    $forestRootName = ([string]$forest.Name).Trim()
    if ($forestRootName -and $forestRootName -ine ([string]$domain.DNSRoot).Trim()) { $script:tier0GroupsMayBeAbsent = @('Key Admins', 'Enterprise Key Admins', 'Enterprise Admins', 'Schema Admins') }
    foreach ($g in @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'Key Admins', 'Enterprise Key Admins')) {
        try { $names += @(Get-ADGroupMember -Identity $g -Recursive | Where-Object { $_.objectClass -eq 'user' } | ForEach-Object { $_.SamAccountName }) } catch { if ($script:tier0GroupsUnread -notcontains $g) { $script:tier0GroupsUnread += $g }; if ($script:tier0GroupsMayBeAbsent -contains $g -and ($_.Exception.Message -match '(?i)cannot find an object with identity' -or $_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') -and $script:tier0GroupsAbsent -notcontains $g) { $script:tier0GroupsAbsent += $g } }
    }
    $script:tier0UserCache = @($names | Sort-Object -Unique)
    return $script:tier0UserCache
}

# Entra Connect connector accounts. The wizard creates MSOL_<12 hex> with a description that names the sync
# server ("... running on computer <SERVER> configured to synchronize to tenant ..."); a custom account is passed with
# -SyncAccount. Returns one row per account: sam, principal (DOMAIN\sam), sync_server, server_exists, server_active
# (the server's computer object has logged on within -InactiveDays) and expected (true when the account is passed
# explicitly, or when its sync server exists and is active). The tenant name from the description is never stored.
$script:entraConnectCache = $null
$script:nominatedSyncLookups = @{}
function Get-RREntraConnectAccounts {
    if ($null -ne $script:entraConnectCache) { return $script:entraConnectCache }
    $rows = @()
    $netbios = [string]$domain.NetBIOSName
    $explicit = @{}
    foreach ($s in @($SyncAccount)) { $v = [string]$s; if ($v) { $explicit[($v -replace '^.*\\', '').ToLowerInvariant()] = $true } }
    try {
        $candidates = @(Get-ADUser -LDAPFilter '(|(sAMAccountName=MSOL_*)(description=Account created by Microsoft*))' -Properties description, sAMAccountName, enabled)
    } catch { $candidates = @() }
    foreach ($name in $explicit.Keys) {
        if ($candidates | Where-Object { $_.SamAccountName -and $_.SamAccountName.ToLowerInvariant() -eq $name }) {
            $script:nominatedSyncLookups[$name] = 'found'
            continue
        }
        try {
            $nominated = Get-ADUser -Identity $name -Properties description, sAMAccountName, enabled -ErrorAction Stop
            if ($nominated -and $nominated.SamAccountName -ieq $name) { $candidates += $nominated; $script:nominatedSyncLookups[$name] = 'found' }
            elseif ($null -eq $nominated) { $script:nominatedSyncLookups[$name] = 'absent' }
            else { $script:nominatedSyncLookups[$name] = 'unread' }
        } catch {
            $absent = $_.Exception.GetType().Name -eq 'ADIdentityNotFoundException' -or $_.FullyQualifiedErrorId -match 'ADIdentityNotFoundException' -or $_.Exception.Message -match '^Cannot find an object with identity:'
            $script:nominatedSyncLookups[$name] = if ($absent) { 'absent' } else { 'unread' }
        }
    }
    foreach ($u in $candidates) {
        $sam = [string]$u.SamAccountName
        if (-not $sam) { continue }
        $desc = [string]$u.Description
        $isDefault = ($sam -match '^(?i)MSOL_[0-9a-f]{12}$') -and ($desc -match '(?i)^Account created by Microsoft (Azure Active Directory Connect|Entra Connect)')
        $isExplicit = $explicit.ContainsKey($sam.ToLowerInvariant())
        if (-not $isDefault -and -not $isExplicit) { continue }
        $server = ''
        if ($desc -match '(?i)running on computer ([^\s\.,]+)') { $server = $Matches[1] }
        $serverExists = $false
        $serverActive = $false
        if ($server) {
            try {
                $comp = Get-ADComputer -Identity $server -Properties lastLogonTimestamp, pwdLastSet, enabled -ErrorAction Stop
                $serverExists = $true
                $lastSeen = 0
                if ($comp.lastLogonTimestamp) { $lastSeen = [Math]::Max($lastSeen, [long]$comp.lastLogonTimestamp) }
                if ($comp.pwdLastSet) { $lastSeen = [Math]::Max($lastSeen, [long]$comp.pwdLastSet) }
                $serverActive = $comp.Enabled -and $lastSeen -gt 0 -and ([DateTime]::FromFileTimeUtc($lastSeen) -gt [DateTime]::UtcNow.AddDays(-1 * $InactiveDays))
            } catch { $serverExists = $false }
        }
        $rows += [pscustomobject]@{
            sam = $sam
            principal = $(if ($netbios) { "$netbios\$sam" } else { $sam })
            sync_server = $server
            server_exists = $serverExists
            server_active = $serverActive
            explicit = $isExplicit
            expected = ($isExplicit -or ($isDefault -and $serverExists -and $serverActive))
        }
    }
    $script:entraConnectCache = @($rows)
    return $script:entraConnectCache
}

$script:dcHostCache = $null
function Get-RRDomainControllers {
    if ($null -ne $script:dcHostCache) { return $script:dcHostCache }
    $script:dcHostCache = @(Get-ADDomainController -Filter * | ForEach-Object { [pscustomobject]@{ hostname = [string]$_.HostName; name = [string]$_.Name; computer_dn = [string]$_.ComputerObjectDN; is_read_only = [bool]$_.IsReadOnly; site = [string]$_.Site; roles = @($_.OperationMasterRoles | ForEach-Object { [string]$_ }) } })
    return $script:dcHostCache
}

# ---- Attack-path evidence -------------------------------------------------
if (Test-RRModule 'ADAttackPath') {
$attackItems = @()
$attackFindings = @()
$attackPositives = @()
$attackErrors = @()
try {
    # ACE classification. Only explicit (non-inherited) Allow entries held by principals outside the
    # built-in administrative set are reported, and each is named by what it actually grants  -  the attribute or
    # extended right behind the entry's object GUID  -  so the application ranks it truthfully:
    #   WriteProperty (member)                         control of the group's membership
    #   ExtendedRight (Reset Password)                 force-change-password on the object
    #   ExtendedRight (DS-Replication-Get-Changes-All) DCSync
    # Read/list/create rights and the object's own change-password right are never reported. One finding is
    # raised per principal and target with every qualified right it holds, instead of one per raw entry.
    # Returns the qualified right names one access control entry grants that matter for Tier-0 control.
    $classifyAce = {
        param($ace)
        $granted = @()
        if ($ace.IsInherited) { return $granted }
        if ((Get-RRSafeName $ace.AccessControlType) -ne 'Allow') { return $granted }
        return @(Get-RRAceRights $ace)
    }
    $targets = @(
        [pscustomobject]@{ target_label = 'AdminSDHolder'; target_dn = "CN=AdminSDHolder,CN=System,$($domain.DistinguishedName)" },
        [pscustomobject]@{ target_label = 'Domain Admins'; target_dn = (Get-ADGroup -Identity 'Domain Admins').DistinguishedName },
        [pscustomobject]@{ target_label = 'Domain Controllers OU'; target_dn = $domain.DomainControllersContainer }
    )
    $aclRows = @()
    foreach ($target in $targets) {
        $entries = @()
        $byPrincipal = @{}
        try {
            $acl = Get-Acl -Path ('AD:\' + $target.target_dn)
            foreach ($ace in $acl.Access) {
                $principal = Resolve-RRPrincipal $ace.IdentityReference
                if (-not $principal -or $principal -match $knownAdminPattern) { continue }
                $granted = @(& $classifyAce $ace)
                if ($granted.Count -eq 0) { continue }
                if (-not $byPrincipal.ContainsKey($principal)) { $byPrincipal[$principal] = New-Object System.Collections.ArrayList }
                foreach ($g in $granted) { if (-not $byPrincipal[$principal].Contains($g)) { [void]$byPrincipal[$principal].Add($g) } }
            }
            # The principals of this access list are made known first, so two of them with one slug both get the suffix
            $attackScope = 'attack:' + $target.target_dn
            foreach ($principal in @($byPrincipal.Keys)) { Register-RRSlugName $principal -Scope $attackScope }
            foreach ($principal in @($byPrincipal.Keys | Sort-Object)) {
                $rightsText = (@($byPrincipal[$principal]) -join ', ')
                $entries += [pscustomobject]@{
                    principal = $principal
                    rights = $rightsText
                    inherited = $false
                    access_type = 'Allow'
                    ace_count = $byPrincipal[$principal].Count
                }
                $principalSlug = (Get-RRSlug $principal -Scope $attackScope)
                $attackFindings += Get-RRFinding -Id ('ONPREM-ACL-001-' + $principalSlug + '-' + $target.target_label.Replace(' ', '-')) -Severity 'critical' `
                    -Title "Non-default privileged ACL: $principal on $($target.target_label)" `
                    -Description "$principal holds $rightsText on the Tier-0 object $($target.target_label). None of these entries is part of the default security descriptor." `
                    -Observed "$principal holds $rightsText on $($target.target_label) through an explicit (non-inherited) Allow entry." `
                    -Expected 'Only the default administrative principals hold write, owner, DACL or extended rights on Tier-0 objects.' `
                    -Remediation "Confirm the business owner, then remove only the unauthorized entries ($rightsText) granted to $principal on $($target.target_label)." `
                    -Verify "Run the collector again and confirm $principal no longer holds $rightsText on $($target.target_label)." `
                    -Evidence ([pscustomobject]@{ principal = $principal; target = $target.target_label; target_dn = $target.target_dn; rights = $rightsText }) `
                    -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.7')
            }
            if ($entries.Count -eq 0) { $attackPositives += Get-RRPositive -Id ('ONPREM-POS-ACL-' + $target.target_label.Replace(' ', '-')) -Title "$($target.target_label) carries only default privileged access control entries" -Evidence ([pscustomobject]@{ target = $target.target_label }) }
        } catch {
            $attackErrors += "ACL read failed for $($target.target_label): $($_.Exception.Message)"
        }
        $aclRows += [pscustomobject]@{
            target_label = $target.target_label
            target_dn = $target.target_dn
            non_default_entries = @($entries)
        }
    }
    $attackItems += [pscustomobject]@{ category = 'critical_object_acls'; data = @($aclRows) }

    $domainControllers = @(Get-RRDomainControllers | ForEach-Object { $_.computer_dn })
    $delegationRows = @()
    foreach ($computer in @(Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation, OperatingSystem, Enabled, DistinguishedName)) {
        $isDc = $domainControllers -contains $computer.DistinguishedName
        $delegationRows += [pscustomobject]@{
            sam_account_name = $computer.SamAccountName
            name = $computer.Name
            enabled = [bool]$computer.Enabled
            os = Get-RRSafeName $computer.OperatingSystem
            is_domain_controller = $isDc
            is_tier0 = $isDc
        }
        if (-not $isDc) {
            $attackFindings += Get-RRFinding -Id ('ONPREM-DELEG-001-' + $computer.ObjectGuid.Guid) -Severity 'critical' `
                -Title "Unconstrained delegation enabled on $($computer.Name)" `
                -Description 'A non-domain-controller computer can receive reusable Kerberos credentials.' `
                -Observed "$($computer.Name) (enabled=$([bool]$computer.Enabled)) is trusted for unconstrained delegation." `
                -Expected 'Only domain controllers are trusted for unconstrained delegation.' `
                -Remediation "Replace unconstrained delegation on $($computer.Name) with resource-based constrained delegation after application-owner validation." `
                -Verify "Run the collector again and confirm TrustedForDelegation is false on $($computer.Name)." `
                -Evidence ([pscustomobject]@{ computer = $computer.SamAccountName; trusted_for_delegation = $true }) `
                -Controls @('AC.L2-3.1.1', 'IA.L2-3.5.3')
        }
    }
    $attackItems += [pscustomobject]@{ category = 'unconstrained_delegation'; data = @($delegationRows) }
    if (@($delegationRows | Where-Object { -not $_.is_domain_controller }).Count -eq 0) { $attackPositives += Get-RRPositive -Id 'ONPREM-POS-DELEG-001' -Title 'No non-domain-controller computer is trusted for unconstrained delegation' -Evidence ([pscustomobject]@{ computers_checked = $delegationRows.Count }) }

    # The RBCD descriptor is resolved to its principals (read-only), so the application can draw the real edge.
    $rbcdRows = @()
    foreach ($computer in @(Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -Properties 'msDS-AllowedToActOnBehalfOfOtherIdentity')) {
        $allowed = @()
        $principalsComplete = $true
        try {
            $sd = $computer.'msDS-AllowedToActOnBehalfOfOtherIdentity'
            if ($null -eq $sd) { throw 'Descriptor unavailable' }
            if ($sd -is [System.DirectoryServices.ActiveDirectorySecurity]) {
                foreach ($ace in $sd.Access) {
                    if ((Get-RRSafeName $ace.AccessControlType) -ne 'Allow') { continue }
                    $name = Resolve-RRPrincipal $ace.IdentityReference
                    if ($name) { $allowed += $name } else { $principalsComplete = $false }
                }
            } else {
                $raw = New-Object System.Security.AccessControl.RawSecurityDescriptor(([byte[]]$sd), 0)
                if ($null -eq $raw.DiscretionaryAcl) { throw 'Missing discretionary access list' }
                foreach ($ace in $raw.DiscretionaryAcl) {
                    try {
                        $name = Resolve-RRPrincipal ([string]$ace.SecurityIdentifier)
                        if ($name) { $allowed += $name } else { $principalsComplete = $false }
                    } catch { $principalsComplete = $false }
                }
            }
        } catch { $principalsComplete = $false }
        if (-not $principalsComplete) { $attackErrors += "$($computer.Name): the delegation descriptor or its principal list could not be read completely." }
        $allowed = @($allowed | Sort-Object -Unique)
        $rbcdRows += [pscustomobject]@{
            sam_account_name = $computer.SamAccountName
            name = $computer.Name
            object_class = 'computer'
            is_domain_controller = $domainControllers -contains $computer.DistinguishedName
            principals_read = $principalsComplete
            confirmed_principal_count = $allowed.Count
            principal_count = if ($principalsComplete) { $allowed.Count } else { $null }
            allowed_principals = @($allowed | Select-Object -First 25)
        }
        if ($allowed.Count -eq 0) { continue }
        $broad = @($allowed | Where-Object { $_ -match $broadPrincipalPattern })
        $sev = $(if ($broad.Count -gt 0 -or ($domainControllers -contains $computer.DistinguishedName)) { 'critical' } else { 'high' })
        $attackFindings += Get-RRFinding -Id ('ONPREM-RBCD-001-' + $computer.ObjectGuid.Guid) -Severity $sev `
            -Title "Resource-based constrained delegation is configured on $($computer.Name)" `
            -Description $(if ($allowed.Count -gt 0) { "The following principals can impersonate any user to $($computer.Name): $($allowed -join ', ')." } else { 'The target has an RBCD security descriptor; principal resolution requires an administrator review.' }) `
            -Observed "msDS-AllowedToActOnBehalfOfOtherIdentity on $($computer.Name) allows: $(if ($allowed.Count -gt 0) { $allowed -join ', ' } else { '(unresolved)' })" `
            -Expected 'RBCD is configured only for an approved application dependency and never for broad groups or on domain controllers.' `
            -Remediation "Resolve the RBCD descriptor on $($computer.Name) and remove principals that do not have an approved application dependency." `
            -Verify "Run the collector again and confirm only approved principals remain, or the RBCD attribute is absent." `
            -Evidence ([pscustomobject]@{ target = $computer.SamAccountName; descriptor_present = $true; allowed_principals = @($allowed | Select-Object -First 25); broad_principals = @($broad) }) `
            -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.5')
    }
    $attackItems += [pscustomobject]@{ category = 'rbcd_entries'; data = @($rbcdRows) }

    $kerbRows = @()
    foreach ($user in @(Get-ADUser -LDAPFilter '(&(servicePrincipalName=*)(!(objectClass=computer)))' -Properties ServicePrincipalName, Enabled, AdminCount, PasswordLastSet)) {
        if (-not $user.Enabled) { continue }
        $kerbRows += [pscustomobject]@{
            sam_account_name = $user.SamAccountName
            service_principal_names = @($user.ServicePrincipalName | Select-Object -First 25)
            is_tier0 = [int]$user.AdminCount -eq 1
            password_last_set = Get-RRIso $user.PasswordLastSet
        }
        $attackFindings += Get-RRFinding -Id ('ONPREM-KERB-001-' + $user.ObjectGuid.Guid) -Severity $(if ([int]$user.AdminCount -eq 1) { 'critical' } else { 'high' }) `
            -Title "Kerberoastable account: $($user.SamAccountName)" `
            -Description 'An enabled user account has one or more SPNs and its service ticket can be attacked offline.' `
            -Observed "$($user.SamAccountName) is enabled, carries $(@($user.ServicePrincipalName).Count) SPN(s)$(if ([int]$user.AdminCount -eq 1) { ' and is Tier 0 (adminCount=1)' }); password last set $(Get-RRIso $user.PasswordLastSet)." `
            -Expected 'Service principal names belong to group managed service accounts or to accounts with long random passwords and AES-only keys.' `
            -Remediation "Convert $($user.SamAccountName) to a gMSA where supported; otherwise rotate to a long random password and remove unnecessary SPNs." `
            -Verify "Run the collector again and confirm the account is a gMSA, disabled, or no longer has unnecessary SPNs." `
            -Evidence ([pscustomobject]@{ account = $user.SamAccountName; spn_count = @($user.ServicePrincipalName).Count; is_tier0 = ([int]$user.AdminCount -eq 1) }) `
            -Controls @('IA.L2-3.5.7', 'IA.L2-3.5.8')
    }
    $attackItems += [pscustomobject]@{ category = 'kerberoastable_accounts'; data = @($kerbRows) }
    if ($kerbRows.Count -eq 0) { $attackPositives += Get-RRPositive -Id 'ONPREM-POS-KERB-001' -Title 'No enabled user account carries a service principal name' -Evidence ([pscustomobject]@{ accounts = 0 }) }

    $asrepRows = @()
    foreach ($user in @(Get-ADUser -LDAPFilter '(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' -Properties Enabled)) {
        if (-not $user.Enabled) { continue }
        $asrepRows += [pscustomobject]@{ sam_account_name = $user.SamAccountName }
        $attackFindings += Get-RRFinding -Id ('ONPREM-ASREP-001-' + $user.ObjectGuid.Guid) -Severity 'high' `
            -Title "Kerberos pre-authentication disabled: $($user.SamAccountName)" `
            -Description 'The account is susceptible to offline AS-REP password attacks.' `
            -Observed "$($user.SamAccountName) is enabled and has DONT_REQ_PREAUTH set." `
            -Expected 'Every enabled account requires Kerberos pre-authentication.' `
            -Remediation "Require Kerberos pre-authentication for $($user.SamAccountName), then rotate the password." `
            -Verify "Run the collector again and confirm $($user.SamAccountName) is absent from AS-REP-roastable accounts." `
            -Evidence ([pscustomobject]@{ account = $user.SamAccountName; preauthentication_required = $false }) `
            -Controls @('IA.L2-3.5.2', 'IA.L2-3.5.7')
    }
    $attackItems += [pscustomobject]@{ category = 'asrep_roastable_accounts'; data = @($asrepRows) }
    if ($asrepRows.Count -eq 0) { $attackPositives += Get-RRPositive -Id 'ONPREM-POS-ASREP-001' -Title 'Every enabled account requires Kerberos pre-authentication' -Evidence ([pscustomobject]@{ accounts = 0 }) }

    $sidHistoryRows = @()
    foreach ($user in @(Get-ADUser -LDAPFilter '(sIDHistory=*)' -Properties SIDHistory, Enabled)) {
        $sidHistoryRows += [pscustomobject]@{ sam_account_name = $user.SamAccountName; enabled = [bool]$user.Enabled; sid_history_count = @($user.SIDHistory).Count }
        $attackFindings += Get-RRFinding -Id ('ONPREM-SIDHISTORY-001-' + $user.ObjectGuid.Guid) -Severity 'high' `
            -Title "SIDHistory remains on $($user.SamAccountName)" `
            -Description 'SIDHistory can preserve legacy privileges and create a hidden escalation path.' `
            -Observed "$($user.SamAccountName) carries $(@($user.SIDHistory).Count) sIDHistory value(s)." `
            -Expected 'No account carries sIDHistory once a migration is complete.' `
            -Remediation "Validate migration dependencies and remove obsolete SIDHistory values from $($user.SamAccountName) under change control." `
            -Verify "Run the collector again and confirm only explicitly approved migration SIDHistory remains." `
            -Evidence ([pscustomobject]@{ account = $user.SamAccountName; sid_history_count = @($user.SIDHistory).Count }) `
            -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.4')
    }
    $attackItems += [pscustomobject]@{ category = 'sid_history_accounts'; data = @($sidHistoryRows) }
    if ($sidHistoryRows.Count -eq 0) { $attackPositives += Get-RRPositive -Id 'ONPREM-POS-SIDHISTORY-001' -Title 'No account carries sIDHistory' -Evidence ([pscustomobject]@{ accounts = 0 }) }

    # This version does not infer msDS-KeyCredentialLink writers without a complete schema-aware ACL
    # evaluation. An empty category is explicit and prevents fabricated attack-path edges.
    $attackItems += [pscustomobject]@{ category = 'shadow_credentials_exposure'; data = @() }
} catch {
    $attackErrors += $_.Exception.Message
}
$moduleResults['ADAttackPath'] = Get-RRModuleResult -Items $attackItems -Findings $attackFindings -Errors $attackErrors -Positives $attackPositives
}

# ---- Tier-0 membership ----------------------------------------------------
if (Test-RRModule 'ADTier0') {
$tierItems = @()
$tierFindings = @()
$tierPositives = @()
$tierErrors = @()
try {
    $tierGroups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators')
    $membership = @()
    # A group that could not be read is a named gap: the checks that speak for it record no positive
    $tierGroupsUnread = @()
    foreach ($groupName in $tierGroups) {
        try {
            $group = Get-ADGroup -Identity $groupName
            foreach ($member in @(Get-ADGroupMember -Identity $group -Recursive)) {
                $membership += [pscustomobject]@{
                    group = $groupName
                    member = $member.SamAccountName
                    object_class = $member.ObjectClass
                    distinguished_name = $member.DistinguishedName
                }
            }
        } catch {
            $tierErrors += "Tier-0 group read failed for ${groupName}: $($_.Exception.Message)"
            $tierGroupsUnread += $groupName
        }
    }
    # the shared Tier-0 list reads the same groups again (and the operator groups); what it could not read counts here too
    $null = Get-RRTier0Users
    foreach ($g in @($script:tier0GroupsUnread)) {
        if ($tierGroups -contains $g -and $tierGroupsUnread -notcontains $g) { $tierGroupsUnread += $g; $tierErrors += "Tier-0 group read failed for ${g}: its members could not be listed for the shared Tier-0 account list" }
    }
    $tierItems += [pscustomobject]@{ category = 'privileged_group_membership'; data = @($membership | Select-Object -First 500) }

    # Who holds Tier 0 today is a finding in its own right (the application lists every holder), not only
    # a denominator: a wide Domain Admins group is the single biggest on-prem blast-radius decision.
    $holders = @($membership | Where-Object { $_.object_class -eq 'user' } | Select-Object -ExpandProperty member -Unique)
    $daHolders = @($membership | Where-Object { $_.group -eq 'Domain Admins' -and $_.object_class -eq 'user' } | Select-Object -ExpandProperty member -Unique)
    $eaHolders = @($membership | Where-Object { $_.group -eq 'Enterprise Admins' -and $_.object_class -eq 'user' } | Select-Object -ExpandProperty member -Unique)
    if ($holders.Count -gt 0) {
        # A group that was not read is said to be not read, never counted as 0; the count is then a floor,
        # and the severity is the one the groups that were read give (a failed read does not raise it).
        $holderLead = if ($tierGroupsUnread.Count -gt 0) { "At least $($holders.Count)" } else { "$($holders.Count)" }
        $daText = if ($tierGroupsUnread -contains 'Domain Admins') { 'Domain Admins not read' } else { "$($daHolders.Count) Domain Admins" }
        $eaText = if ($tierGroupsUnread -contains 'Enterprise Admins') { 'Enterprise Admins not read' } else { "$($eaHolders.Count) Enterprise Admins" }
        $daInText = if ($tierGroupsUnread -contains 'Domain Admins') { 'Domain Admins not read' } else { "$($daHolders.Count) in Domain Admins" }
        $eaInText = if ($tierGroupsUnread -contains 'Enterprise Admins') { 'Enterprise Admins not read' } else { "$($eaHolders.Count) in Enterprise Admins" }
        $holderSeverity = if ($daHolders.Count -gt 5 -or $eaHolders.Count -gt 2) { 'high' } elseif ($daHolders.Count -gt 2) { 'medium' } else { 'low' }
        $tierFindings += Get-RRFinding -Id 'ONPREM-TIER0-HOLDERS-001' -Severity $holderSeverity `
            -Title "$holderLead account(s) hold Tier-0 membership ($daText, $eaText)" `
            -Description 'Every account in Domain Admins, Enterprise Admins, Schema Admins or the built-in Administrators group can take over the forest; each one is a standing path to Tier 0 and a target for credential theft.' `
            -Observed "$holderLead user account(s) hold membership in a Tier-0 group ($daInText, $eaInText).$(if ($tierGroupsUnread.Count -gt 0) { " Not read: $($tierGroupsUnread -join ', '); the severity reflects only the groups that were read." })" `
            -Expected 'Standing Tier-0 membership is limited to a small set of dedicated administrative accounts (Enterprise Admins and Schema Admins normally empty).' `
            -Remediation 'Reduce standing Tier-0 membership to the smallest set of dedicated administrative accounts (no daily-use accounts), move break-glass accounts to a monitored process, and consider just-in-time elevation.' `
            -Verify 'Run the collector again and confirm the holder list contains only approved, dedicated administrative accounts.' `
            -Evidence ([pscustomobject]@{ holders = @($holders | Select-Object -First 50); domain_admins = @($daHolders | Select-Object -First 50); enterprise_admins = @($eaHolders | Select-Object -First 50); schema_admins = @($membership | Where-Object { $_.group -eq 'Schema Admins' } | Select-Object -ExpandProperty member -Unique | Select-Object -First 50) }) `
            -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.6', 'AC.L2-3.1.7')
    }
    if ($eaHolders.Count -eq 0 -and $tierGroupsUnread -notcontains 'Enterprise Admins') { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-TIER0-EA' -Title 'Enterprise Admins has no standing user members' -Evidence ([pscustomobject]@{ enterprise_admins = 0 }) }
    $saHolders = @($membership | Where-Object { $_.group -eq 'Schema Admins' -and $_.object_class -eq 'user' })
    if ($saHolders.Count -eq 0) { if ($tierGroupsUnread -notcontains 'Schema Admins') { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-TIER0-SA' -Title 'Schema Admins has no standing user members' -Evidence ([pscustomobject]@{ schema_admins = 0 }) } }
    else {
        # Schema Admins is needed only while a schema change is being made; Microsoft recommends it stays empty.
        $tierFindings += Get-RRFinding -Id 'ONPREM-TIER0-SCHEMA-ADMINS-001' -Severity 'medium' `
            -Title "Schema Admins has $($saHolders.Count) standing member(s)" `
            -Description 'A Schema Admins member can change the forest schema (new attributes, changed defaults, altered security descriptors on every object class); the change is forest-wide and irreversible. The group has no day-to-day purpose, so standing membership is pure exposure.' `
            -Observed "Schema Admins members: $(@($saHolders | Select-Object -First 10 -ExpandProperty member) -join ', ')" -Expected 'Schema Admins is empty except during an approved schema change.' `
            -Remediation "1) Confirm no schema change is scheduled.`n2) In Active Directory Users and Computers open Users > Schema Admins > Members and remove every account.`n3) Document the add and remove procedure for the next schema update.`n4) Verify (read-only): Get-ADGroupMember 'Schema Admins' returns nothing." `
            -Verify 'Run the collector again and confirm Schema Admins has no members.' `
            -Evidence ([pscustomobject]@{ accounts = @($saHolders | Select-Object -First 50 -ExpandProperty member) }) -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.7')
    }
    # Computers, managed service accounts and foreign principals inside Tier-0 groups: a server or gMSA that is a
    # Domain Admin hands domain control to whoever controls that host or service.
    try {
        $nonUser = @($membership | Where-Object { $_.object_class -ne 'user' -and $_.object_class -ne 'group' } | Select-Object -First 200)
        $tierItems += [pscustomobject]@{ category = 'tier0_non_user_members'; data = @($nonUser) }
        if ($nonUser.Count -gt 0) {
            $tierFindings += Get-RRFinding -Id 'ONPREM-TIER0-NONUSER-MEMBER-001' -Severity 'high' `
                -Title "$($nonUser.Count) non-user object(s) (computers, service accounts or foreign principals) hold Tier-0 membership" `
                -Description 'A computer account, group managed service account or cross-forest principal in Domain Admins, Enterprise Admins, Schema Admins or Administrators means domain control follows that host or service: local administrator on the server, the service process, or the trusted forest is enough.' `
                -Observed ((@($nonUser | Select-Object -First 10 | ForEach-Object { "$($_.member) ($($_.object_class)) in $($_.group)" })) -join '; ') -Expected 'Tier-0 groups contain only dedicated administrative user accounts.' `
                -Remediation "1) Identify why each listed object was added (installer, legacy product, migration).`n2) Replace the membership with a scoped delegation (for example read rights on the OU the product manages) and remove the object from the group.`n3) Verify (read-only): Get-ADGroupMember 'Domain Admins' -Recursive | Where-Object objectClass -ne 'user' returns nothing." `
                -Verify 'Run the collector again and confirm no computer, service account or foreign principal holds Tier-0 membership.' `
                -Evidence ([pscustomobject]@{ accounts = @($nonUser | Select-Object -First 50 | ForEach-Object { $_.member }); memberships = @($nonUser | Select-Object -First 50) }) -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.7')
        } elseif ($tierGroupsUnread.Count -eq 0) { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-TIER0-NONUSER' -Title 'Only user accounts hold Tier-0 membership' -Evidence ([pscustomobject]@{ memberships = $membership.Count }) }
    } catch { $tierErrors += "non-user Tier-0 member review failed: $($_.Exception.Message)" }
    # Operator groups are Tier 0 in practice (Backup Operators can read the NTDS database; Account Operators manage most accounts).
    $operatorGroups = @('Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins')
    $operatorRows = @()
    $operatorUnread = @()
    $operatorAbsent = @()
    foreach ($og in $operatorGroups) {
        try { foreach ($m in @(Get-ADGroupMember -Identity $og -Recursive)) { $operatorRows += [pscustomobject]@{ group = $og; member = $m.SamAccountName; object_class = $m.ObjectClass } } } catch {
            # A domain whose DNS is not hosted on its domain controllers has no DnsAdmins group: absent, not a gap
            # (as for the group objects in ADAcl section 3)
            if ($og -eq 'DnsAdmins' -and ($_.Exception.Message -match '(?i)cannot find an object with identity' -or $_.Exception.GetType().Name -eq 'ADIdentityNotFoundException')) { $operatorAbsent += $og }
            else { $tierErrors += "operator group read failed for ${og}: $($_.Exception.Message)"; $operatorUnread += $og }
        }
    }
    foreach ($g in @($script:tier0GroupsUnread)) {
        if ($operatorGroups -contains $g -and $operatorUnread -notcontains $g) { $operatorUnread += $g; $tierErrors += "operator group read failed for ${g}: its members could not be listed for the shared Tier-0 account list" }
    }
    $tierItems += [pscustomobject]@{ category = 'operator_group_membership'; data = @($operatorRows | Select-Object -First 200) }
    if ($operatorRows.Count -gt 0) {
        $tierFindings += Get-RRFinding -Id 'ONPREM-TIER0-OPERATORS-001' -Severity 'high' `
            -Title "$($operatorRows.Count) membership(s) in operator groups that are Tier 0 in practice" `
            -Description 'Account Operators, Backup Operators, Server Operators, Print Operators and DnsAdmins each provide a documented route to domain control; Microsoft recommends they stay empty.' `
            -Observed "$($operatorRows.Count) membership(s) across $(@($operatorRows | Select-Object -ExpandProperty group -Unique) -join ', ')." `
            -Expected 'The operator groups and DnsAdmins are empty.' `
            -Remediation 'Remove members from the operator groups and delegate the specific task (backup, DNS, printing) through scoped permissions or a tiered administration model instead.' `
            -Verify 'Run the collector again and confirm every operator group is empty.' `
            -Evidence ([pscustomobject]@{ memberships = @($operatorRows | Select-Object -First 50) }) -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.7')
    } elseif ($operatorUnread.Count -eq 0) { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-TIER0-OPERATORS' -Title 'Operator groups (Account, Backup, Server, Print Operators, DnsAdmins) are empty' -Evidence ([pscustomobject]@{ groups = @($operatorGroups); groups_absent = @($operatorAbsent) }) }
    # AdminCount=1 on accounts no longer in a protected group: AdminSDHolder leaves them with a non-inheriting ACL and
    # often with lingering privilege ("orphaned AdminCount").
    try {
        # With a protected group unread, an account that carries adminCount=1 cannot be told from a current
        # member of that group: no account is reported and no positive is recorded (the catch below names the gap).
        $adminCountUnread = @($tierGroupsUnread) + @($operatorUnread | Where-Object { $_ -ne 'DnsAdmins' }) # DnsAdmins is not AdminSDHolder-protected
        if ($adminCountUnread.Count -gt 0) { throw "the members of $($adminCountUnread -join ', ') could not be listed, so an account that carries adminCount=1 cannot be told from a current member; no account is reported" }
        $protectedNames = @($membership | Select-Object -ExpandProperty member -Unique) + @($operatorRows | Select-Object -ExpandProperty member -Unique)
        $orphans = @(Get-ADUser -LDAPFilter '(adminCount=1)' -Properties Enabled | Where-Object { $_.Enabled -and $_.SamAccountName -ne 'krbtgt' -and ($protectedNames -notcontains $_.SamAccountName) } | Select-Object -ExpandProperty SamAccountName)
        $tierItems += [pscustomobject]@{ category = 'admincount_orphans'; data = @($orphans | Select-Object -First 200 | ForEach-Object { [pscustomobject]@{ sam_account_name = $_ } }) }
        if ($orphans.Count -gt 0) {
            $tierFindings += Get-RRFinding -Id 'ONPREM-ADMINCOUNT-001' -Severity 'medium' `
                -Title "$($orphans.Count) account(s) carry adminCount=1 without current Tier-0 membership" `
                -Description 'These accounts were privileged once; their ACLs no longer inherit and they are frequently still trusted by scripts, delegations or group nesting that the directory does not show as Tier 0.' `
                -Observed "$($orphans.Count) enabled account(s) have adminCount=1 but are not members of a protected group." `
                -Expected 'adminCount=1 only on current members of protected groups.' `
                -Remediation 'Review each account; if it is no longer administrative, clear adminCount, re-enable ACL inheritance and remove leftover delegations.' `
                -Verify 'Run the collector again and confirm no enabled account outside the protected groups carries adminCount=1.' `
                -Evidence ([pscustomobject]@{ accounts = @($orphans | Select-Object -First 50) }) -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.1')
        } else { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-ADMINCOUNT' -Title 'No stale adminCount=1 accounts outside the protected groups' -Evidence ([pscustomobject]@{ accounts = 0 }) }
    } catch { $tierErrors += "adminCount review failed: $($_.Exception.Message)" }

    # krbtgt password age  -  an old krbtgt secret is a golden-ticket persistence risk (rotate ~ every 180 days).
    try {
        $krbtgt = Get-ADUser -Identity 'krbtgt' -Properties PasswordLastSet
        $krbtgtAgeDays = if ($krbtgt.PasswordLastSet) { [int]([DateTime]::UtcNow - $krbtgt.PasswordLastSet.ToUniversalTime()).TotalDays } else { -1 }
        $tierItems += [pscustomobject]@{ category = 'krbtgt_password_age'; data = @([pscustomobject]@{ password_last_set = (Get-RRIso $krbtgt.PasswordLastSet); age_days = $krbtgtAgeDays }) }
        if ($krbtgtAgeDays -ge 180 -or $krbtgtAgeDays -lt 0) {
            $tierFindings += Get-RRFinding -Id 'ONPREM-KRBTGT-001' -Severity 'high' `
                -Title "krbtgt password age is $krbtgtAgeDays days" `
                -Description 'The krbtgt account secret has not been rotated recently; a compromised secret enables long-lived golden-ticket forgery.' `
                -Observed "krbtgt PasswordLastSet is $(Get-RRIso $krbtgt.PasswordLastSet) ($krbtgtAgeDays days ago)." `
                -Expected 'The krbtgt password is rotated at least every 180 days (twice, with replication between rotations).' `
                -Remediation 'Rotate the krbtgt password twice (with replication convergence between rotations) using the approved Microsoft procedure, then re-run the collector.' `
                -Verify 'Run the collector again and confirm the krbtgt password age is below 180 days.' `
                -Evidence ([pscustomobject]@{ age_days = $krbtgtAgeDays }) -Controls @('IA.L2-3.5.7', 'AC.L2-3.1.1')
        } else { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-KRBTGT' -Title "krbtgt password was rotated $krbtgtAgeDays days ago (under 180)" -Evidence ([pscustomobject]@{ age_days = $krbtgtAgeDays }) }
    } catch {
        $tierErrors += "krbtgt read failed: $($_.Exception.Message)"
    }

    # Protected Users / delegation-sensitive coverage for Tier-0 users  -  Tier-0 members that are neither in the
    # Protected Users group nor flagged "account is sensitive and cannot be delegated" can be delegated/abused.
    try {
        $protectedMembers = @()
        $protectionGroupRead = $true
        try { $protectedMembers = @(Get-ADGroupMember -Identity 'Protected Users' -Recursive | ForEach-Object { $_.SamAccountName }) } catch { $protectionGroupRead = $false; $tierErrors += 'Protected Users: group members could not be read.' }
        $tier0Users = @($membership | Where-Object { $_.object_class -eq 'user' } | Select-Object -ExpandProperty member -Unique)
        $unprotected = @()
        # The same per-account read also feeds the inactivity, password-age, mailbox and silo checks below
        # (capped at 200 Tier-0 users; a larger set is itself the finding ONPREM-TIER0-HOLDERS-001).
        $tier0Detail = @()
        $detailsComplete = $tier0Users.Count -le 200
        if (-not $detailsComplete) { $tierErrors += "Tier-0 account fields were reviewed for the first 200 of $($tier0Users.Count) listed users." }
        $tier0Cutoff = [DateTime]::UtcNow.AddDays(-1 * $InactiveDays)
        $tier0YearAgo = [DateTime]::UtcNow.AddDays(-365)
        foreach ($sam in @($tier0Users | Select-Object -First 200)) {
            try {
                $u = Get-ADUser -Identity $sam -Properties AccountNotDelegated, MemberOf, Enabled, LastLogonDate, PasswordLastSet, mail, 'msDS-AssignedAuthNPolicySilo', 'msDS-AssignedAuthNPolicy'
                if ($null -eq $u -or $null -eq $u.Enabled) { throw 'missing account' }
                if (-not $u.Enabled) { continue }
                $inProtected = $protectedMembers -contains $sam
                $notDelegated = [bool]$u.AccountNotDelegated
                if ($protectionGroupRead -and -not $inProtected -and -not $notDelegated) {
                    $unprotected += [pscustomobject]@{ sam_account_name = $sam; in_protected_users = $inProtected; account_not_delegated = $notDelegated }
                }
                $tier0Detail += [pscustomobject]@{
                    sam_account_name = $sam
                    last_logon = (Get-RRIso $u.LastLogonDate)
                    inactive = ((-not $u.LastLogonDate) -or ($u.LastLogonDate.ToUniversalTime() -lt $tier0Cutoff))
                    password_last_set = (Get-RRIso $u.PasswordLastSet)
                    password_over_365_days = ([bool]$u.PasswordLastSet -and $u.PasswordLastSet.ToUniversalTime() -lt $tier0YearAgo)
                    mail = (Get-RRSafeName $u.mail)
                    authn_policy_silo = (Get-RRSafeName $u.'msDS-AssignedAuthNPolicySilo')
                    authn_policy = (Get-RRSafeName $u.'msDS-AssignedAuthNPolicy')
                }
            } catch { $detailsComplete = $false; $tierErrors += "Tier-0 user ${sam}: account fields could not be read." }
        }
        $tierItems += [pscustomobject]@{ category = 'tier0_delegation_protection'; data = @($unprotected | Select-Object -First 200) }
        $tierItems += [pscustomobject]@{ category = 'protected_users_membership'; data = @($protectedMembers | Select-Object -First 200 | ForEach-Object { [pscustomobject]@{ sam_account_name = $_ } }) }
        if ($unprotected.Count -gt 0) {
            $tierFindings += Get-RRFinding -Id 'ONPREM-PROTUSERS-001' -Severity 'high' `
                -Title "$($unprotected.Count) Tier-0 account(s) lack delegation protection" `
                -Description 'Privileged accounts are neither in the Protected Users group nor flagged "account is sensitive and cannot be delegated," so they can be exposed through delegation.' `
                -Observed "$($unprotected.Count) of $($tier0Users.Count) Tier-0 user(s) are outside Protected Users and not marked sensitive: $(@($unprotected | Select-Object -First 10 -ExpandProperty sam_account_name) -join ', ')" `
                -Expected 'Every Tier-0 user is in Protected Users (or at least marked "account is sensitive and cannot be delegated").' `
                -Remediation 'Add validated Tier-0 accounts to Protected Users and/or set "Account is sensitive and cannot be delegated," after confirming no service dependency.' `
                -Verify 'Run the collector again and confirm every Tier-0 account is protected from delegation.' `
                -Evidence ([pscustomobject]@{ unprotected_count = $unprotected.Count; accounts = @($unprotected | Select-Object -First 25 -ExpandProperty sam_account_name) }) `
                -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.1')
        } elseif ($tier0Users.Count -gt 0 -and $tierGroupsUnread.Count -eq 0 -and $detailsComplete -and $protectionGroupRead) { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-PROTUSERS' -Title 'Every enabled Tier-0 user is protected from delegation (Protected Users or sensitive flag)' -Evidence ([pscustomobject]@{ tier0_users = $tier0Users.Count; protected_users_members = $protectedMembers.Count }) }

        # Tier-0 account hygiene: inactive admins, admins with year-old passwords, admins that double as mailboxes
        $tierItems += [pscustomobject]@{ category = 'tier0_account_hygiene'; data = @($tier0Detail) }
        $tier0Inactive = @($tier0Detail | Where-Object { $_.inactive })
        if ($tier0Inactive.Count -gt 0) {
            $tierFindings += Get-RRFinding -Id 'ONPREM-TIER0-INACTIVE-001' -Severity 'medium' `
                -Title "$($tier0Inactive.Count) enabled Tier-0 account(s) have not logged on in $InactiveDays days" `
                -Description 'An administrative account nobody uses is an administrative account nobody watches: its password never rotates, a logon from it raises no eyebrows, and it is the account a former administrator or an old script still knows.' `
                -Observed ((@($tier0Inactive | Select-Object -First 10 | ForEach-Object { "$($_.sam_account_name) (last logon $(if ($_.last_logon) { $_.last_logon.Substring(0, 10) } else { 'never' }))" })) -join ', ') -Expected "Every enabled Tier-0 account has logged on within $InactiveDays days, or is a documented break-glass account." `
                -Remediation "1) Confirm with the owner whether each listed account is still required.`n2) Disable the ones that are not (do not delete yet) and remove them from the privileged groups.`n3) Document the remaining ones as break-glass accounts with a sealed password and an alert on logon.`n4) Verify (read-only): Get-ADUser <account> -Properties LastLogonDate, Enabled." `
                -Verify 'Run the collector again and confirm no enabled Tier-0 account is inactive, apart from documented break-glass accounts.' `
                -Evidence ([pscustomobject]@{ accounts = @($tier0Inactive | Select-Object -First 50 -ExpandProperty sam_account_name) }) -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.5')
        } elseif ($tier0Detail.Count -gt 0 -and $tierGroupsUnread.Count -eq 0 -and $detailsComplete) { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-TIER0-INACTIVE' -Title "Every enabled Tier-0 account has logged on within $InactiveDays days" -Evidence ([pscustomobject]@{ tier0_users = $tier0Detail.Count }) }
        $tier0OldPw = @($tier0Detail | Where-Object { $_.password_over_365_days })
        if ($tier0OldPw.Count -gt 0) {
            $tierFindings += Get-RRFinding -Id 'ONPREM-TIER0-OLDPASSWORD-001' -Severity 'medium' `
                -Title "$($tier0OldPw.Count) Tier-0 account(s) have a password older than one year" `
                -Description 'A Domain Admin password that has not changed in a year has outlived every laptop, backup and password manager export that ever held it; if it leaked, it is still valid.' `
                -Observed ((@($tier0OldPw | Select-Object -First 10 | ForEach-Object { "$($_.sam_account_name) ($($_.password_last_set.Substring(0, 10)))" })) -join ', ') -Expected 'Tier-0 passwords are rotated at least yearly (or the account uses smart-card / passwordless sign-in).' `
                -Remediation "1) Apply a fine-grained password policy to the Tier-0 groups with a maximum password age of 365 days or less.`n2) Have each listed administrator rotate now, from a privileged access workstation.`n3) Verify (read-only): Get-ADUser <account> -Properties PasswordLastSet." `
                -Verify 'Run the collector again and confirm no Tier-0 account has a password older than one year.' `
                -Evidence ([pscustomobject]@{ accounts = @($tier0OldPw | Select-Object -First 50 -ExpandProperty sam_account_name) }) -Controls @('IA.L2-3.5.7', 'IA.L2-3.5.8')
        } elseif ($tier0Detail.Count -gt 0 -and $tierGroupsUnread.Count -eq 0 -and $detailsComplete) { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-TIER0-OLDPASSWORD' -Title 'No Tier-0 account has a password older than one year' -Evidence ([pscustomobject]@{ tier0_users = $tier0Detail.Count }) }
        $tier0Mail = @($tier0Detail | Where-Object { $_.mail })
        if ($tier0Mail.Count -gt 0) {
            $tierFindings += Get-RRFinding -Id 'ONPREM-TIER0-MAILBOX-001' -Severity 'medium' `
                -Title "$($tier0Mail.Count) Tier-0 account(s) carry an e-mail address (daily-use sign)" `
                -Description 'An administrative account with a mailbox is used for mail, browsing and documents as well as for domain administration; one phishing e-mail opened as that account is a Domain Admin session for the sender. The enterprise access model separates the two.' `
                -Observed ((@($tier0Mail | Select-Object -First 10 | ForEach-Object { "$($_.sam_account_name) <$($_.mail)>" })) -join ', ') -Expected 'Tier-0 accounts have no mailbox and no e-mail address; administrators use a separate daily-use account.' `
                -Remediation "1) Give each listed administrator a separate, mailbox-less admin account (naming convention, for example adm-<name>) and move the Tier-0 membership to it.`n2) Remove the original account from the Tier-0 groups; it keeps the mailbox.`n3) Verify (read-only): Get-ADGroupMember 'Domain Admins' -Recursive | Get-ADUser -Properties mail | Where-Object mail." `
                -Verify 'Run the collector again and confirm no Tier-0 account carries an e-mail address.' `
                -Evidence ([pscustomobject]@{ accounts = @($tier0Mail | Select-Object -First 50 -ExpandProperty sam_account_name) }) -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.6')
        } elseif ($tier0Detail.Count -gt 0 -and $tierGroupsUnread.Count -eq 0 -and $detailsComplete) { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-TIER0-MAILBOX' -Title 'No Tier-0 account carries an e-mail address' -Evidence ([pscustomobject]@{ tier0_users = $tier0Detail.Count }) }

        # Authentication policy silos: the control that pins Tier-0 accounts to Tier-0 hosts (needs 2012 R2 DFL)
        try {
            $silos = @()
            $authPolicies = @()
            try { $silos = @(Get-ADAuthenticationPolicySilo -Filter * | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; enforce = [bool]$_.Enforce; members = @($_.Members | Select-Object -First 50 | ForEach-Object { [string]$_ }) } }) } catch { $silos = @() }
            try { $authPolicies = @(Get-ADAuthenticationPolicy -Filter * | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; enforce = [bool]$_.Enforce; user_tgt_lifetime_minutes = $(if ($null -ne $_.UserTGTLifetimeMins) { [int]$_.UserTGTLifetimeMins } else { $null }) } }) } catch { $authPolicies = @() }
            $inSilo = @($tier0Detail | Where-Object { $_.authn_policy_silo -or $_.authn_policy })
            $tierItems += [pscustomobject]@{ category = 'authentication_policy_silos'; data = @([pscustomobject]@{ silos = @($silos); policies = @($authPolicies); tier0_users_in_silo_or_policy = $inSilo.Count; tier0_users_checked = $tier0Detail.Count }) }
            $enforcedSilos = @($silos | Where-Object { $_.enforce })
            if ($tier0Detail.Count -gt 0 -and ($enforcedSilos.Count -eq 0 -or $inSilo.Count -eq 0)) {
                $tierFindings += Get-RRFinding -Id 'ONPREM-AUTHSILO-001' -Severity 'medium' `
                    -Title 'No enforced authentication policy silo protects the Tier-0 accounts' `
                    -Description 'Without an authentication policy silo, a Domain Admin credential works from any workstation in the domain; a silo restricts where Tier-0 accounts can obtain a ticket (domain controllers and privileged access workstations only) and shortens their ticket lifetime, so a stolen admin credential cannot be used from an ordinary client.' `
                    -Observed "Silos: $($silos.Count) ($($enforcedSilos.Count) enforced); Tier-0 users assigned to a silo or policy: $($inSilo.Count) of $($tier0Detail.Count)." -Expected 'An enforced authentication policy silo contains every Tier-0 account, its privileged access workstations and the domain controllers.' `
                    -Remediation "1) Confirm the domain functional level is Windows Server 2012 R2 or later and Protected Users is in use (silos build on it).`n2) In Active Directory Administrative Center > Authentication, create a policy with a short user TGT lifetime (for example 240 minutes) and a silo containing the Tier-0 users, the privileged access workstations and the domain controllers; start in audit mode.`n3) Review the silo audit events, then switch the silo to Enforce.`n4) Verify (read-only): Get-ADAuthenticationPolicySilo -Filter * and Get-ADUser <admin> -Properties msDS-AssignedAuthNPolicySilo." `
                    -Verify 'Run the collector again and confirm an enforced silo covers the Tier-0 accounts.' `
                    -Evidence ([pscustomobject]@{ domain = $domain.DNSRoot; silos = @($silos); tier0_users = $tier0Detail.Count; tier0_users_in_silo = $inSilo.Count }) -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.12')
            } elseif ($tier0Detail.Count -gt 0 -and $tierGroupsUnread.Count -eq 0 -and $detailsComplete) { $tierPositives += Get-RRPositive -Id 'ONPREM-POS-AUTHSILO' -Title "An enforced authentication policy silo covers $($inSilo.Count) of $($tier0Detail.Count) Tier-0 account(s)" -Evidence ([pscustomobject]@{ silos = @($enforcedSilos | ForEach-Object { $_.name }); tier0_users_in_silo = $inSilo.Count }) }
        } catch { $tierErrors += "authentication policy silo review failed: $($_.Exception.Message)" }
    } catch {
        $tierErrors += "Tier-0 delegation-protection read failed: $($_.Exception.Message)"
    }
} catch {
    $tierErrors += $_.Exception.Message
}
$moduleResults['ADTier0'] = Get-RRModuleResult -Items $tierItems -Findings $tierFindings -Errors $tierErrors -Positives $tierPositives
}

# ---- Password policy ------------------------------------------------------
if (Test-RRModule 'ADPolicy') {
$policyItems = @()
$policyFindings = @()
$policyPositives = @()
$policyErrors = @()
try {
    $policy = Get-ADDefaultDomainPasswordPolicy
    $policyRow = [pscustomobject]@{
        min_password_length = [int]$policy.MinPasswordLength
        complexity_enabled = [bool]$policy.ComplexityEnabled
        lockout_threshold = [int]$policy.LockoutThreshold
        password_history_count = [int]$policy.PasswordHistoryCount
        max_password_age_days = [int]$policy.MaxPasswordAge.TotalDays
        reversible_encryption_enabled = [bool]$policy.ReversibleEncryptionEnabled
        min_password_age_days = $(try { [int]$policy.MinPasswordAge.TotalDays } catch { 0 })
        lockout_duration_minutes = $(try { [int]$policy.LockoutDuration.TotalMinutes } catch { 0 })
        lockout_observation_window_minutes = $(try { [int]$policy.LockoutObservationWindow.TotalMinutes } catch { 0 })
    }
    $policyItems += [pscustomobject]@{ category = 'default_domain_password_policy'; data = @($policyRow) }
    if ([int]$policy.MinPasswordLength -lt 14 -or -not $policy.ComplexityEnabled -or [int]$policy.LockoutThreshold -eq 0) {
        $policyFindings += Get-RRFinding -Id 'ONPREM-PASSWORD-001' -Severity 'high' `
            -Title 'Default domain password policy is below the assessment baseline' `
            -Description 'Password length, complexity, or lockout controls do not meet the RoadRunner assessment baseline.' `
            -Observed "Minimum length $([int]$policy.MinPasswordLength), complexity $([bool]$policy.ComplexityEnabled), lockout threshold $([int]$policy.LockoutThreshold)." `
            -Expected 'Minimum length 14 or more, complexity enabled, a non-zero lockout threshold.' `
            -Remediation 'Approve and deploy a domain password policy with at least 14 characters, complexity enabled, and a tested non-zero lockout threshold.' `
            -Verify 'Run the collector again and confirm all password-policy baseline checks pass.' `
            -Evidence $policyRow -Controls @('IA.L2-3.5.7', 'IA.L2-3.5.8')
    } else { $policyPositives += Get-RRPositive -Id 'ONPREM-POS-PASSWORD-001' -Title 'Default domain password policy meets the baseline (length, complexity, lockout)' -Evidence $policyRow }
    if ([bool]$policy.ReversibleEncryptionEnabled) {
        $policyFindings += Get-RRFinding -Id 'ONPREM-PASSWORD-REVERSIBLE-001' -Severity 'high' `
            -Title 'The default domain policy stores passwords with reversible encryption' `
            -Description 'Reversible encryption keeps every password recoverable in clear text by anyone who can read the directory database.' `
            -Observed 'ReversibleEncryptionEnabled is true on the default domain password policy.' -Expected 'Reversible encryption disabled.' `
            -Remediation 'Disable "Store passwords using reversible encryption" in the default domain policy and rotate affected passwords.' `
            -Verify 'Run the collector again and confirm reversible encryption is disabled.' -Evidence $policyRow -Controls @('IA.L2-3.5.10')
    }
    # Lockout tuning (CIS: threshold 5 or fewer but not 0; duration and observation window 15 minutes or more).
    # A threshold is already enforced above; this check covers a threshold set so high, or a window so short, that
    # spraying never trips it. LockoutDuration 0 means "until an administrator unlocks", which is acceptable.
    try {
        $lockoutReasons = @()
        if ([int]$policy.LockoutThreshold -gt 10) { $lockoutReasons += "threshold $([int]$policy.LockoutThreshold) attempts (expected 10 or fewer)" }
        if ([int]$policy.LockoutThreshold -gt 0) {
            if ($policyRow.lockout_duration_minutes -gt 0 -and $policyRow.lockout_duration_minutes -lt 15) { $lockoutReasons += "lockout duration $($policyRow.lockout_duration_minutes) minutes (expected 15 or more, or 0 = until unlocked)" }
            if ($policyRow.lockout_observation_window_minutes -lt 15) { $lockoutReasons += "observation window $($policyRow.lockout_observation_window_minutes) minutes (expected 15 or more)" }
        }
        if ($lockoutReasons.Count -gt 0) {
            $policyFindings += Get-RRFinding -Id 'ONPREM-LOCKOUT-001' -Severity 'medium' `
                -Title 'Account lockout policy is tuned too loosely to stop password spraying' `
                -Description 'A high threshold or a short observation window lets an attacker try several passwords per account per window indefinitely without ever locking anything; lockout only works when the counter survives long enough to trip.' `
                -Observed ($lockoutReasons -join '; ') -Expected 'Lockout threshold between 1 and 10, observation window and lockout duration of at least 15 minutes (or duration 0 for a manual unlock).' `
                -Remediation "1) In Group Policy Management edit the Default Domain Policy: Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Account Lockout Policy.`n2) Set the threshold to 10 or fewer invalid attempts, the observation window to 15 minutes or more and the duration to 15 minutes or more.`n3) Verify (read-only): Get-ADDefaultDomainPasswordPolicy | Select-Object LockoutThreshold, LockoutDuration, LockoutObservationWindow." `
                -Verify 'Run the collector again and confirm the lockout threshold, duration and observation window meet the baseline.' `
                -Evidence ([pscustomobject]@{ domain = $domain.DNSRoot; policy = $policyRow }) -Controls @('AC.L2-3.1.8')
        } else { $policyPositives += Get-RRPositive -Id 'ONPREM-POS-LOCKOUT' -Title 'Account lockout threshold, duration and observation window meet the baseline' -Evidence $policyRow }
    } catch { $policyErrors += "lockout policy review failed: $($_.Exception.Message)" }
    # Password history, minimum age and maximum age (CIS: history 24, minimum age 1 day, maximum age 365 or fewer
    # but not 0 unless a compensating control such as banned-password screening is in place).
    try {
        $ageReasons = @()
        if ([int]$policy.PasswordHistoryCount -lt 24) { $ageReasons += "history $([int]$policy.PasswordHistoryCount) (expected 24)" }
        if ($policyRow.min_password_age_days -lt 1) { $ageReasons += "minimum age $($policyRow.min_password_age_days) days (expected 1 or more, so history cannot be cycled through)" }
        if ($policyRow.max_password_age_days -eq 0 -or $policyRow.max_password_age_days -gt 365) { $ageReasons += "maximum age $($policyRow.max_password_age_days) days (expected 1 to 365; 0 means passwords never expire)" }
        if ($ageReasons.Count -gt 0) {
            $policyFindings += Get-RRFinding -Id 'ONPREM-PASSWORD-AGE-HISTORY-001' -Severity 'low' `
                -Title 'Password history, minimum age or maximum age is outside the benchmark' `
                -Description 'A short history with no minimum age lets a user cycle straight back to the old password; no maximum age means a leaked password stays valid for ever. The benchmark values exist so that neither happens quietly.' `
                -Observed ($ageReasons -join '; ') -Expected 'Password history 24, minimum age 1 day or more, maximum age between 1 and 365 days.' `
                -Remediation "1) In Group Policy Management edit the Default Domain Policy: Account Policies > Password Policy.`n2) Set Enforce password history to 24, Minimum password age to 1 day and Maximum password age to 365 days or less (a longer-lived password is acceptable only with banned-password screening and MFA).`n3) Verify (read-only): Get-ADDefaultDomainPasswordPolicy | Select-Object PasswordHistoryCount, MinPasswordAge, MaxPasswordAge." `
                -Verify 'Run the collector again and confirm history, minimum age and maximum age meet the benchmark.' `
                -Evidence ([pscustomobject]@{ domain = $domain.DNSRoot; policy = $policyRow }) -Controls @('IA.L2-3.5.8', 'IA.L2-3.5.7')
        } else { $policyPositives += Get-RRPositive -Id 'ONPREM-POS-PASSWORD-AGE-HISTORY' -Title 'Password history, minimum age and maximum age meet the benchmark' -Evidence $policyRow }
    } catch { $policyErrors += "password age review failed: $($_.Exception.Message)" }
} catch {
    $policyErrors += $_.Exception.Message
}
$moduleResults['ADPolicy'] = Get-RRModuleResult -Items $policyItems -Findings $policyFindings -Errors $policyErrors -Positives $policyPositives
}

# ---- Windows LAPS coverage --------------------------------------------
if (Test-RRModule 'LAPS') {
    $lapsItems = @()
    $lapsFindings = @()
    $lapsPositives = @()
    $lapsErrors = @()
    try {
        # Request only the LAPS attributes this forest's schema actually defines. Asking for an attribute that is
        # not in the schema fails the whole module ("One or more properties are invalid"), as older collectors did on
        # forests without the Windows LAPS schema extension.
        $lapsAttrs = @()
        try {
            $schemaNc = $rootDse.SchemaNamingContext
            foreach ($attr in @('msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime')) {
                if (@(Get-ADObject -SearchBase $schemaNc -LDAPFilter "(lDAPDisplayName=$attr)" -SearchScope OneLevel).Count -gt 0) { $lapsAttrs += $attr }
            }
        } catch { $lapsAttrs = @() }
        # One finding, ONPREM-LAPS-001, for every way LAPS is missing, so it cannot drop out of a run while
        # LAPS is missing. Before, a forest with no LAPS schema raised only a schema finding and no coverage finding: the
        # coverage finding of an earlier run then read as resolved although nothing had changed. Four more corrections:
        #  - the schema alone is a fact (the laps_schema item), never a check that passed: newer forests carry it from
        #    the start, so it proves nothing about deployment;
        #  - a computer is covered only while its LAPS password is current: the expiry is in the future, or passed by no
        #    more than $lapsCurrentDays days. An old expiry is what a removed policy or a long-offline computer leaves;
        #  - coverage is measured on member computers. A domain controller has no local accounts for LAPS to manage
        #    (primaryGroupID 516, or 521 for a read-only one); they are counted apart in the laps_coverage item;
        #  - covered computers are counted among the member computers only.
        $lapsProps = @('OperatingSystem', 'primaryGroupID') + $lapsAttrs
        $computers = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties $lapsProps)
        $schemaPresent = ($lapsAttrs.Count -gt 0)
        $lapsItems += [pscustomobject]@{ category = 'laps_schema'; data = @([pscustomobject]@{ windows_laps_schema = ($lapsAttrs -contains 'msLAPS-PasswordExpirationTime'); legacy_laps_schema = ($lapsAttrs -contains 'ms-Mcs-AdmPwdExpirationTime') }) }
        $lapsWindows = @($computers | Where-Object { $_.OperatingSystem -match 'Windows' })
        $lapsDcs = @($lapsWindows | Where-Object { @(516, 521) -contains [int]$_.primaryGroupID })
        $eligible = @($lapsWindows | Where-Object { @(516, 521) -notcontains [int]$_.primaryGroupID })
        $lapsCurrentDays = 30
        $lapsFloor = (Get-Date).ToUniversalTime().AddDays(-1 * $lapsCurrentDays).ToFileTimeUtc()
        # the latest expiry a computer holds across the attributes the schema defines; 0 when it holds none
        $lapsExpiryOf = {
            param($computer)
            $latest = [int64]0
            foreach ($attr in $lapsAttrs) {
                $value = [int64]0
                if ($computer.$attr -and [int64]::TryParse([string]$computer.$attr, [ref]$value) -and $value -gt $latest) { $latest = $value }
            }
            $latest
        }
        $covered = @()
        $lapsExpired = @()
        foreach ($computer in $eligible) {
            $expiry = & $lapsExpiryOf $computer
            if ($expiry -ge $lapsFloor) { $covered += $computer } elseif ($expiry -gt 0) { $lapsExpired += $computer }
        }
        $lapsDcsCovered = @($lapsDcs | Where-Object { (& $lapsExpiryOf $_) -ge $lapsFloor })
        $coveragePercent = if ($eligible.Count -gt 0) { [Math]::Round(100 * $covered.Count / $eligible.Count, 1) } else { 0 }
        $lapsState = if (-not $schemaPresent) { 'no_schema' } elseif ($eligible.Count -eq 0) { 'no_member_computers' } elseif ($covered.Count -eq 0 -and $lapsExpired.Count -eq 0) { 'not_deployed' } elseif ($covered.Count -eq 0) { 'stopped' } elseif ($coveragePercent -lt 95) { 'partial' } else { 'deployed' }
        $lapsRow = [pscustomobject]@{
            state = $lapsState; eligible_windows_computers = $eligible.Count; covered_computers = $covered.Count; coverage_percent = $coveragePercent; schema_present = $schemaPresent
            expired_password_computers = $lapsExpired.Count; expired_password_examples = @($lapsExpired | Select-Object -First 25 | ForEach-Object { [string]$_.Name }); current_within_days = $lapsCurrentDays
            domain_controllers = $lapsDcs.Count; domain_controllers_covered = $lapsDcsCovered.Count
        }
        $lapsItems += [pscustomobject]@{ category = 'laps_coverage'; data = @($lapsRow) }
        $lapsControls = @('IA.L2-3.5.10', 'AC.L2-3.1.5')
        $lapsExpected = 'At least 95% of member computers hold a current LAPS password.'
        $lapsVerify = 'Run the collector again and confirm at least 95% of member computers hold a current LAPS password.'
        $lapsMembers = if ($eligible.Count -gt 0) { "$($eligible.Count) member computers, none covered" } else { 'no member computer found' }
        if ($lapsState -eq 'no_schema') {
            $lapsFindings += Get-RRFinding -Id 'ONPREM-LAPS-001' -Severity 'high' `
                -Title "Windows LAPS is not deployed: the LAPS schema is not in this forest ($lapsMembers)" `
                -Description 'Neither the Windows LAPS nor the legacy LAPS schema attributes exist, so no local administrator password is managed by LAPS anywhere in the domain. Every member computer keeps the local administrator password it was built with.' `
                -Observed "Neither msLAPS-PasswordExpirationTime nor ms-Mcs-AdmPwdExpirationTime exists in the schema; 0 of $($eligible.Count) member computers hold a LAPS password." -Expected "The Windows LAPS schema is present. $lapsExpected" `
                -Remediation '1) Extend the schema for Windows LAPS (Update-LapsADSchema) under change control. 2) Give computers the right to store their own password on the organizational units that hold them (the LAPS self-permission). 3) Deploy the Windows LAPS policy (Computer Configuration > Administrative Templates > System > LAPS: backup directory = Active Directory). 4) Scope who can read the passwords to authorized support roles.' `
                -Verify $lapsVerify -Evidence $lapsRow -Controls $lapsControls
        } elseif ($lapsState -eq 'not_deployed') {
            $lapsFindings += Get-RRFinding -Id 'ONPREM-LAPS-001' -Severity 'high' `
                -Title "Windows LAPS is not deployed ($lapsMembers)" `
                -Description "The LAPS schema is present but no policy has deployed Windows LAPS to any member computer: LAPS is not deployed. None of the $($eligible.Count) enabled member computers holds a LAPS password, so no local administrator password is managed anywhere in the domain." `
                -Observed "Schema present ($($lapsAttrs -join ', ')); 0 of $($eligible.Count) member computers hold a LAPS password (0%)." -Expected $lapsExpected `
                -Remediation 'Deploy Windows LAPS through approved policy (Computer Configuration > Administrative Templates > System > LAPS: backup directory = Active Directory), escrow passwords in the customer directory, and scope read permissions to authorized support roles.' `
                -Verify $lapsVerify -Evidence $lapsRow -Controls $lapsControls
        } elseif ($lapsState -eq 'stopped') {
            $lapsFindings += Get-RRFinding -Id 'ONPREM-LAPS-001' -Severity 'high' `
                -Title "Windows LAPS is no longer applied: $($lapsExpired.Count) of $($eligible.Count) member computers hold a LAPS password that expired more than $lapsCurrentDays days ago, none is current" `
                -Description "LAPS was deployed at some point and is not running now. A computer that still runs LAPS renews its password before or shortly after it expires; these $($lapsExpired.Count) computers have not, so the policy no longer reaches them or they have been offline since. Their last managed password is still in the directory and no longer changes." `
                -Observed "0 of $($eligible.Count) member computers hold a current LAPS password (0%); $($lapsExpired.Count) hold one that expired more than $lapsCurrentDays days ago." -Expected $lapsExpected `
                -Remediation 'Confirm the Windows LAPS policy still applies to these computers (gpresult on one of them, or its LAPS operational event log), put the policy back where it was removed, and review computer accounts that are no longer in use.' `
                -Verify $lapsVerify -Evidence $lapsRow -Controls $lapsControls
        } elseif ($lapsState -eq 'partial') {
            $lapsFindings += Get-RRFinding -Id 'ONPREM-LAPS-001' -Severity 'high' `
                -Title "Windows LAPS covers $coveragePercent% of member computers" `
                -Description "$($eligible.Count - $covered.Count) of $($eligible.Count) member computers hold no current LAPS password; $($lapsExpired.Count) of them hold one that expired more than $lapsCurrentDays days ago." `
                -Observed "$($covered.Count) of $($eligible.Count) member computers hold a current LAPS password ($coveragePercent%)." -Expected $lapsExpected `
                -Remediation 'Deploy Windows LAPS through approved policy to the member computers that are not covered, escrow passwords in the customer directory, and scope read permissions to authorized support roles.' `
                -Verify $lapsVerify -Evidence $lapsRow -Controls $lapsControls
        } elseif ($lapsState -eq 'deployed') {
            $lapsPositives += Get-RRPositive -Id 'ONPREM-POS-LAPS-COVERAGE' -Title "LAPS covers $coveragePercent% of member computers" -Evidence $lapsRow
            $lapsPositives += Get-RRPositive -Id 'ONPREM-POS-LAPS-DEPLOYED' -Title "Windows LAPS is deployed: $($covered.Count) of $($eligible.Count) member computers hold a current managed password" -Evidence $lapsRow
        }
        # 'no_member_computers' with a schema: nothing to judge by, so neither a finding nor a check that passed
    } catch {
        $lapsErrors += $_.Exception.Message
    }
    $moduleResults['LAPS'] = Get-RRModuleResult -Items $lapsItems -Findings $lapsFindings -Errors $lapsErrors -Positives $lapsPositives
}

# ---- Account and computer hygiene ---------------------------------------
if (Test-RRModule 'ADHygiene') {
    $hygieneItems = @()
    $hygieneFindings = @()
    $hygienePositives = @()
    $hygieneErrors = @()
    try {
        $cutoff = [DateTime]::UtcNow.AddDays(-1 * $InactiveDays)
        $yearAgo = [DateTime]::UtcNow.AddDays(-365)
        $allUsersH = @(Get-ADUser -Filter * -Properties LastLogonDate, PasswordLastSet, Enabled, whenCreated, userAccountControl, primaryGroupID, ServicePrincipalName, AdminCount, SID, description, info)
        $enabledUsers = @($allUsersH | Where-Object { $_.Enabled })
        $staleUsers = @($enabledUsers | Where-Object { -not $_.LastLogonDate -or $_.LastLogonDate.ToUniversalTime() -lt $cutoff })
        $allComputersH = @(Get-ADComputer -Filter * -Properties LastLogonDate, OperatingSystem, Enabled, ServicePrincipalName, whenCreated, PasswordLastSet)
        $staleComputers = @($allComputersH | Where-Object { $_.Enabled -and (-not $_.LastLogonDate -or $_.LastLogonDate.ToUniversalTime() -lt $cutoff) })
        $hygieneRow = [pscustomobject]@{
            inactive_days = $InactiveDays
            stale_enabled_users = $staleUsers.Count
            stale_enabled_computers = $staleComputers.Count
            user_samples = @($staleUsers | Select-Object -First 25 -ExpandProperty SamAccountName)
            computer_samples = @($staleComputers | Select-Object -First 25 -ExpandProperty SamAccountName)
        }
        $hygieneItems += [pscustomobject]@{ category = 'inactive_accounts_and_devices'; data = @($hygieneRow) }
        if ($staleUsers.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-STALE-USERS-001' -Severity 'medium' `
                -Title "$($staleUsers.Count) enabled user accounts appear inactive" `
                -Description "Enabled accounts have no observed logon within $InactiveDays days." `
                -Observed "$($staleUsers.Count) of $($enabledUsers.Count) enabled users have no logon in $InactiveDays days." -Expected 'Unused accounts are disabled within the inactivity window.' `
                -Remediation 'Have account owners validate the sampled accounts, then disable only accounts confirmed to be unused through the customer change process.' `
                -Verify 'Run the collector again and confirm confirmed-unused accounts are disabled and approved exceptions are documented.' `
                -Evidence $hygieneRow -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.2')
        } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-STALE-USERS' -Title "Every enabled user has logged on within $InactiveDays days" -Evidence ([pscustomobject]@{ enabled_users = $enabledUsers.Count }) }
        if ($staleComputers.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-STALE-COMPUTERS-001' -Severity 'medium' `
                -Title "$($staleComputers.Count) enabled computer accounts appear inactive" `
                -Description "Enabled computer accounts have no observed logon within $InactiveDays days." `
                -Observed "$($staleComputers.Count) enabled computers have no logon in $InactiveDays days." -Expected 'Decommissioned devices are disabled or removed.' `
                -Remediation 'Validate ownership and decommission confirmed-stale computer accounts through the customer change process.' `
                -Verify 'Run the collector again and confirm confirmed-stale devices are disabled or removed and approved exceptions are documented.' `
                -Evidence $hygieneRow -Controls @('CM.L2-3.4.1', 'CM.L2-3.4.3')
        } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-STALE-COMPUTERS' -Title "Every enabled computer has logged on within $InactiveDays days" -Evidence ([pscustomobject]@{ enabled_computers = @($allComputersH | Where-Object { $_.Enabled }).Count }) }

        # never logged on (created more than 30 days ago, enabled, no logon ever)
        $neverLoggedOn = @($enabledUsers | Where-Object { -not $_.LastLogonDate -and $_.whenCreated -and $_.whenCreated.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(-30) })
        $hygieneItems += [pscustomobject]@{ category = 'never_logged_on_users'; data = @($neverLoggedOn | Select-Object -First 100 | ForEach-Object { [pscustomobject]@{ sam_account_name = $_.SamAccountName; created = (Get-RRIso $_.whenCreated) } }) }
        if ($neverLoggedOn.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-NEVERLOGON-001' -Severity 'low' `
                -Title "$($neverLoggedOn.Count) enabled account(s) have never logged on" `
                -Description 'Accounts created and never used usually carry an initial password known to a help desk or a provisioning script; they are quiet targets for password spraying.' `
                -Observed "$($neverLoggedOn.Count) enabled users older than 30 days have no logon recorded." -Expected 'Accounts that are never used are disabled or removed.' `
                -Remediation 'Confirm with the account owners and disable or remove the unused accounts.' -Verify 'Run the collector again and confirm no enabled account older than 30 days has never logged on.' `
                -Evidence ([pscustomobject]@{ accounts = @($neverLoggedOn | Select-Object -First 50 -ExpandProperty SamAccountName) }) -Controls @('AC.L2-3.1.1')
        }

        # password older than a year on enabled accounts
        $oldPw = @($enabledUsers | Where-Object { $_.PasswordLastSet -and $_.PasswordLastSet.ToUniversalTime() -lt $yearAgo -and (([int]$_.userAccountControl -band 0x40000) -eq 0) })
        $hygieneItems += [pscustomobject]@{ category = 'old_passwords'; data = @([pscustomobject]@{ enabled_users_password_over_365_days = $oldPw.Count; samples = @($oldPw | Select-Object -First 25 -ExpandProperty SamAccountName) }) }
        if ($oldPw.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-OLDPASSWORD-001' -Severity 'medium' `
                -Title "$($oldPw.Count) enabled account(s) have a password older than one year" `
                -Description 'Long-lived passwords outlive the breaches, laptops and people that knew them; with no rotation, a leaked password stays valid indefinitely.' `
                -Observed "$($oldPw.Count) enabled users (smart-card-required excluded) last set their password before $($yearAgo.ToString('yyyy-MM-dd'))." -Expected 'Passwords are rotated at least yearly, or the account uses a managed secret (gMSA, smart card).' `
                -Remediation 'Apply a maximum password age (or a fine-grained password policy) and have the listed accounts rotate; convert service accounts to gMSAs.' -Verify 'Run the collector again and confirm no enabled account has a password older than one year.' `
                -Evidence ([pscustomobject]@{ accounts = @($oldPw | Select-Object -First 50 -ExpandProperty SamAccountName) }) -Controls @('IA.L2-3.5.7', 'IA.L2-3.5.8')
        } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-OLDPASSWORD' -Title 'No enabled account has a password older than one year' -Evidence ([pscustomobject]@{ enabled_users = $enabledUsers.Count }) }

        # userAccountControl oddities on enabled accounts
        $uacFlags = @(
            @{ bit = 0x20; key = 'password_not_required'; id = 'ONPREM-UAC-PWNOTREQ-001'; sev = 'high'; label = 'password not required (PASSWD_NOTREQD)'; why = 'An account that does not require a password can be given an empty password by anyone with reset rights, bypassing the domain policy entirely.' },
            @{ bit = 0x80; key = 'reversible_encryption'; id = 'ONPREM-UAC-REVERSIBLE-001'; sev = 'high'; label = 'reversible password encryption'; why = 'The clear-text password is recoverable by anyone who can read the directory database or its backups.' },
            @{ bit = 0x200000; key = 'des_only'; id = 'ONPREM-UAC-DES-001'; sev = 'high'; label = 'DES Kerberos keys only'; why = 'DES is broken; tickets for this account can be decrypted in hours.' },
            @{ bit = 0x10000; key = 'password_never_expires'; id = 'ONPREM-UAC-NEVEREXPIRES-001'; sev = 'low'; label = 'password never expires'; why = 'Non-expiring passwords are never forced to rotate after a leak.' }
        )
        $uacRow = [ordered]@{}
        foreach ($f in $uacFlags) {
            $hits = @($enabledUsers | Where-Object { ([int64]$_.userAccountControl -band $f.bit) -ne 0 })
            $uacRow[[string]$f.key] = $hits.Count
            $uacRow[[string]($f.key + '_samples')] = @($hits | Select-Object -First 25 -ExpandProperty SamAccountName)
            if ($hits.Count -gt 0) {
                $sev = $f.sev
                $privHits = @($hits | Where-Object { [int]$_.AdminCount -eq 1 })
                if ($f.key -eq 'password_never_expires' -and $privHits.Count -gt 0) { $sev = 'medium' }
                $hygieneFindings += Get-RRFinding -Id $f.id -Severity $sev `
                    -Title "$($hits.Count) enabled account(s) are flagged $($f.label)" `
                    -Description $f.why `
                    -Observed "$($hits.Count) enabled users carry the userAccountControl flag '$($f.label)'$(if ($privHits.Count -gt 0) { " ($($privHits.Count) of them privileged: $(@($privHits | Select-Object -First 10 -ExpandProperty SamAccountName) -join ', '))" })." `
                    -Expected "No enabled account is flagged $($f.label)." `
                    -Remediation "Clear the flag on each listed account after confirming the dependency; for service accounts prefer a gMSA." `
                    -Verify "Run the collector again and confirm no enabled account is flagged $($f.label)." `
                    -Evidence ([pscustomobject]@{ accounts = @($hits | Select-Object -First 50 -ExpandProperty SamAccountName); privileged = @($privHits | Select-Object -First 25 -ExpandProperty SamAccountName) }) -Controls @('IA.L2-3.5.7', 'IA.L2-3.5.10')
            } else { $hygienePositives += Get-RRPositive -Id ('ONPREM-POS-' + $f.id.Replace('ONPREM-', '')) -Title "No enabled account is flagged $($f.label)" -Evidence ([pscustomobject]@{ enabled_users = $enabledUsers.Count }) }
        }
        $hygieneItems += [pscustomobject]@{ category = 'user_account_control_flags'; data = @([pscustomobject]$uacRow) }

        # smart-card-required accounts whose secret was never rolled (NTLM hash persists for years)
        $scStale = @($enabledUsers | Where-Object { (([int64]$_.userAccountControl -band 0x40000) -ne 0) -and $_.PasswordLastSet -and $_.PasswordLastSet.ToUniversalTime() -lt $yearAgo })
        if ($scStale.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-SMARTCARD-STALEHASH-001' -Severity 'medium' `
                -Title "$($scStale.Count) smart-card-required account(s) have an NTLM secret older than one year" `
                -Description 'Smart-card-only accounts still hold an NTLM hash; unless the domain rolls it, a stolen hash works for pass-the-hash indefinitely.' `
                -Observed "$($scStale.Count) accounts with SMARTCARD_REQUIRED have PasswordLastSet older than one year." -Expected 'The domain rolls expiring NTLM secrets for smart-card accounts (2016 functional level feature) or the secrets are reset periodically.' `
                -Remediation 'Enable "Rolling NTLM secrets for smart card users" at the 2016 domain functional level, or toggle the smart-card flag to regenerate the secret under change control.' -Verify 'Run the collector again and confirm no smart-card account has a secret older than one year.' `
                -Evidence ([pscustomobject]@{ accounts = @($scStale | Select-Object -First 50 -ExpandProperty SamAccountName) }) -Controls @('IA.L2-3.5.7')
        }

        # duplicate SPNs (users + computers)
        $spnIndex = @{}
        foreach ($o in @($allUsersH) + @($allComputersH)) { foreach ($spn in @($o.ServicePrincipalName)) { $k = ([string]$spn).ToLowerInvariant(); if (-not $spnIndex.ContainsKey($k)) { $spnIndex[$k] = New-Object System.Collections.ArrayList }; [void]$spnIndex[$k].Add($o.SamAccountName) } }
        $dupSpns = @()
        foreach ($k in $spnIndex.Keys) { if ($spnIndex[$k].Count -gt 1) { $dupSpns += [pscustomobject]@{ spn = $k; accounts = @($spnIndex[$k]) } } }
        $hygieneItems += [pscustomobject]@{ category = 'duplicate_spns'; data = @($dupSpns | Select-Object -First 100) }
        if ($dupSpns.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-DUPSPN-001' -Severity 'medium' `
                -Title "$($dupSpns.Count) service principal name(s) are registered on more than one account" `
                -Description 'A duplicate SPN makes Kerberos authentication to that service fail or fall back to NTLM, and hides which account really owns the service.' `
                -Observed "$($dupSpns.Count) SPN values appear on two or more accounts (sample: $(@($dupSpns | Select-Object -First 5 -ExpandProperty spn) -join '; '))." -Expected 'Every SPN is registered on exactly one account.' `
                -Remediation 'Identify the account that runs each service and remove the SPN from the others.' -Verify 'Run the collector again and confirm no duplicate SPNs remain.' `
                -Evidence ([pscustomobject]@{ duplicates = @($dupSpns | Select-Object -First 25) }) -Controls @('IA.L2-3.5.1')
        } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-DUPSPN' -Title 'No duplicate service principal names' -Evidence ([pscustomobject]@{ spns = $spnIndex.Count }) }

        # unsupported operating systems on enabled computers
        $oldOs = @($allComputersH | Where-Object { $_.Enabled -and $_.OperatingSystem -match '(?i)Windows (Server )?(2000|2003|2008|2012|XP|Vista|7|8|8\.1)(\s|$|,)' })
        $hygieneItems += [pscustomobject]@{ category = 'unsupported_operating_systems'; data = @($oldOs | Select-Object -First 200 | ForEach-Object { [pscustomobject]@{ name = $_.Name; os = (Get-RRSafeName $_.OperatingSystem); last_logon = (Get-RRIso $_.LastLogonDate) } }) }
        if ($oldOs.Count -gt 0) {
            $byOs = @($oldOs | Group-Object OperatingSystem | ForEach-Object { "$($_.Name): $($_.Count)" })
            $dcOld = @($oldOs | Where-Object { $_.DistinguishedName -like "*$($domain.DomainControllersContainer)" })
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-OLDOS-001' -Severity $(if ($dcOld.Count -gt 0) { 'high' } else { 'medium' }) `
                -Title "$($oldOs.Count) enabled computer(s) run an operating system that no longer receives security updates" `
                -Description 'Windows 7/8, Server 2008 and 2012 no longer receive security fixes; each one is a persistent foothold and usually forces weak protocols (SMBv1, NTLM, RC4) to stay enabled.' `
                -Observed ($byOs -join '; ') -Expected 'Every enabled computer runs a supported Windows version.' `
                -Remediation 'Upgrade or decommission the listed computers; isolate the ones that must stay.' -Verify 'Run the collector again and confirm no enabled computer runs an unsupported OS.' `
                -Evidence ([pscustomobject]@{ computers = @($oldOs | Select-Object -First 50 -ExpandProperty Name); domain_controllers = @($dcOld | ForEach-Object { $_.Name }) }) -Controls @('SI.L2-3.14.1', 'CM.L2-3.4.1')
        } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-OLDOS' -Title 'No enabled computer runs an unsupported Windows version' -Evidence ([pscustomobject]@{ computers = $allComputersH.Count }) }

        # disabled accounts still in privileged groups
        $tier0Members = @(Get-RRTier0Users)
        $disabledPriv = @($allUsersH | Where-Object { -not $_.Enabled -and ($tier0Members -contains $_.SamAccountName) })
        if ($disabledPriv.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-DISABLEDPRIV-001' -Severity 'medium' `
                -Title "$($disabledPriv.Count) disabled account(s) remain in privileged groups" `
                -Description 'A disabled account in Domain Admins is one re-enable away from full control; it also keeps its ACL exceptions and delegations.' `
                -Observed "Disabled members of Tier-0 groups: $(@($disabledPriv | Select-Object -First 10 -ExpandProperty SamAccountName) -join ', ')" -Expected 'Disabled accounts are removed from every privileged group.' `
                -Remediation 'Remove the disabled accounts from the privileged groups (and delete them once the retention period ends).' -Verify 'Run the collector again and confirm no disabled account is a member of a privileged group.' `
                -Evidence ([pscustomobject]@{ accounts = @($disabledPriv | Select-Object -First 50 -ExpandProperty SamAccountName) }) -Controls @('AC.L2-3.1.5')
        }
        # A Tier-0 group whose members could not be listed is named; "no disabled account" is not recorded for it
        $hygListUnread = @($script:tier0GroupsUnread | Where-Object { $script:tier0GroupsAbsent -notcontains $_ })
        if ($hygListUnread.Count -gt 0) { $hygieneErrors += "disabled accounts in privileged groups: the members of $($hygListUnread -join ', ') could not be listed, so their disabled accounts were not reviewed" }
        elseif ($disabledPriv.Count -eq 0) { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-DISABLEDPRIV' -Title 'No disabled account remains in a privileged group' -Evidence ([pscustomobject]@{ tier0_users = $tier0Members.Count }) }

        # orphaned foreign security principals (SID no longer resolvable) still used as group members
        $orphanFsp = @()
        try {
            foreach ($fsp in @(Get-ADObject -LDAPFilter '(objectClass=foreignSecurityPrincipal)' -SearchBase "CN=ForeignSecurityPrincipals,$($domain.DistinguishedName)" -Properties memberOf)) {
                if (@($fsp.memberOf).Count -eq 0) { continue }
                $sidText = $fsp.Name
                if ($sidText -match '^S-1-5-(1|2|4|6|7|9|11|15|17|18|19|20)$') { continue }
                $resolved = $true
                try { [void]([System.Security.Principal.SecurityIdentifier]$sidText).Translate([System.Security.Principal.NTAccount]) } catch { $resolved = $false }
                if (-not $resolved) { $orphanFsp += [pscustomobject]@{ sid = $sidText; member_of = @($fsp.memberOf | Select-Object -First 10) } }
            }
        } catch { $hygieneErrors += "foreign security principal review failed: $($_.Exception.Message)" }
        $hygieneItems += [pscustomobject]@{ category = 'orphaned_foreign_security_principals'; data = @($orphanFsp | Select-Object -First 100) }
        if ($orphanFsp.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-ORPHANSID-001' -Severity 'low' `
                -Title "$($orphanFsp.Count) unresolvable foreign security principal(s) are still group members" `
                -Description 'SIDs from removed trusts or deleted cross-forest accounts linger in group membership; they clutter reviews and can be re-bound if the SID is reused.' `
                -Observed "$($orphanFsp.Count) foreign security principals in group membership no longer resolve to an account." -Expected 'Group membership contains only resolvable principals.' `
                -Remediation 'Remove the unresolvable SIDs from the listed groups.' -Verify 'Run the collector again and confirm no unresolvable foreign security principal is a group member.' `
                -Evidence ([pscustomobject]@{ principals = @($orphanFsp | Select-Object -First 25) }) -Controls @('AC.L2-3.1.1')
        }

        # primaryGroupID other than Domain Users (513) on user accounts  -  a hidden membership that group listings miss
        $oddPrimary = @($allUsersH | Where-Object { [int]$_.primaryGroupID -ne 513 -and $_.SamAccountName -ne 'Guest' -and $_.SamAccountName -notlike '*$' })
        if ($oddPrimary.Count -gt 0) {
            $hygieneFindings += Get-RRFinding -Id 'ONPREM-PRIMARYGROUP-001' -Severity $(if (@($oddPrimary | Where-Object { [int]$_.primaryGroupID -in @(512, 516, 519, 518, 544) }).Count -gt 0) { 'high' } else { 'medium' }) `
                -Title "$($oddPrimary.Count) user account(s) have a primary group other than Domain Users" `
                -Description 'Membership through primaryGroupID does not show in the member attribute, so a user whose primary group is Domain Admins (512) or Domain Controllers (516) is privileged without appearing in any membership listing.' `
                -Observed ((@($oddPrimary | Select-Object -First 25 | ForEach-Object { "$($_.SamAccountName)=$($_.primaryGroupID)" })) -join ', ') -Expected 'Every user account has primaryGroupID 513 (Domain Users).' `
                -Remediation 'Reset the primary group of each listed account to Domain Users after reviewing why it was changed.' -Verify 'Run the collector again and confirm every user has primaryGroupID 513.' `
                -Evidence ([pscustomobject]@{ accounts = @($oddPrimary | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ sam_account_name = $_.SamAccountName; primary_group_id = [int]$_.primaryGroupID } }) }) -Controls @('AC.L2-3.1.5')
        } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-PRIMARYGROUP' -Title 'Every user account has Domain Users as its primary group' -Evidence ([pscustomobject]@{ users = $allUsersH.Count }) }

        # built-in Administrator (RID 500) and Guest (RID 501)
        try {
            $domainSid = [string]$domain.DomainSID
            $builtinAdmin = $allUsersH | Where-Object { [string]$_.SID -eq ($domainSid + '-500') } | Select-Object -First 1
            $guest = $allUsersH | Where-Object { [string]$_.SID -eq ($domainSid + '-501') } | Select-Object -First 1
            $adminRow = [pscustomobject]@{
                sam_account_name = $(if ($builtinAdmin) { $builtinAdmin.SamAccountName } else { '' })
                renamed = $(if ($builtinAdmin) { $builtinAdmin.SamAccountName -ne 'Administrator' } else { $false })
                enabled = $(if ($builtinAdmin) { [bool]$builtinAdmin.Enabled } else { $false })
                last_logon = $(if ($builtinAdmin) { Get-RRIso $builtinAdmin.LastLogonDate } else { '' })
                password_last_set = $(if ($builtinAdmin) { Get-RRIso $builtinAdmin.PasswordLastSet } else { '' })
                guest_enabled = $(if ($guest) { [bool]$guest.Enabled } else { $false })
            }
            $hygieneItems += [pscustomobject]@{ category = 'builtin_accounts'; data = @($adminRow) }
            if ($builtinAdmin -and $builtinAdmin.Enabled -and $builtinAdmin.LastLogonDate -and $builtinAdmin.LastLogonDate.ToUniversalTime() -gt [DateTime]::UtcNow.AddDays(-30)) {
                $hygieneFindings += Get-RRFinding -Id 'ONPREM-BUILTINADMIN-001' -Severity 'medium' `
                    -Title "The built-in Administrator account ($($builtinAdmin.SamAccountName)) is enabled and in active use" `
                    -Description 'RID-500 is the one account that cannot be locked out and is targeted by every attacker; it should be a sealed break-glass account, not a daily login.' `
                    -Observed "RID-500 account is enabled; last logon $(Get-RRIso $builtinAdmin.LastLogonDate)." -Expected 'The built-in Administrator is used only for break-glass, with a long password, and is monitored.' `
                    -Remediation 'Move daily administration to named Tier-0 accounts, store the built-in Administrator password in a sealed process and alert on its logons.' -Verify 'Run the collector again and confirm the built-in Administrator has no recent interactive logon.' `
                    -Evidence $adminRow -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.6')
            }
            if ($builtinAdmin -and $builtinAdmin.PasswordLastSet -and $builtinAdmin.PasswordLastSet.ToUniversalTime() -lt $yearAgo) {
                $hygieneFindings += Get-RRFinding -Id 'ONPREM-BUILTINADMIN-002' -Severity 'medium' `
                    -Title 'The built-in Administrator password is older than one year' `
                    -Description 'The RID-500 password is the most valuable secret in the domain and is typically never rotated.' `
                    -Observed "PasswordLastSet $(Get-RRIso $builtinAdmin.PasswordLastSet)." -Expected 'The built-in Administrator password is rotated at least yearly.' `
                    -Remediation 'Rotate the built-in Administrator password under the break-glass procedure.' -Verify 'Run the collector again and confirm the password is under one year old.' `
                    -Evidence $adminRow -Controls @('IA.L2-3.5.7')
            }
            if ($guest -and $guest.Enabled) {
                $hygieneFindings += Get-RRFinding -Id 'ONPREM-GUEST-001' -Severity 'high' `
                    -Title 'The domain Guest account is enabled' `
                    -Description 'An enabled Guest account allows anonymous-style access to resources that grant Everyone or Guests rights.' `
                    -Observed 'Guest (RID 501) is enabled.' -Expected 'Guest is disabled.' `
                    -Remediation 'Disable the Guest account.' -Verify 'Run the collector again and confirm Guest is disabled.' `
                    -Evidence $adminRow -Controls @('AC.L2-3.1.1')
            } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-GUEST' -Title 'The domain Guest account is disabled' -Evidence ([pscustomobject]@{ guest_enabled = $false }) }
        } catch { $hygieneErrors += "built-in account review failed: $($_.Exception.Message)" }

        # empty security groups (excluding built-in / well-known)
        try {
            $emptyGroups = @(Get-ADGroup -LDAPFilter '(&(objectClass=group)(!(member=*))(groupType:1.2.840.113556.1.4.803:=2147483648))' -Properties isCriticalSystemObject, whenCreated | Where-Object { -not $_.isCriticalSystemObject -and $_.DistinguishedName -notlike 'CN=*,CN=Builtin,*' -and $_.DistinguishedName -notlike 'CN=*,CN=Users,*' })
            $hygieneItems += [pscustomobject]@{ category = 'empty_groups'; data = @([pscustomobject]@{ empty_security_groups = $emptyGroups.Count; samples = @($emptyGroups | Select-Object -First 50 -ExpandProperty Name) }) }
            if ($emptyGroups.Count -gt 25) {
                $hygieneFindings += Get-RRFinding -Id 'ONPREM-EMPTYGROUPS-001' -Severity 'low' `
                    -Title "$($emptyGroups.Count) custom security groups have no members" `
                    -Description 'Empty groups keep ACL grants alive with nobody accountable for them; anyone who can add a member inherits whatever the group was granted.' `
                    -Observed "$($emptyGroups.Count) custom security groups outside Builtin/Users have no members." -Expected 'Groups that no longer have a purpose are removed.' `
                    -Remediation 'Review the listed groups, remove the ones with no remaining purpose and document the rest.' -Verify 'Run the collector again and confirm the empty-group count is small and documented.' `
                    -Evidence ([pscustomobject]@{ groups = @($emptyGroups | Select-Object -First 50 -ExpandProperty Name) }) -Controls @('AC.L2-3.1.1')
            }
        } catch { $hygieneErrors += "empty group review failed: $($_.Exception.Message)" }

        # Passwords written into the description or notes field (readable by every domain user)
        try {
            $pwPattern = '(?i)\b(pass(word|wd|phrase)?|pwd|pw|secret|credentials?)\b\s*(is|=|:|-)\s*\S'
            $descHits = @($allUsersH | Where-Object { ((Get-RRSafeName $_.description) -match $pwPattern) -or ((Get-RRSafeName $_.info) -match $pwPattern) })
            $hygieneItems += [pscustomobject]@{ category = 'description_passwords'; data = @($descHits | Select-Object -First 100 | ForEach-Object { [pscustomobject]@{ sam_account_name = $_.SamAccountName; enabled = [bool]$_.Enabled; field = $(if ((Get-RRSafeName $_.description) -match $pwPattern) { 'description' } else { 'info' }) } }) }
            if ($descHits.Count -gt 0) {
                $hygieneFindings += Get-RRFinding -Id 'ONPREM-DESCRIPTION-PASSWORD-001' -Severity 'high' `
                    -Title "$($descHits.Count) account(s) appear to have a password written in the description or notes field" `
                    -Description 'The description and info attributes are readable by every authenticated user; a password left there (a common help-desk habit for service and shared accounts) is a credential handed to anyone who runs one LDAP query.' `
                    -Observed "Accounts whose description or notes match a password pattern: $(@($descHits | Select-Object -First 10 -ExpandProperty SamAccountName) -join ', ') (the value itself is not recorded)." -Expected 'No account stores a password or secret in a directory attribute.' `
                    -Remediation "1) Open each listed account in Active Directory Users and Computers and clear the password from the Description (General tab) or Notes (Telephones tab) field.`n2) Rotate the exposed password; treat the account as exposed until it is rotated.`n3) Verify (read-only): Get-ADUser <account> -Properties description, info | Select-Object description, info." `
                    -Verify 'Run the collector again and confirm no description or notes field matches a password pattern.' `
                    -Evidence ([pscustomobject]@{ accounts = @($descHits | Select-Object -First 50 -ExpandProperty SamAccountName) }) -Controls @('IA.L2-3.5.10', 'SC.L2-3.13.16')
            } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-DESCRIPTION-PASSWORD' -Title 'No account description or notes field looks like it holds a password' -Evidence ([pscustomobject]@{ users = $allUsersH.Count }) }
        } catch { $hygieneErrors += "description password review failed: $($_.Exception.Message)" }

        # Machine account passwords that never rotate (default is every 30 days; 180+ days means the change
        # is disabled on the host or the computer is gone but still enabled)
        try {
            $machineCutoff = [DateTime]::UtcNow.AddDays(-180)
            $oldMachinePw = @($allComputersH | Where-Object { $_.Enabled -and $_.PasswordLastSet -and $_.PasswordLastSet.ToUniversalTime() -lt $machineCutoff })
            $dcOldPw = @($oldMachinePw | Where-Object { $_.DistinguishedName -like "*$($domain.DomainControllersContainer)" })
            $hygieneItems += [pscustomobject]@{ category = 'machine_account_passwords'; data = @([pscustomobject]@{ enabled_computers_password_over_180_days = $oldMachinePw.Count; domain_controllers = @($dcOldPw | ForEach-Object { $_.Name }); samples = @($oldMachinePw | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ name = $_.Name; password_last_set = (Get-RRIso $_.PasswordLastSet) } }) }) }
            if ($oldMachinePw.Count -gt 0) {
                $hygieneFindings += Get-RRFinding -Id 'ONPREM-COMPUTER-OLDPASSWORD-001' -Severity $(if ($dcOldPw.Count -gt 0) { 'high' } else { 'low' }) `
                    -Title "$($oldMachinePw.Count) enabled computer account(s) have a machine password older than 180 days" `
                    -Description 'Windows rotates the computer account password every 30 days. A password that is six months old means the rotation is disabled on that host (its account secret is then as durable as a user password) or the device is gone and its enabled account can be reused by anyone who knows or resets the secret.' `
                    -Observed "$($oldMachinePw.Count) enabled computers last changed their password before $($machineCutoff.ToString('yyyy-MM-dd'))$(if ($dcOldPw.Count -gt 0) { "; domain controllers among them: $(@($dcOldPw | ForEach-Object { $_.Name }) -join ', ')" })." -Expected 'Every enabled computer account rotated its password within 180 days.' `
                    -Remediation "1) For each listed computer confirm it is still in use; disable the accounts of retired devices.`n2) On live hosts check the policy Domain member: Disable machine account password changes is Disabled and Maximum machine account password age is 30 days (Default Domain Policy, Security Options).`n3) Verify (read-only): Get-ADComputer -Filter 'Enabled -eq `$true' -Properties PasswordLastSet | Where-Object PasswordLastSet -lt (Get-Date).AddDays(-180)." `
                    -Verify 'Run the collector again and confirm no enabled computer has a machine password older than 180 days.' `
                    -Evidence ([pscustomobject]@{ computers = @($oldMachinePw | Select-Object -First 50 | ForEach-Object { $_.Name }); domain_controllers = @($dcOldPw | ForEach-Object { $_.Name }) }) -Controls @('IA.L2-3.5.7', 'CM.L2-3.4.1')
            } else { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-COMPUTER-OLDPASSWORD' -Title 'Every enabled computer account rotated its password within 180 days' -Evidence ([pscustomobject]@{ computers = @($allComputersH | Where-Object { $_.Enabled }).Count }) }
        } catch { $hygieneErrors += "machine account password review failed: $($_.Exception.Message)" }

        # Group managed service accounts: the fix for Kerberoastable user service accounts, so their absence
        # next to SPN-bearing user accounts is recorded.
        try {
            $gmsas = @()
            try { $gmsas = @(Get-ADServiceAccount -Filter * -Properties Enabled | Select-Object -First 500) } catch { $gmsas = @() }
            $spnUsers = @($enabledUsers | Where-Object { @($_.ServicePrincipalName).Count -gt 0 })
            $gmsaRow = [pscustomobject]@{ gmsa_count = $gmsas.Count; gmsa_samples = @($gmsas | Select-Object -First 25 | ForEach-Object { [string]$_.SamAccountName }); spn_user_accounts = $spnUsers.Count }
            $hygieneItems += [pscustomobject]@{ category = 'managed_service_accounts'; data = @($gmsaRow) }
            if ($spnUsers.Count -gt 0 -and $gmsas.Count -eq 0) {
                $hygieneFindings += Get-RRFinding -Id 'ONPREM-GMSA-001' -Severity 'low' `
                    -Title "$($spnUsers.Count) user account(s) run services (SPN) and the domain uses no group managed service accounts" `
                    -Description 'Every service that runs under a user account has a human-chosen password that can be requested as a ticket and cracked offline. Group managed service accounts rotate a 240-character password automatically and remove that whole class of attack; none exists here.' `
                    -Observed "SPN-bearing enabled user accounts: $($spnUsers.Count); group managed service accounts: 0." -Expected 'Services run under group managed service accounts (or a vendor-managed identity) rather than user accounts with SPNs.' `
                    -Remediation "1) Create the KDS root key once (a one-time forest change under change control) if none exists.`n2) For each service that supports it, create a gMSA, grant the host the right to retrieve its password and reconfigure the service to run as the gMSA.`n3) Remove the SPNs and disable the old user account once the service is confirmed working.`n4) Verify (read-only): Get-ADServiceAccount -Filter * and Get-KdsRootKey." `
                    -Verify 'Run the collector again and confirm gMSAs exist and the SPN-bearing user account count is falling.' `
                    -Evidence ([pscustomobject]@{ accounts = @($spnUsers | Select-Object -First 50 -ExpandProperty SamAccountName); gmsa_count = 0 }) -Controls @('IA.L2-3.5.7', 'IA.L2-3.5.8')
            } elseif ($gmsas.Count -gt 0) { $hygienePositives += Get-RRPositive -Id 'ONPREM-POS-GMSA' -Title "$($gmsas.Count) group managed service account(s) are in use" -Evidence $gmsaRow }
        } catch { $hygieneErrors += "managed service account review failed: $($_.Exception.Message)" }
    } catch {
        $hygieneErrors += $_.Exception.Message
    }
    $moduleResults['ADHygiene'] = Get-RRModuleResult -Items $hygieneItems -Findings $hygieneFindings -Errors $hygieneErrors -Positives $hygienePositives
}

# ---- Trust inventory --------------------------------------------------
if (Test-RRModule 'ADTrusts') {
    $trustItems = @()
    $trustFindings = @()
    $trustPositives = @()
    $trustErrors = @()
    try {
        $trustObjects = @(Get-ADTrust -Filter * -Properties 'msDS-SupportedEncryptionTypes', TGTDelegation)
        $trustRows = @($trustObjects | ForEach-Object {
            $encT = 0; try { $encT = [int]($_.'msDS-SupportedEncryptionTypes') } catch { }
            [pscustomobject]@{
                name = $_.Name
                direction = Get-RRSafeName $_.Direction
                trust_type = Get-RRSafeName $_.TrustType
                selective_authentication = [bool]$_.SelectiveAuthentication
                sid_filtering_forest_aware = [bool]$_.SIDFilteringForestAware
                sid_filtering_quarantined = [bool]$_.SIDFilteringQuarantined
                intra_forest = [bool]$_.IntraForest
                tgt_delegation = [bool]$_.TGTDelegation
                supported_encryption_types = $encT
                rc4_allowed = ($encT -eq 0 -or ($encT -band 0x4) -ne 0)
            }
        })
        $trustItems += [pscustomobject]@{ category = 'domain_trusts'; data = @($trustRows) }
        $external = @($trustRows | Where-Object { -not $_.intra_forest })
        $noSidFilter = @($external | Where-Object { -not $_.sid_filtering_quarantined -and -not $_.sid_filtering_forest_aware })
        if ($noSidFilter.Count -gt 0) {
            $trustFindings += Get-RRFinding -Id 'ONPREM-TRUST-SIDFILTER-001' -Severity 'high' `
                -Title "$($noSidFilter.Count) external/forest trust(s) do not enforce SID filtering" `
                -Description 'Without SID filtering, a compromised trusted domain can inject privileged SIDs through sIDHistory and become a Domain Admin here.' `
                -Observed "Trusts without SID filtering: $(@($noSidFilter | ForEach-Object { $_.name }) -join ', ')" -Expected 'SID filtering (quarantine) is enabled on every external and forest trust.' `
                -Remediation 'Enable SID filtering on each listed trust after confirming no migration relies on sIDHistory across it.' -Verify 'Run the collector again and confirm every external trust reports SID filtering.' `
                -Evidence ([pscustomobject]@{ trusts = @($noSidFilter | ForEach-Object { $_.name }) }) -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.3')
        } elseif ($external.Count -gt 0) { $trustPositives += Get-RRPositive -Id 'ONPREM-POS-TRUST-SIDFILTER' -Title 'Every external trust enforces SID filtering' -Evidence ([pscustomobject]@{ trusts = $external.Count }) }
        $rc4Trusts = @($external | Where-Object { $_.rc4_allowed })
        if ($rc4Trusts.Count -gt 0) {
            $trustFindings += Get-RRFinding -Id 'ONPREM-TRUST-RC4-001' -Severity 'medium' `
                -Title "$($rc4Trusts.Count) trust(s) still allow RC4 Kerberos tickets" `
                -Description 'Inter-realm tickets encrypted with RC4 use the trust password as the key and can be cracked offline; AES on the trust closes that path.' `
                -Observed "Trusts allowing RC4 (msDS-SupportedEncryptionTypes unset or RC4 bit set): $(@($rc4Trusts | ForEach-Object { $_.name }) -join ', ')" -Expected 'Every trust advertises AES only.' `
                -Remediation 'Enable "The other domain supports Kerberos AES encryption" on each trust (both sides) and reset the trust password.' -Verify 'Run the collector again and confirm no trust allows RC4.' `
                -Evidence ([pscustomobject]@{ trusts = @($rc4Trusts | ForEach-Object { $_.name }) }) -Controls @('SC.L2-3.13.11')
        } elseif ($external.Count -gt 0) { $trustPositives += Get-RRPositive -Id 'ONPREM-POS-TRUST-AES' -Title 'Every trust is AES-only' -Evidence ([pscustomobject]@{ trusts = $external.Count }) }
        $tgtDeleg = @($external | Where-Object { $_.tgt_delegation })
        if ($tgtDeleg.Count -gt 0) {
            $trustFindings += Get-RRFinding -Id 'ONPREM-TRUST-TGTDELEG-001' -Severity 'high' `
                -Title "$($tgtDeleg.Count) trust(s) allow TGT delegation across the trust" `
                -Description 'With TGT delegation enabled, an unconstrained-delegation host in the trusted forest can capture TGTs of this forest and act as its users.' `
                -Observed "Trusts with TGTDelegation: $(@($tgtDeleg | ForEach-Object { $_.name }) -join ', ')" -Expected 'TGT delegation is disabled on every inbound trust.' `
                -Remediation 'Disable TGT delegation on the trust (netdom trust ... /EnableTGTDelegation:No) after confirming no cross-forest unconstrained delegation dependency.' -Verify 'Run the collector again and confirm no trust allows TGT delegation.' `
                -Evidence ([pscustomobject]@{ trusts = @($tgtDeleg | ForEach-Object { $_.name }) }) -Controls @('AC.L2-3.1.1')
        }
        # Selective authentication on inbound external and forest trusts (otherwise every user of the trusted
        # forest is an Authenticated User here and can read the directory and reach every resource that grants it)
        $inboundNoSelective = @($external | Where-Object { $_.direction -match '(?i)Inbound|BiDirectional' -and -not $_.selective_authentication })
        if ($inboundNoSelective.Count -gt 0) {
            $trustFindings += Get-RRFinding -Id 'ONPREM-TRUST-SELECTIVEAUTH-001' -Severity 'medium' `
                -Title "$($inboundNoSelective.Count) inbound trust(s) use forest-wide authentication instead of selective authentication" `
                -Description 'With forest-wide (domain-wide) authentication every account in the trusted domain becomes an Authenticated User in this one: it can enumerate the directory, read every attribute Authenticated Users can read and use every share, service and certificate template granted to Authenticated Users or Domain Users-equivalent groups. Selective authentication limits access to the computers explicitly allowed.' `
                -Observed "Trusts without selective authentication: $(@($inboundNoSelective | ForEach-Object { "$($_.name) ($($_.direction))" }) -join ', ')" -Expected 'Inbound external and forest trusts use selective authentication, with Allowed to Authenticate granted only on the servers the partner needs.' `
                -Remediation "1) List the resources the partner domain actually uses.`n2) In Active Directory Domains and Trusts open the trust > Properties > Authentication and choose Selective authentication (coordinate with the partner; the change is per trust direction).`n3) Grant Allowed to Authenticate to the partner groups on the computer objects they need.`n4) Verify (read-only): Get-ADTrust -Filter * | Select-Object Name, Direction, SelectiveAuthentication." `
                -Verify 'Run the collector again and confirm every inbound trust reports selective authentication.' `
                -Evidence ([pscustomobject]@{ trusts = @($inboundNoSelective | ForEach-Object { $_.name }) }) -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.3')
        } elseif ($external.Count -gt 0) { $trustPositives += Get-RRPositive -Id 'ONPREM-POS-TRUST-SELECTIVEAUTH' -Title 'Every inbound trust uses selective authentication' -Evidence ([pscustomobject]@{ trusts = $external.Count }) }
        if ($trustRows.Count -eq 0) { $trustPositives += Get-RRPositive -Id 'ONPREM-POS-TRUST-NONE' -Title 'The domain has no trusts' -Evidence ([pscustomobject]@{ trusts = 0 }) }
    } catch {
        $trustErrors += $_.Exception.Message
    }
    $moduleResults['ADTrusts'] = Get-RRModuleResult -Items $trustItems -Findings $trustFindings -Errors $trustErrors -Positives $trustPositives
}

# ---- AD CS inventory + certificate-abuse indicators ---------------------
if (Test-RRModule 'ADCS') {
    $adcsItems = @()
    $adcsFindings = @()
    $adcsPositives = @()
    $adcsErrors = @()
    try {
        $configDn = $rootDse.ConfigurationNamingContext
        $publishedTemplates = @()
        $caObjects = @(Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configDn" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName, certificateTemplates, 'msPKI-Enrollment-Servers', nTSecurityDescriptor)
        $cas = @($caObjects | ForEach-Object {
            $publishedTemplates += @($_.certificateTemplates)
            [pscustomobject]@{
                name = $_.Name
                dns_host_name = Get-RRSafeName $_.dNSHostName
                certificate_template_count = @($_.certificateTemplates).Count
                enrollment_servers = @($_.'msPKI-Enrollment-Servers' | ForEach-Object { [string]$_ } | Select-Object -First 10)
            }
        })
        $adcsItems += [pscustomobject]@{ category = 'enterprise_certificate_authorities'; data = @($cas) }
        $publishedSet = @($publishedTemplates | Sort-Object -Unique)
        if ($caObjects.Count -eq 0) { $adcsItems += [pscustomobject]@{ category = 'adcs_presence'; data = @([pscustomobject]@{ enterprise_ca_present = $false; note = 'No enterprise certificate authority is registered in this forest; template checks do not apply.' }) } }

        # Certificate templates + ESC1/ESC2/ESC3 exposure (read-only). An enrollee-supplies-subject template with an
        # authentication EKU, no manager approval, and enroll rights for low-privileged principals is a domain
        # takeover primitive (ESC1). AnyPurpose/SubCA EKU is ESC2; Enrollment Agent EKU is ESC3.
        # ESC4 (template ACL writable by broad principals) and ESC9 (CT_FLAG_NO_SECURITY_EXTENSION) are read too.
        $authEkus = @{
            '1.3.6.1.5.5.7.3.2' = 'Client Authentication'; '1.3.6.1.4.1.311.20.2.2' = 'Smart Card Logon'
            '1.3.6.1.5.2.3.4' = 'PKINIT Client Authentication'; '2.5.29.37.0' = 'Any Purpose'
        }
        $enrollAgentEku = '1.3.6.1.4.1.311.20.2.1'
        $lowPrivPattern = '(?i)(Domain Users|Authenticated Users|Everyone|Domain Computers|Users)$'
        $lowPrivSids = @('S-1-5-11', 'S-1-1-0', 'S-1-5-32-545')
        $templateDomainSid = [string]$domain.DomainSID
        if ($templateDomainSid -match '^S-1-5-21-\d+-\d+-\d+$') {
            $lowPrivSids += @("$templateDomainSid-513", "$templateDomainSid-515")
        }
        $enrollRightGuids = @('0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2')
        $templateContainer = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"
        $templateRows = @()
        $allTemplateAclsRead = $true
        foreach ($tpl in @(Get-ADObject -SearchBase $templateContainer -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', 'pKIExtendedKeyUsage', 'displayName', 'nTSecurityDescriptor')) {
            $nameFlag = [int64]($tpl.'msPKI-Certificate-Name-Flag')
            $enrollFlag = 0; try { $enrollFlag = [int64]($tpl.'msPKI-Enrollment-Flag') } catch { }
            $suppliesSubject = ($nameFlag -band 0x1) -ne 0
            $noSecurityExtension = ($enrollFlag -band 0x80000) -ne 0
            $raSig = [int]($tpl.'msPKI-RA-Signature')
            $noApproval = $raSig -le 0 -and (($enrollFlag -band 0x2) -eq 0)
            $ekus = @($tpl.'pKIExtendedKeyUsage')
            $hasAuthEku = ($ekus.Count -eq 0) -or (@($ekus | Where-Object { $authEkus.ContainsKey($_) }).Count -gt 0)
            $hasAnyPurpose = @($ekus | Where-Object { $_ -eq '2.5.29.37.0' }).Count -gt 0 -or $ekus.Count -eq 0
            $hasEnrollAgent = @($ekus | Where-Object { $_ -eq $enrollAgentEku }).Count -gt 0
            $aclRead = $true
            $untranslatedPrincipals = @()
            $lowPrivEnroll = $false
            $lowPrivPrincipals = @()
            $lowPrivWriters = @()
            try {
                # Get-ADObject returns nTSecurityDescriptor as an ActiveDirectorySecurity object; older paths may
                # hand back the raw binary form. Accept both.
                $sd = $tpl.'nTSecurityDescriptor'
                if ($null -eq $sd) { throw 'missing certificate template access list' }
                if ($sd -isnot [System.DirectoryServices.ActiveDirectorySecurity]) {
                    $parsed = New-Object System.DirectoryServices.ActiveDirectorySecurity
                    $parsed.SetSecurityDescriptorBinaryForm(([byte[]]$sd))
                    $sd = $parsed
                }
                foreach ($ace in $sd.Access) {
                    if ($ace.AccessControlType -ne 'Allow') { continue }
                    $idRef = Resolve-RRPrincipal $ace.IdentityReference
                    if (-not $idRef) { $aclRead = $false; continue }
                    $knownLowPrivSid = (Get-RRSafeName $ace.IdentityReference) -in $lowPrivSids
                    if ($idRef -match '^S-1-\d+(-\d+)+$') {
                        $untranslatedPrincipals += $idRef
                        if (-not $knownLowPrivSid) { $aclRead = $false; continue }
                    } elseif (-not $knownLowPrivSid -and $idRef -notmatch $lowPrivPattern) { continue }
                    $rights = [string]$ace.ActiveDirectoryRights
                    $objType = [string]$ace.ObjectType
                    $grantsEnroll = ($rights -match 'GenericAll') -or (($rights -match 'ExtendedRight') -and ($enrollRightGuids -contains $objType.ToLower())) -or (($rights -match 'ExtendedRight') -and ($objType -eq '00000000-0000-0000-0000-000000000000'))
                    if ($grantsEnroll) { $lowPrivEnroll = $true; $lowPrivPrincipals += $idRef }
                    $grantsWrite = ($rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite') -or (($rights -match 'WriteProperty') -and ($objType -eq '00000000-0000-0000-0000-000000000000'))
                    if ($grantsWrite) { $lowPrivWriters += $idRef }
                }
            } catch { $aclRead = $false }
            if (-not $aclRead) {
                $allTemplateAclsRead = $false
                $adcsErrors += "Certificate template $($tpl.Name): its access list could not be read completely."
            }
            $isPublished = $publishedSet -contains $tpl.Name
            $esc = @()
            if ($isPublished -and $suppliesSubject -and $noApproval -and $hasAuthEku -and $lowPrivEnroll) { $esc += 'ESC1' }
            if ($isPublished -and $hasAnyPurpose -and $noApproval -and $lowPrivEnroll) { $esc += 'ESC2' }
            if ($isPublished -and $hasEnrollAgent -and $lowPrivEnroll) { $esc += 'ESC3' }
            if ($lowPrivWriters.Count -gt 0) { $esc += 'ESC4' }
            if ($isPublished -and $noSecurityExtension -and $hasAuthEku -and $lowPrivEnroll) { $esc += 'ESC9' }
            $templateRows += [pscustomobject]@{
                name = $tpl.Name; display_name = Get-RRSafeName $tpl.displayName; published = $isPublished
                enrollee_supplies_subject = $suppliesSubject; manager_approval_required = (-not $noApproval)
                authentication_eku = $hasAuthEku; any_purpose_eku = $hasAnyPurpose; enrollment_agent_eku = $hasEnrollAgent
                no_security_extension = $noSecurityExtension
                low_privileged_enroll = if ($lowPrivEnroll -or $aclRead) { $lowPrivEnroll } else { $null }; low_privileged_principals = @($lowPrivPrincipals | Sort-Object -Unique)
                low_privileged_writers = @($lowPrivWriters | Sort-Object -Unique)
                untranslated_principals = @($untranslatedPrincipals | Sort-Object -Unique)
                esc_findings = @($esc)
            }
            foreach ($e in $esc) {
                $sev = if ($e -eq 'ESC1' -or $e -eq 'ESC4') { 'critical' } else { 'high' }
                $what = switch ($e) {
                    'ESC1' { 'low-privileged enrollment with enrollee-supplied subject and an authentication EKU, so any user can request a certificate as a Domain Admin' }
                    'ESC2' { 'low-privileged enrollment for an Any-Purpose (or no-EKU) certificate, usable for authentication or as an enrollment agent' }
                    'ESC3' { 'low-privileged enrollment for an Enrollment Agent certificate, which can request certificates on behalf of other users' }
                    'ESC4' { "write access on the template object for $(@($lowPrivWriters | Sort-Object -Unique) -join ', '), so the template can be rewritten into an ESC1 template" }
                    'ESC9' { 'CT_FLAG_NO_SECURITY_EXTENSION with an authentication EKU and low-privileged enrollment, so the certificate maps by UPN without the SID binding' }
                }
                $adcsFindings += Get-RRFinding -Id ("ONPREM-ADCS-$e-" + $tpl.Name.Replace(' ', '-')) -Severity $sev `
                    -Title "$e vulnerable certificate template: $($tpl.Name)" `
                    -Description "$(if ($isPublished) { 'Published' } else { 'Unpublished' }) template '$($tpl.Name)' allows $e abuse ($what), a common domain-takeover path." `
                    -Observed "Template '$($tpl.Name)': published=$isPublished, enrollee_supplies_subject=$suppliesSubject, manager_approval=$(-not $noApproval), auth_eku=$hasAuthEku, low-privileged enrol=$(@($lowPrivPrincipals | Sort-Object -Unique) -join ', ')." `
                    -Expected 'Low-privileged principals cannot enrol for authentication certificates with a supplied subject, any-purpose or agent EKU, and cannot modify templates.' `
                    -Remediation "Remove low-privileged enrollment rights on '$($tpl.Name)', require manager approval, or unpublish the template; validate no legitimate dependency first." `
                    -Verify "Run the collector again and confirm '$($tpl.Name)' no longer flags $e." `
                    -Evidence ([pscustomobject]@{ template = $tpl.Name; esc = $e; low_privileged_principals = @($lowPrivPrincipals | Sort-Object -Unique); low_privileged_writers = @($lowPrivWriters | Sort-Object -Unique) }) `
                    -Controls @('AC.L2-3.1.5', 'IA.L2-3.5.3')
            }
        }
        $adcsItems += [pscustomobject]@{ category = 'certificate_templates'; data = @($templateRows | Select-Object -First 300) }
        if ($allTemplateAclsRead -and $templateRows.Count -gt 0 -and @($templateRows | Where-Object { $_.esc_findings.Count -gt 0 }).Count -eq 0) { $adcsPositives += Get-RRPositive -Id 'ONPREM-POS-ADCS-TEMPLATES' -Title "None of the $($templateRows.Count) certificate templates shows an enrollment-abuse indicator (ESC1/2/3/4/9)" -Evidence ([pscustomobject]@{ templates = $templateRows.Count; published = $publishedSet.Count }) }

        # CA host checks (read-only): web enrollment over HTTP (NTLM relay surface, ESC8), SAN editing flag (ESC6),
        # CA security for broad principals (ESC7). certutil only reads; a CA that cannot be reached is reported as such.
        $caRows = @()
        $caReadNotes = @{}
        $caSecurityRead = @{} # CAs whose CA\Security value was read (ESC7 was evaluated)
        $certutil = Get-Command certutil.exe -ErrorAction SilentlyContinue
        foreach ($ca in $caObjects) {
            $caHost = Get-RRSafeName $ca.dNSHostName
            $row = [ordered]@{ ca = $ca.Name; host = $caHost; reachable = $false; web_enrollment_http = $null; enrollment_server_http = @(); edit_flags = $null; san_flag_enabled = $null; broad_ca_rights = @(); assessable = $false }
            # CEP/CES endpoints published in the directory (msPKI-Enrollment-Servers: "priority\nauth\nrenewal\nURL")
            foreach ($es in @($ca.'msPKI-Enrollment-Servers')) { if ([string]$es -match '(?i)\bhttp://\S+') { $row['enrollment_server_http'] += $Matches[0] } }
            if ($caHost -and (Test-RRPort $caHost 445)) { $row['reachable'] = $true }
            # web enrollment (/certsrv) probe: an HTTP 401 with an NTLM/Negotiate challenge over plain HTTP is the relay surface
            if ($caHost -and (Test-RRPort $caHost 80 1000)) {
                try {
                    $req = [System.Net.HttpWebRequest]::Create("http://$caHost/certsrv/")
                    $req.Method = 'GET'; $req.Timeout = 3000; $req.AllowAutoRedirect = $false; $req.UseDefaultCredentials = $false
                    try { $resp = $req.GetResponse(); $row['web_enrollment_http'] = ([int]$resp.StatusCode -eq 200); $resp.Close() }
                    catch [System.Net.WebException] {
                        $r2 = $_.Exception.Response
                        if ($r2) { $row['web_enrollment_http'] = ([int]$r2.StatusCode -eq 401 -and ([string]$r2.Headers['WWW-Authenticate'] -match '(?i)NTLM|Negotiate')); $r2.Close() } else { $row['web_enrollment_http'] = $false }
                    }
                } catch { $row['web_enrollment_http'] = $null }
            } else { $row['web_enrollment_http'] = $false }
            if ($certutil -and $row['reachable']) {
                # A CA is assessable only when certutil read both values: each call must exit 0, the first must
                # print the policy module's EditFlags value and the second must print something. A refused or failed
                # read leaves SAN editing unknown ($null, never "disabled"), records no positive for the CA and is
                # named in the module errors with what certutil said. What one read did answer is still used.
                $caReadNote = ''
                try {
                    $cfg = "$caHost\$($ca.Name)"
                    $global:LASTEXITCODE = 0
                    $flagLines = @(& $certutil.Source -config $cfg -getreg 'policy\EditFlags' 2>&1 | ForEach-Object { [string]$_ })
                    $flagExit = $LASTEXITCODE
                    $flagsRead = ([int]$flagExit -eq 0 -and @($flagLines | Where-Object { $_ -match '(?i)EditFlags\s+REG_DWORD|\\PolicyModules\\.*EditFlags' }).Count -gt 0)
                    if ($flagsRead) {
                        $row['edit_flags'] = (($flagLines | Where-Object { $_ -match 'EditFlags' }) -join ' ').Trim()
                        $row['san_flag_enabled'] = (@($flagLines | Where-Object { $_ -match 'EDITF_ATTRIBUTESUBJECTALTNAME2' }).Count -gt 0)
                    } else {
                        $said = ([string](@($flagLines | Where-Object { $_.Trim() -ne '' }) | Select-Object -First 1)).Trim()
                        if ($said.Length -gt 200) { $said = $said.Substring(0, 200) }
                        $caReadNote = "certutil -getreg policy\EditFlags $(if ([int]$flagExit -ne 0) { "exited with code $flagExit" } else { 'printed no EditFlags value' })$(if ($said) { ": $said" })"
                    }
                    $global:LASTEXITCODE = 0
                    $secLines = @(& $certutil.Source -config $cfg -getreg 'CA\Security' 2>&1 | ForEach-Object { [string]$_ })
                    $secExit = $LASTEXITCODE
                    $secRead = ([int]$secExit -eq 0 -and @($secLines | Where-Object { $_.Trim() -ne '' }).Count -gt 0)
                    if ($secRead) {
                        $caSecurityRead[[string]$ca.Name] = $true
                        foreach ($l in $secLines) {
                            if ($l -match '(?i)^\s*Allow\s+(.+?)\s{2,}(.+?)\s*$') {
                                $perm = $Matches[1]; $who = $Matches[2]
                                if ($who -match $broadPrincipalPattern -and $perm -match '(?i)CA Administrator|Certificate Manager|Full Control|ManageCA|ManageCertificates') { $row['broad_ca_rights'] += "$who = $perm" }
                            }
                        }
                    } elseif (-not $caReadNote) {
                        $said = ([string](@($secLines | Where-Object { $_.Trim() -ne '' }) | Select-Object -First 1)).Trim()
                        if ($said.Length -gt 200) { $said = $said.Substring(0, 200) }
                        $caReadNote = "certutil -getreg CA\Security $(if ([int]$secExit -ne 0) { "exited with code $secExit" } else { 'printed nothing' })$(if ($said) { ": $said" })"
                    }
                    $row['assessable'] = ($flagsRead -and $secRead)
                } catch { $row['assessable'] = $false; $caReadNote = "certutil failed to run: $($_.Exception.Message)" }
                if ($caReadNote) { $caReadNotes[[string]$ca.Name] = $caReadNote }
            }
            $caRows += [pscustomobject]$row
        }
        $adcsItems += [pscustomobject]@{ category = 'certificate_authority_hosts'; data = @($caRows) }
        foreach ($cr in $caRows) {
            if ($cr.web_enrollment_http -eq $true -or @($cr.enrollment_server_http).Count -gt 0) {
                $adcsFindings += Get-RRFinding -Id ('ONPREM-ADCS-ESC8-' + (Get-RRSlug $cr.ca -Scope 'ca')) -Severity 'high' `
                    -Title "Certificate enrollment over plain HTTP on $($cr.host) (NTLM relay to the CA)" `
                    -Description 'Web enrollment or an enrollment web service reachable over HTTP accepts NTLM authentication; a relayed machine or user authentication can obtain a certificate for that identity.' `
                    -Observed "certsrv over HTTP: $($cr.web_enrollment_http); enrollment service URLs over HTTP: $(@($cr.enrollment_server_http) -join ', ')" -Expected 'Enrollment endpoints require HTTPS with Extended Protection for Authentication, or NTLM is disabled on them.' `
                    -Remediation 'Disable HTTP on the enrollment web endpoints, require HTTPS and enable Extended Protection for Authentication (or disable NTLM) on the CA web roles.' -Verify 'Run the collector again and confirm no enrollment endpoint answers over HTTP with an NTLM challenge.' `
                    -Evidence $cr -Controls @('SC.L2-3.13.8', 'IA.L2-3.5.3')
            }
            if ($cr.san_flag_enabled -eq $true) {
                $adcsFindings += Get-RRFinding -Id ('ONPREM-ADCS-ESC6-' + (Get-RRSlug $cr.ca -Scope 'ca')) -Severity 'critical' `
                    -Title "CA $($cr.ca) accepts requester-supplied subject alternative names (EDITF_ATTRIBUTESUBJECTALTNAME2)" `
                    -Description 'With this flag any enrollee can add an arbitrary UPN as a SAN to any template they can enrol in, including the default User template, and authenticate as that user.' `
                    -Observed "policy\EditFlags on $($cr.host): $($cr.edit_flags)" -Expected 'EDITF_ATTRIBUTESUBJECTALTNAME2 is not set.' `
                    -Remediation 'Clear EDITF_ATTRIBUTESUBJECTALTNAME2 on the CA (certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2) and restart the CA service under change control.' -Verify 'Run the collector again and confirm the flag is clear.' `
                    -Evidence $cr -Controls @('IA.L2-3.5.3', 'AC.L2-3.1.5')
            }
            if (@($cr.broad_ca_rights).Count -gt 0) {
                $adcsFindings += Get-RRFinding -Id ('ONPREM-ADCS-ESC7-' + (Get-RRSlug $cr.ca -Scope 'ca')) -Severity 'critical' `
                    -Title "Broad principals hold CA management rights on $($cr.ca)" `
                    -Description 'ManageCA or ManageCertificates for a broad group lets any member change CA policy, approve pending requests or issue certificates for other identities.' `
                    -Observed (@($cr.broad_ca_rights) -join '; ') -Expected 'Only the PKI administration group holds CA Administrator and Certificate Manager rights.' `
                    -Remediation 'Remove the broad principals from the CA security settings and delegate to a named PKI administration group.' -Verify 'Run the collector again and confirm no broad principal holds CA management rights.' `
                    -Evidence $cr -Controls @('AC.L2-3.1.5')
            }
            if ($cr.assessable -and $cr.san_flag_enabled -eq $false -and @($cr.broad_ca_rights).Count -eq 0) { $adcsPositives += Get-RRPositive -Id ('ONPREM-POS-ADCS-CA-' + (Get-RRSlug $cr.ca -Scope 'ca')) -Title "CA $($cr.ca): SAN editing disabled and no broad management rights" -Evidence ([pscustomobject]@{ ca = $cr.ca; host = $cr.host }) }
            # One read can answer and the other not: name only the check that was not evaluated (a finding from the
            # read that answered stays, so the error must not say that check was skipped).
            $caNotEvaluated = @(); if ($null -eq $cr.san_flag_enabled) { $caNotEvaluated += 'ESC6' }; if (-not $caSecurityRead.ContainsKey([string]$cr.ca)) { $caNotEvaluated += 'ESC7' }
            if ($caNotEvaluated.Count -eq 0) { $caNotEvaluated = @('ESC6', 'ESC7') }
            if (-not $cr.assessable -and $cr.host) { $adcsErrors += "CA $($cr.ca) on $($cr.host): CA registry not assessable from this host ($(if ($caReadNotes.ContainsKey([string]$cr.ca)) { $caReadNotes[[string]$cr.ca] } else { 'certutil or SMB/RPC unavailable' }))  -  $($caNotEvaluated -join '/') not evaluated" }
        }

        # ESC5: write access on the PKI containers themselves (NTAuthCertificates, the CA and template
        # containers, the Public Key Services root). A writer there can publish a rogue CA certificate the whole forest
        # trusts for logon, or rewrite every template at once. Read-only (Get-Acl); default grants are whitelisted.
        try {
            $pkiTargets = @(
                [pscustomobject]@{ label = 'Public Key Services'; dn = "CN=Public Key Services,CN=Services,$configDn" },
                [pscustomobject]@{ label = 'NTAuthCertificates'; dn = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$configDn" },
                [pscustomobject]@{ label = 'Certification Authorities'; dn = "CN=Certification Authorities,CN=Public Key Services,CN=Services,$configDn" },
                [pscustomobject]@{ label = 'Enrollment Services'; dn = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configDn" },
                [pscustomobject]@{ label = 'Certificate Templates'; dn = $templateContainer }
            )
            $pkiRows = @(); $esc5 = @(); $pkiUnread = 0
            foreach ($t in $pkiTargets) {
                try {
                    $r = Get-RRNonDefaultRights -DistinguishedName $t.dn
                    $bad = @($r.entries | Where-Object { $_.rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty \(all\)|ExtendedRight \(All\)' })
                    $pkiRows += [pscustomobject]@{ target_label = $t.label; target_dn = $t.dn; owner = $r.owner; non_default_entries = @($bad | Select-Object -First 50) }
                    foreach ($e in $bad) { $esc5 += [pscustomobject]@{ target = $t.label; principal = $e.principal; rights = $e.rights } }
                } catch { $adcsErrors += "PKI container ACL read failed for $($t.label): $($_.Exception.Message)"; $pkiUnread++ }
            }
            $adcsItems += [pscustomobject]@{ category = 'pki_container_acls'; data = @($pkiRows) }
            foreach ($grp in @($esc5 | Group-Object principal)) { Register-RRSlugName $grp.Name -Scope 'pki' }
            foreach ($grp in @($esc5 | Group-Object principal | Select-Object -First 50)) {
                $targets = @($grp.Group | ForEach-Object { "$($_.target): $($_.rights)" })
                $adcsFindings += Get-RRFinding -Id ('ONPREM-ADCS-ESC5-' + (Get-RRSlug $grp.Name -Scope 'pki')) -Severity 'critical' `
                    -Title "ESC5: $($grp.Name) can write to the PKI configuration containers" `
                    -Description "$($grp.Name) holds write-class rights on $($targets.Count) PKI container(s). Writing NTAuthCertificates publishes a certificate authority the whole forest accepts for smart-card and PKINIT logon; writing the template or enrollment containers rewrites what every CA issues." `
                    -Observed ($targets -join '; ') -Expected 'Only Enterprise Admins, Domain Admins of the root domain, SYSTEM and the Cert Publishers defaults hold write rights on the Public Key Services containers.' `
                    -Remediation "1) Confirm the business owner of the entry (PKI administration delegation is normally done on the CA, not on these containers).`n2) In ADSI Edit (Configuration partition) open Services > Public Key Services, the listed container > Properties > Security > Advanced and remove the non-default entry for $($grp.Name).`n3) Verify (read-only): (Get-Acl 'AD:\CN=NTAuthCertificates,CN=Public Key Services,CN=Services,<configuration DN>').Access | Where-Object IdentityReference -like '*$($grp.Name)*'." `
                    -Verify "Run the collector again and confirm $($grp.Name) holds no write rights on the PKI containers." `
                    -Evidence ([pscustomobject]@{ principal = $grp.Name; targets = @($targets) }) -Controls @('AC.L2-3.1.5', 'IA.L2-3.5.3')
            }
            # The check speaks for every PKI container, so every one of them must have been read
            if ($esc5.Count -eq 0 -and $pkiRows.Count -gt 0 -and $pkiUnread -eq 0) { $adcsPositives += Get-RRPositive -Id 'ONPREM-POS-ADCS-ESC5' -Title 'The PKI configuration containers carry only default write permissions (no ESC5 exposure)' -Evidence ([pscustomobject]@{ containers = @($pkiRows | ForEach-Object { $_.target_label }) }) }
        } catch { $adcsErrors += "PKI container ACL review failed: $($_.Exception.Message)" }
    } catch {
        $adcsErrors += $_.Exception.Message
    }
    $moduleResults['ADCS'] = Get-RRModuleResult -Items $adcsItems -Findings $adcsFindings -Errors $adcsErrors -Positives $adcsPositives
}

# ---- Group Policy inventory + hygiene ---------------------------------
# Unlinked, disabled, empty, stale and orphaned GPOs are clean-up work and an attack surface (a forgotten GPO
# with write access is a privilege path). Each check is read-only; GPO reports are read, never written.
if (Test-RRModule 'GroupPolicy') {
    $gpoItems = @()
    $gpoFindings = @()
    $gpoPositives = @()
    $gpoErrors = @()
    try {
        Import-Module GroupPolicy -ErrorAction Stop
        $staleCutoff = [DateTime]::UtcNow.AddDays(-365)
        $allGpos = @(Get-GPO -All)
        $gpos = @(); $unlinked = @(); $disabled = @(); $empty = @(); $stale = @(); $weakPerms = @()
        $gpoReports = @{}
        $permissionsComplete = $true
        foreach ($g in $allGpos) {
            $links = @(); $enabledLinks = 0; $reportRead = $false
            try {
                [xml]$report = Get-GPOReport -Guid $g.Id -ReportType Xml
                if ($null -eq $report -or $report.DocumentElement.LocalName -ne 'GPO') { throw 'Missing GPO report' }
                foreach ($l in @($report.GPO.LinksTo)) { if ($null -ne $l) { $links += [string]$l.SOMPath; if ([string]$l.Enabled -eq 'true') { $enabledLinks++ } } }
                $gpoReports[[string]$g.Id.Guid.ToUpperInvariant()] = $report
                $reportRead = $true
            } catch { $gpoErrors += "Group Policy $($g.DisplayName): could not read report." }
            $compVer = 0; $userVer = 0
            try { $compVer = [int]$g.Computer.DSVersion; $userVer = [int]$g.User.DSVersion } catch { }
            $isDisabled = ([string]$g.GpoStatus -eq 'AllSettingsDisabled')
            $isEmpty = ($compVer -eq 0 -and $userVer -eq 0)
            $isUnlinked = if ($reportRead) { $links.Count -eq 0 -or $enabledLinks -eq 0 } else { $null }
            $isStale = if ($reportRead) { $isUnlinked -and $g.ModificationTime.ToUniversalTime() -lt $staleCutoff } else { $null }
            $row = [pscustomobject]@{
                id = $g.Id.Guid; display_name = $g.DisplayName; gpo_status = Get-RRSafeName $g.GpoStatus
                modification_time = $g.ModificationTime.ToUniversalTime().ToString('o'); creation_time = $g.CreationTime.ToUniversalTime().ToString('o')
                links = @($links); enabled_links = if ($reportRead) { $enabledLinks } else { $null }; computer_version = $compVer; user_version = $userVer
                unlinked = $isUnlinked; disabled = $isDisabled; empty = $isEmpty; stale = $isStale
            }
            $gpos += $row
            if ($isUnlinked) { $unlinked += $g.DisplayName }
            if ($isDisabled) { $disabled += $g.DisplayName }
            if ($isEmpty) { $empty += $g.DisplayName }
            if ($isStale) { $stale += $g.DisplayName }
            try {
                foreach ($perm in @(Get-GPPermission -Guid $g.Id -All)) {
                    $who = [string]$perm.Trustee.Name; $lvl = [string]$perm.Permission
                    if ($who -match '(?i)^(Authenticated Users|Everyone|Domain Users|Domain Computers)$' -and $lvl -match 'GpoEdit|GpoEditDeleteModifySecurity|GpoCustom') {
                        $weakPerms += [pscustomobject]@{ gpo = $g.DisplayName; trustee = $who; permission = $lvl }
                    }
                }
            } catch { $permissionsComplete = $false; $gpoErrors += "Group Policy $($g.DisplayName): could not read permissions." }
        }
        $gpoItems += [pscustomobject]@{ category = 'group_policy_inventory'; data = @($gpos | Select-Object -First 500) }
        # orphaned: a SYSVOL policy folder with no matching GPO object (or vice versa)
        $orphaned = @()
        try {
            $sysvolPolicies = Join-Path ("\\" + $domain.DNSRoot + "\SYSVOL\" + $domain.DNSRoot) 'Policies'
            $knownIds = @($allGpos | ForEach-Object { '{' + $_.Id.Guid.ToUpperInvariant() + '}' })
            foreach ($dir in @(Get-ChildItem -Path $sysvolPolicies -Directory -ErrorAction Stop)) {
                if ($dir.Name -match '^\{[0-9A-Fa-f-]{36}\}$' -and ($knownIds -notcontains $dir.Name.ToUpperInvariant())) { $orphaned += $dir.Name }
            }
        } catch { $gpoErrors += "SYSVOL orphan check unavailable: $($_.Exception.Message)" }
        $gpoItems += [pscustomobject]@{ category = 'gpo_hygiene'; data = @([pscustomobject]@{ total = $allGpos.Count; unlinked = @($unlinked); disabled = @($disabled); empty = @($empty); stale = @($stale); orphaned_sysvol_folders = @($orphaned); weak_permissions = @($weakPerms) }) }
        if ($weakPerms.Count -gt 0) {
            $gpoFindings += Get-RRFinding -Id 'ONPREM-GPO-PERMS-001' -Severity 'high' `
                -Title "$($weakPerms.Count) Group Policy object(s) can be edited by broad groups" `
                -Description 'Authenticated Users, Everyone, Domain Users or Domain Computers hold edit rights on a GPO; anyone in that group can push settings, scripts or scheduled tasks to every computer the GPO applies to.' `
                -Observed ((@($weakPerms | Select-Object -First 10 | ForEach-Object { "$($_.gpo): $($_.trustee) ($($_.permission))" })) -join '; ') -Expected 'Broad groups hold at most Read/Apply on every GPO.' `
                -Remediation 'Remove edit rights for broad groups on the listed GPOs and delegate editing to a named Group Policy administration group.' `
                -Verify 'Run the collector again and confirm no GPO grants edit rights to a broad group.' `
                -Evidence ([pscustomobject]@{ permissions = @($weakPerms | Select-Object -First 50) }) -Controls @('CM.L2-3.4.2', 'AC.L2-3.1.5')
        } elseif ($allGpos.Count -gt 0 -and $permissionsComplete) { $gpoPositives += Get-RRPositive -Id 'ONPREM-POS-GPO-PERMS' -Title "No broad group can edit any of the $($allGpos.Count) Group Policy objects" -Evidence ([pscustomobject]@{ gpos = $allGpos.Count }) }
        if ($orphaned.Count -gt 0) {
            $gpoFindings += Get-RRFinding -Id 'ONPREM-GPO-ORPHANED-001' -Severity 'medium' `
                -Title "$($orphaned.Count) orphaned policy folder(s) in SYSVOL" `
                -Description 'SYSVOL contains policy folders with no matching Group Policy object; they are replicated to every domain controller, may still carry scripts or credentials, and are invisible to the Group Policy console.' `
                -Observed "Folders without a GPO: $(@($orphaned | Select-Object -First 10) -join ', ')" -Expected 'Every SYSVOL policy folder matches a Group Policy object.' `
                -Remediation 'Confirm the folders belong to no GPO (including other domains in the forest), archive their content if needed, then remove them under change control.' `
                -Verify 'Run the collector again and confirm no orphaned policy folders remain.' `
                -Evidence ([pscustomobject]@{ folders = @($orphaned | Select-Object -First 50) }) -Controls @('CM.L2-3.4.1', 'CM.L2-3.4.2')
        }
        if (($unlinked.Count + $disabled.Count + $empty.Count) -gt 0) {
            $gpoFindings += Get-RRFinding -Id 'ONPREM-GPO-CLEANUP-001' -Severity 'low' `
                -Title "Group Policy clean-up: $($unlinked.Count) unlinked, $($disabled.Count) disabled, $($empty.Count) empty ($($stale.Count) stale over a year)" `
                -Description 'Unlinked, disabled and empty GPOs accumulate, slow policy processing reviews and hide the policies that matter; unlinked GPOs older than a year are almost always safe to archive.' `
                -Observed "$($allGpos.Count) GPOs: $($unlinked.Count) unlinked, $($disabled.Count) disabled, $($empty.Count) empty, $($stale.Count) unlinked for over a year." -Expected 'Every GPO is linked, enabled and carries settings.' `
                -Remediation 'Back up the listed GPOs (Backup-GPO), then delete the unlinked and empty ones and re-enable or remove the disabled ones through the change process.' `
                -Verify 'Run the collector again and confirm the clean-up counts are zero or documented as intentional.' `
                -Evidence ([pscustomobject]@{ unlinked = @($unlinked | Select-Object -First 50); disabled = @($disabled | Select-Object -First 50); empty = @($empty | Select-Object -First 50); stale = @($stale | Select-Object -First 50) }) -Controls @('CM.L2-3.4.1')
        } elseif ($allGpos.Count -gt 0 -and $gpoReports.Count -eq $allGpos.Count) { $gpoPositives += Get-RRPositive -Id 'ONPREM-POS-GPO-CLEANUP' -Title 'Every GPO is linked, enabled and carries settings' -Evidence ([pscustomobject]@{ gpos = $allGpos.Count }) }

        # Group Policy Preferences passwords (cpassword) in SYSVOL. The AES key that protects them is public
        # (MS14-025), so every domain user can recover the password. Files are read, never changed; capped at 2000 XML files.
        # The listing no longer fails without a trace. What could not be listed is kept (-ErrorVariable) and
        # named in the module errors, as is a preference file that was listed and could not be read, and a scan that
        # stopped at its cap. "No stored password" is recorded only when all of SYSVOL was listed and every preference
        # file was read; a password found in the part that was read is still a finding.
        try {
            $sysvolRoot = "\\" + $domain.DNSRoot + "\SYSVOL\" + $domain.DNSRoot
            $prefListErrors = @()
            $prefAll = @(Get-ChildItem -Path (Join-Path $sysvolRoot 'Policies') -Recurse -Filter *.xml -File -ErrorAction SilentlyContinue -ErrorVariable prefListErrors | Where-Object { $_.FullName -match '[\\/]Preferences[\\/]' })
            $prefFiles = @($prefAll | Select-Object -First 2000)
            $prefListFailed = @(@($prefListErrors) | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { [string]$_.Exception.Message } | Sort-Object -Unique)
            $prefUnread = @()
            $cpassHits = @()
            foreach ($f in $prefFiles) {
                try {
                    $text = [IO.File]::ReadAllText($f.FullName)
                    $n = @([regex]::Matches($text, '(?i)cpassword="[^"]+"')).Count
                    if ($n -gt 0) {
                        $gpoGuid = ''; if ($f.FullName -match '\{([0-9A-Fa-f-]{36})\}') { $gpoGuid = $Matches[1].ToUpperInvariant() }
                        $gpoName = $gpoGuid; $known = $allGpos | Where-Object { $_.Id.Guid.ToUpperInvariant() -eq $gpoGuid } | Select-Object -First 1; if ($known) { $gpoName = $known.DisplayName }
                        $cpassHits += [pscustomobject]@{ gpo = $gpoName; gpo_id = $gpoGuid; file = $f.Name; path = $f.FullName; cpassword_values = $n }
                    }
                } catch { $prefEx = $_.Exception; while ($prefEx.InnerException) { $prefEx = $prefEx.InnerException }; $prefUnread += "$($f.Name) in $(Split-Path -Parent $f.FullName): $($prefEx.Message)" }
            }
            if ($prefListFailed.Count -gt 0) { $gpoErrors += "SYSVOL listing for the Group Policy Preferences password scan failed ($($prefListFailed.Count) path(s)): $(@($prefListFailed | Select-Object -First 5) -join '; ')" }
            if ($prefUnread.Count -gt 0) { $gpoErrors += "Group Policy Preferences file(s) listed in SYSVOL and not read ($($prefUnread.Count)): $(@($prefUnread | Select-Object -First 5) -join '; ')" }
            if ($prefAll.Count -gt $prefFiles.Count) { $gpoErrors += "Group Policy Preferences password scan read the first $($prefFiles.Count) of $($prefAll.Count) preference files in SYSVOL; the rest were not scanned" }
            $prefScanComplete = ($prefListFailed.Count -eq 0 -and $prefUnread.Count -eq 0 -and $prefAll.Count -le $prefFiles.Count)
            $prefScanned = $prefFiles.Count - $prefUnread.Count
            $gpoItems += [pscustomobject]@{ category = 'group_policy_preferences_passwords'; data = @([pscustomobject]@{ preference_files_scanned = $prefScanned; files_with_cpassword = @($cpassHits | Select-Object -First 100); scan_cap = 2000 }) }
            if ($cpassHits.Count -gt 0) {
                $gpoFindings += Get-RRFinding -Id 'ONPREM-GPO-CPASSWORD-001' -Severity 'critical' `
                    -Title "$($cpassHits.Count) Group Policy Preferences file(s) in SYSVOL contain a stored password (cpassword)" `
                    -Description 'Group Policy Preferences encrypt stored passwords with a fixed AES key Microsoft published in 2012; any domain user can read SYSVOL and decrypt them in seconds. The accounts involved (local administrators, scheduled-task and service accounts, mapped-drive credentials) are exposed to the whole domain.' `
                    -Observed ((@($cpassHits | Select-Object -First 10 | ForEach-Object { "$($_.gpo): $($_.file) ($($_.cpassword_values) value(s))" })) -join '; ') -Expected 'No Group Policy Preferences XML file in SYSVOL carries a cpassword attribute.' `
                    -Remediation "1) Open each listed GPO in Group Policy Management, find the preference item (Local Users and Groups, Scheduled Tasks, Services, Drive Maps, Data Sources) and remove the stored credential; use Windows LAPS for local administrators and group managed service accounts for tasks and services.`n2) Rotate every password that was stored; treat those accounts as exposed.`n3) Confirm the GPO version increments so the XML in SYSVOL is rewritten without cpassword.`n4) Verify (read-only): Get-ChildItem \\<domain>\SYSVOL\<domain>\Policies -Recurse -Filter *.xml | Select-String cpassword." `
                    -Verify 'Run the collector again and confirm no preference file carries cpassword.' `
                    -Evidence ([pscustomobject]@{ gpos = @($cpassHits | ForEach-Object { $_.gpo } | Sort-Object -Unique | Select-Object -First 25); files = @($cpassHits | Select-Object -First 50) }) -Controls @('IA.L2-3.5.10', 'SC.L2-3.13.16')
            } elseif ($prefScanComplete) { $gpoPositives += Get-RRPositive -Id 'ONPREM-POS-GPO-CPASSWORD' -Title "No Group Policy Preferences file carries a stored password ($($prefScanned) preference file(s) scanned)" -Evidence ([pscustomobject]@{ preference_files_scanned = $prefScanned }) }
        } catch { $gpoErrors += "Group Policy Preferences password scan unavailable: $($_.Exception.Message)" }

        # SYSVOL and NETLOGON permissions: whoever can write there writes logon scripts and policy files that
        # every computer and user executes.
        try {
            $shareTargets = @(
                [pscustomobject]@{ label = 'SYSVOL Policies'; path = (Join-Path $sysvolRoot 'Policies') },
                [pscustomobject]@{ label = 'SYSVOL scripts (NETLOGON)'; path = (Join-Path $sysvolRoot 'scripts') }
            )
            $shareRows = @(); $shareHits = @()
            $writeMask = '(?i)FullControl|Modify|\bWrite\b|WriteData|AppendData|CreateFiles|CreateDirectories|Delete|ChangePermissions|TakeOwnership'
            foreach ($st in $shareTargets) {
                try {
                    $facl = Get-Acl -Path $st.path
                    $entries = @()
                    foreach ($ace in @($facl.Access)) {
                        if ((Get-RRSafeName $ace.AccessControlType) -ne 'Allow') { continue }
                        $who = Resolve-RRPrincipal $ace.IdentityReference
                        $rightsText = [string]$ace.FileSystemRights
                        if ($rightsText -match $writeMask) { $entries += [pscustomobject]@{ principal = $who; rights = $rightsText; inherited = [bool]$ace.IsInherited } }
                    }
                    $shareRows += [pscustomobject]@{ target_label = $st.label; path = $st.path; owner = (Resolve-RRPrincipal $facl.Owner); write_entries = @($entries | Select-Object -First 50) }
                    foreach ($e in $entries) { if ($e.principal -match $broadPrincipalPattern -or ($e.principal -notmatch $knownAdminPattern -and $e.principal -notmatch '(?i)(^|\\)(Server Operators|Group Policy Creator Owners)$')) { $shareHits += [pscustomobject]@{ target = $st.label; principal = $e.principal; rights = $e.rights } } }
                } catch { $shareRows += [pscustomobject]@{ target_label = $st.label; path = $st.path; error = 'not readable'; write_entries = @() } }
            }
            $gpoItems += [pscustomobject]@{ category = 'sysvol_netlogon_permissions'; data = @($shareRows) }
            if ($shareHits.Count -gt 0) {
                $broadHit = @($shareHits | Where-Object { $_.principal -match $broadPrincipalPattern }).Count -gt 0
                $gpoFindings += Get-RRFinding -Id 'ONPREM-SYSVOL-ACL-001' -Severity $(if ($broadHit) { 'critical' } else { 'high' }) `
                    -Title "$($shareHits.Count) non-default principal(s) can write to SYSVOL or NETLOGON" `
                    -Description 'SYSVOL carries every Group Policy template and NETLOGON every logon script; a principal that can write there can plant a script or a policy that runs as SYSTEM on every computer and as every user at next logon. Only the default administrative groups should hold write rights.' `
                    -Observed ((@($shareHits | Select-Object -First 10 | ForEach-Object { "$($_.target): $($_.principal) ($($_.rights))" })) -join '; ') -Expected 'Write, modify and full-control entries on SYSVOL and NETLOGON belong only to Administrators, Domain Admins, Enterprise Admins, SYSTEM, CREATOR OWNER, Server Operators and Group Policy Creator Owners.' `
                    -Remediation "1) On a domain controller open the Security tab of %SystemRoot%\SYSVOL\sysvol\<domain>\Policies and ...\scripts and remove the write-class entries for the listed principals (DFSR replicates the change to every DC).`n2) If a product needs to publish scripts, give it a dedicated subfolder with its own ACL instead.`n3) Verify (read-only): (Get-Acl \\<domain>\NETLOGON).Access | Select-Object IdentityReference, FileSystemRights, AccessControlType." `
                    -Verify 'Run the collector again and confirm no non-default principal holds write rights on SYSVOL or NETLOGON.' `
                    -Evidence ([pscustomobject]@{ entries = @($shareHits | Select-Object -First 50); principal = (@($shareHits | Select-Object -First 1 -ExpandProperty principal) -join '') }) -Controls @('AC.L2-3.1.5', 'CM.L2-3.4.2')
            } elseif (@($shareRows | Where-Object { -not $_.error }).Count -gt 0) { $gpoPositives += Get-RRPositive -Id 'ONPREM-POS-SYSVOL-ACL' -Title 'Only default administrative principals can write to SYSVOL and NETLOGON' -Evidence ([pscustomobject]@{ targets = @($shareRows | ForEach-Object { $_.target_label }) }) }
        } catch { $gpoErrors += "SYSVOL/NETLOGON permission review unavailable: $($_.Exception.Message)" }

        # User rights assignments in the GPOs linked to the Domain Controllers OU, and the Kerberos ticket
        # policy in the GPOs linked to the domain, read from the Group Policy reports already fetched above.
        try {
            $domainLinked = @(); $dcLinked = @(); $unreadLinkScopes = @()
            foreach ($somDn in @($domain.DistinguishedName, $domain.DomainControllersContainer)) {
                try {
                    $som = Get-ADObject -Identity $somDn -Properties gPLink
                    if ($null -eq $som) { throw 'Missing policy link scope' }
                    foreach ($m in [regex]::Matches([string]$som.gPLink, '\[LDAP://[Cc][Nn]=\{([0-9A-Fa-f-]{36})\}[^;\]]*;(\d+)\]')) {
                        if (([int]$m.Groups[2].Value -band 1) -ne 0) { continue } # link disabled
                        if ($somDn -eq $domain.DistinguishedName) { $domainLinked += $m.Groups[1].Value.ToUpperInvariant() } else { $dcLinked += $m.Groups[1].Value.ToUpperInvariant() }
                    }
                } catch { $unreadLinkScopes += $somDn; $gpoErrors += "Group Policy scope ${somDn}: could not read links." }
            }
            $sensitiveRights = @{
                'SeTcbPrivilege' = @{ label = 'Act as part of the operating system'; allow = '^$' }
                'SeCreateTokenPrivilege' = @{ label = 'Create a token object'; allow = '^$' }
                'SeTrustedCredManAccessPrivilege' = @{ label = 'Access Credential Manager as a trusted caller'; allow = '^$' }
                'SeSyncAgentPrivilege' = @{ label = 'Synchronize directory service data'; allow = '^$' }
                'SeDebugPrivilege' = @{ label = 'Debug programs'; allow = $knownAdminPattern }
                'SeEnableDelegationPrivilege' = @{ label = 'Enable computer and user accounts to be trusted for delegation'; allow = $knownAdminPattern }
                'SeTakeOwnershipPrivilege' = @{ label = 'Take ownership of files or other objects'; allow = $knownAdminPattern }
                'SeManageVolumePrivilege' = @{ label = 'Perform volume maintenance tasks'; allow = $knownAdminPattern }
                'SeRemoteInteractiveLogonRight' = @{ label = 'Allow log on through Remote Desktop Services'; allow = $knownAdminPattern }
                'SeMachineAccountPrivilege' = @{ label = 'Add workstations to domain'; allow = $knownAdminPattern }
                'SeSecurityPrivilege' = @{ label = 'Manage auditing and security log'; allow = ($knownAdminPattern.TrimEnd(')$') + '|Exchange Servers|Exchange Enterprise Servers)$') }
                'SeBackupPrivilege' = @{ label = 'Back up files and directories'; allow = ($knownAdminPattern.TrimEnd(')$') + '|Backup Operators|Server Operators)$') }
                'SeRestorePrivilege' = @{ label = 'Restore files and directories'; allow = ($knownAdminPattern.TrimEnd(')$') + '|Backup Operators|Server Operators)$') }
                'SeLoadDriverPrivilege' = @{ label = 'Load and unload device drivers'; allow = ($knownAdminPattern.TrimEnd(')$') + '|Print Operators)$') }
                'SeInteractiveLogonRight' = @{ label = 'Allow log on locally'; allow = ($knownAdminPattern.TrimEnd(')$') + '|Account Operators|Backup Operators|Print Operators|Server Operators)$') }
                'SeImpersonatePrivilege' = @{ label = 'Impersonate a client after authentication'; allow = ($knownAdminPattern.TrimEnd(')$') + '|LOCAL SERVICE|NETWORK SERVICE|SERVICE|IIS_IUSRS)$') }
                'SeAssignPrimaryTokenPrivilege' = @{ label = 'Replace a process level token'; allow = ($knownAdminPattern.TrimEnd(')$') + '|LOCAL SERVICE|NETWORK SERVICE)$') }
            }
            $rightsRows = @(); $rightsHits = @()
            foreach ($gid in @($dcLinked | Sort-Object -Unique)) {
                if (-not $gpoReports.ContainsKey($gid)) { continue }
                $rep = $gpoReports[$gid]
                $gName = $gid; $known = $allGpos | Where-Object { $_.Id.Guid.ToUpperInvariant() -eq $gid } | Select-Object -First 1; if ($known) { $gName = $known.DisplayName }
                foreach ($ura in @($rep.SelectNodes("//*[local-name()='UserRightsAssignment']"))) {
                    $rName = ''; try { $rName = [string]$ura.SelectSingleNode("*[local-name()='Name']").InnerText } catch { }
                    if (-not $rName -or -not $sensitiveRights.ContainsKey($rName)) { continue }
                    $members = @()
                    foreach ($mem in @($ura.SelectNodes("*[local-name()='Member']"))) {
                        $mName = ''; try { $mName = [string]$mem.SelectSingleNode("*[local-name()='Name']").InnerText } catch { }
                        if (-not $mName) { try { $mName = [string]$mem.SelectSingleNode("*[local-name()='SID']").InnerText } catch { } }
                        if ($mName) { $members += (Resolve-RRPrincipal $mName) }
                    }
                    $rightsRows += [pscustomobject]@{ gpo = $gName; right = $rName; label = $sensitiveRights[$rName].label; members = @($members) }
                    foreach ($mName in $members) { if ($mName -notmatch $sensitiveRights[$rName].allow) { $rightsHits += [pscustomobject]@{ gpo = $gName; right = $rName; label = $sensitiveRights[$rName].label; principal = $mName; broad = ($mName -match $broadPrincipalPattern) } } }
                }
            }
            $gpoItems += [pscustomobject]@{ category = 'dc_user_rights'; data = @($rightsRows | Select-Object -First 200) }
            if ($rightsHits.Count -gt 0) {
                $gpoFindings += Get-RRFinding -Id 'ONPREM-GPO-DC-USERRIGHTS-001' -Severity $(if (@($rightsHits | Where-Object { $_.broad }).Count -gt 0) { 'critical' } else { 'high' }) `
                    -Title "$($rightsHits.Count) sensitive user right(s) on the domain controllers are granted outside the default administrative groups" `
                    -Description 'User rights in the Domain Controllers policy decide who can log on to a DC, debug LSASS, back up or restore NTDS.dit, load drivers or enable delegation. Each of those is domain control; a grant to any group outside the administrative defaults is a Tier-0 path that no group-membership review shows.' `
                    -Observed ((@($rightsHits | Select-Object -First 10 | ForEach-Object { "$($_.gpo): $($_.label) -> $($_.principal)" })) -join '; ') -Expected 'Sensitive user rights in the GPOs linked to the Domain Controllers OU are held only by the default administrative groups (and by nobody for Act as part of the operating system, Create a token object, Synchronize directory service data and Access Credential Manager as a trusted caller).' `
                    -Remediation "1) In Group Policy Management open the listed GPO > Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > User Rights Assignment.`n2) Remove the listed principal from each right (keep the CIS default set) and let the DCs refresh policy.`n3) Verify (read-only): Get-GPOReport -Name '<gpo>' -ReportType Html, or on a DC: whoami /priv for a test account." `
                    -Verify 'Run the collector again and confirm no sensitive user right on the DC policies is held outside the default groups.' `
                    -Evidence ([pscustomobject]@{ grants = @($rightsHits | Select-Object -First 50); accounts = @($rightsHits | Select-Object -First 25 -ExpandProperty principal | Sort-Object -Unique) }) -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.7')
            } elseif ($rightsRows.Count -gt 0 -and $unreadLinkScopes -notcontains $domain.DomainControllersContainer -and @($dcLinked | Where-Object { -not $gpoReports.ContainsKey($_) }).Count -eq 0) { $gpoPositives += Get-RRPositive -Id 'ONPREM-POS-GPO-DC-USERRIGHTS' -Title "Sensitive user rights in the $(@($dcLinked | Sort-Object -Unique).Count) DC-linked GPO(s) stay with the default administrative groups" -Evidence ([pscustomobject]@{ rights_reviewed = $rightsRows.Count }) }

            # Kerberos policy (domain-linked GPOs): MaxTicketAge 10 h, MaxRenewAge 7 d, MaxServiceAge 600 min, MaxClockSkew 5 min
            $kerbPolRows = @(); $kerbReasons = @()
            $kerbBaseline = @{ MaxTicketAge = @{ max = 10; unit = 'hours' }; MaxRenewAge = @{ max = 7; unit = 'days' }; MaxServiceAge = @{ max = 600; unit = 'minutes' }; MaxClockSkew = @{ max = 5; unit = 'minutes' } }
            foreach ($gid in @($domainLinked | Sort-Object -Unique)) {
                if (-not $gpoReports.ContainsKey($gid)) { continue }
                $rep = $gpoReports[$gid]
                $gName = $gid; $known = $allGpos | Where-Object { $_.Id.Guid.ToUpperInvariant() -eq $gid } | Select-Object -First 1; if ($known) { $gName = $known.DisplayName }
                foreach ($acc in @($rep.SelectNodes("//*[local-name()='Account']"))) {
                    $aName = ''; $aType = ''; $aValue = $null
                    try { $aName = [string]$acc.SelectSingleNode("*[local-name()='Name']").InnerText } catch { }
                    try { $aType = [string]$acc.SelectSingleNode("*[local-name()='Type']").InnerText } catch { }
                    if ($aType -ne 'Kerberos') { continue }
                    try { $aValue = [int]$acc.SelectSingleNode("*[local-name()='SettingNumber']").InnerText } catch { try { $aValue = [string]$acc.SelectSingleNode("*[local-name()='SettingBoolean']").InnerText } catch { } }
                    $kerbPolRows += [pscustomobject]@{ gpo = $gName; setting = $aName; value = $aValue }
                    if ($kerbBaseline.ContainsKey($aName) -and $aValue -is [int] -and $aValue -gt $kerbBaseline[$aName].max) { $kerbReasons += "$aName = $aValue $($kerbBaseline[$aName].unit) (expected $($kerbBaseline[$aName].max) or less) in '$gName'" }
                    if ($aName -eq 'TicketValidateClient' -and ([string]$aValue) -match '(?i)false') { $kerbReasons += "TicketValidateClient = false in '$gName' (expected true)" }
                }
            }
            $gpoItems += [pscustomobject]@{ category = 'kerberos_policy'; data = @($kerbPolRows) }
            if ($kerbReasons.Count -gt 0) {
                $gpoFindings += Get-RRFinding -Id 'ONPREM-KERBEROS-POLICY-001' -Severity 'low' `
                    -Title "Kerberos ticket policy is looser than the baseline ($($kerbReasons.Count) setting(s))" `
                    -Description 'Longer ticket and renewal lifetimes extend how long a stolen or forged ticket keeps working; a wider clock skew widens the replay window. The defaults (10 hours, 7 days, 5 minutes) are the baseline.' `
                    -Observed ($kerbReasons -join '; ') -Expected 'MaxTicketAge 10 hours or less, MaxRenewAge 7 days or less, MaxServiceAge 600 minutes or less, MaxClockSkew 5 minutes or less, TicketValidateClient enabled.' `
                    -Remediation "1) In Group Policy Management edit the Default Domain Policy: Account Policies > Kerberos Policy.`n2) Restore the listed settings to the baseline values.`n3) Verify (read-only): Get-GPOReport -Name 'Default Domain Policy' -ReportType Xml and read the Kerberos Account entries." `
                    -Verify 'Run the collector again and confirm every Kerberos policy setting is at or below the baseline.' `
                    -Evidence ([pscustomobject]@{ domain = $domain.DNSRoot; settings = @($kerbPolRows) }) -Controls @('IA.L2-3.5.2', 'AC.L2-3.1.11')
            } elseif ($kerbPolRows.Count -gt 0 -and $unreadLinkScopes -notcontains $domain.DistinguishedName -and @($domainLinked | Where-Object { -not $gpoReports.ContainsKey($_) }).Count -eq 0) { $gpoPositives += Get-RRPositive -Id 'ONPREM-POS-KERBEROS-POLICY' -Title 'Kerberos ticket policy is at the baseline' -Evidence ([pscustomobject]@{ settings = @($kerbPolRows) }) }
        } catch { $gpoErrors += "user rights / Kerberos policy review unavailable: $($_.Exception.Message)" }
    } catch {
        $gpoErrors += "Group Policy inventory unavailable: $($_.Exception.Message)"
    }
    $moduleResults['GroupPolicy'] = Get-RRModuleResult -Items $gpoItems -Findings $gpoFindings -Errors $gpoErrors -Positives $gpoPositives
}

# ---- Domain controller hardening ----------------------------------------
# Protocol hardening on every domain controller, read from each DC's registry (remote registry first, local when
# the collector runs on that DC) and from the directory itself. Nothing is changed; a DC that cannot be read is
# reported as "not readable" rather than assumed compliant.
if (Test-RRModule 'ADHardening') {
    $hardItems = @()
    $hardFindings = @()
    $hardPositives = @()
    $hardErrors = @()
    try {
        $dcs = @(Get-RRDomainControllers | ForEach-Object { $_.hostname })
        $localFqdn = $script:localFqdn
        $readReg = {
            param($hostName, $keyPath, $valueName)
            return (Get-RRRegistryValue -ComputerName $hostName -KeyPath $keyPath -ValueName $valueName)
        }
        $checks = @(
            @{ key = 'ldap_signing'; path = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'; name = 'LDAPServerIntegrity'; good = { param($v) [int]$v -eq 2 }; default = 1; label = 'LDAP server signing requirement'; expected = '2 (Require signing)'; sev = 'high' },
            @{ key = 'ldap_channel_binding'; path = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'; name = 'LdapEnforceChannelBinding'; good = { param($v) [int]$v -eq 2 }; default = 0; label = 'LDAP channel binding enforcement'; expected = '2 (Always)'; sev = 'medium' },
            @{ key = 'smb_signing_required'; path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; name = 'RequireSecuritySignature'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'SMB server signing required'; expected = '1 (Required)'; sev = 'medium' },
            @{ key = 'smb_client_signing_required'; path = 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; name = 'RequireSecuritySignature'; good = { param($v) [int]$v -eq 1 }; default = 0; label = 'SMB client signing required'; expected = '1 (Required)'; sev = 'low' },
            @{ key = 'smb1_server'; path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; name = 'SMB1'; good = { param($v) [int]$v -eq 0 }; default = 1; label = 'SMBv1 server'; expected = '0 (Disabled)'; sev = 'high' },
            @{ key = 'ntlm_compatibility'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'LmCompatibilityLevel'; good = { param($v) [int]$v -ge 5 }; default = 3; label = 'LAN Manager authentication level'; expected = '5 (NTLMv2 only, refuse LM and NTLM)'; sev = 'high' },
            @{ key = 'kdc_supported_enc_types'; path = 'SYSTEM\CurrentControlSet\Services\KDC\Parameters'; name = 'DefaultDomainSupportedEncTypes'; good = { param($v) ($null -ne $v) -and (([int]$v -band 0x4) -eq 0) }; default = 0x27; label = 'KDC default encryption types'; expected = 'AES only (RC4 bit clear)'; sev = 'medium' },
            # NTLM traffic, name resolution, credential protection, anonymous access, RDP and the firewall profiles
            @{ key = 'ntlm_audit_incoming'; path = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; name = 'AuditReceivingNTLMTraffic'; good = { param($v) [int]$v -eq 2 }; default = 0; label = 'NTLM incoming-traffic auditing'; expected = '2 (Enable auditing for all accounts)'; sev = 'low' },
            @{ key = 'ntlm_restrict_incoming'; path = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; name = 'RestrictReceivingNTLMTraffic'; good = { param($v) [int]$v -ge 1 }; default = 0; label = 'NTLM incoming-traffic restriction'; expected = '1 (Deny all domain accounts) or 2 (Deny all accounts)'; sev = 'low' },
            @{ key = 'ntlm_restrict_outgoing'; path = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; name = 'RestrictSendingNTLMTraffic'; good = { param($v) [int]$v -ge 1 }; default = 0; label = 'NTLM outgoing-traffic restriction'; expected = '1 (Audit all) or 2 (Deny all)'; sev = 'low' },
            @{ key = 'llmnr_disabled'; path = 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; name = 'EnableMulticast'; good = { param($v) ($null -ne $v) -and ([int]$v -eq 0) }; default = 1; label = 'LLMNR (multicast name resolution)'; expected = '0 (Disabled by policy)'; sev = 'medium' },
            @{ key = 'wdigest_cleartext'; path = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; name = 'UseLogonCredential'; good = { param($v) ($null -eq $v) -or ([int]$v -eq 0) }; default = 0; label = 'WDigest clear-text credential caching'; expected = '0 or absent (no clear-text passwords in LSASS)'; sev = 'high' },
            @{ key = 'lsa_protection'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'RunAsPPL'; good = { param($v) [int]$v -ge 1 }; default = 0; label = 'LSA protection (RunAsPPL)'; expected = '1 or 2 (LSASS runs as a protected process)'; sev = 'high' },
            @{ key = 'restrict_anonymous'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'RestrictAnonymous'; good = { param($v) [int]$v -ge 1 }; default = 0; label = 'Anonymous enumeration of SAM accounts and shares'; expected = '1 (restricted)'; sev = 'medium' },
            @{ key = 'restrict_anonymous_sam'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'RestrictAnonymousSAM'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'Anonymous enumeration of SAM accounts'; expected = '1 (restricted)'; sev = 'medium' },
            @{ key = 'everyone_includes_anonymous'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'EveryoneIncludesAnonymous'; good = { param($v) [int]$v -eq 0 }; default = 0; label = 'Everyone permissions apply to anonymous users'; expected = '0 (disabled)'; sev = 'high' },
            @{ key = 'rdp_nla'; path = 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; name = 'UserAuthentication'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'RDP network level authentication'; expected = '1 (NLA required)'; sev = 'medium' },
            @{ key = 'firewall_domain_profile'; path = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile'; name = 'EnableFirewall'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'Windows Firewall, domain profile'; expected = '1 (On)'; sev = 'medium' },
            @{ key = 'firewall_private_profile'; path = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile'; name = 'EnableFirewall'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'Windows Firewall, private profile'; expected = '1 (On)'; sev = 'low' },
            @{ key = 'firewall_public_profile'; path = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile'; name = 'EnableFirewall'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'Windows Firewall, public profile'; expected = '1 (On)'; sev = 'low' },
            # CIS domain controller items, Microsoft hardening KBs and ASD/NSA/CISA guidance. An absent value is
            # judged by the operating-system default it falls back to, as above.
            @{ key = 'no_lm_hash'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'NoLMHash'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'LAN Manager hash storage disabled (NoLMHash)'; expected = '1 (do not store LM hashes)'; sev = 'high' },
            @{ key = 'hardened_unc_sysvol'; path = 'SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'; name = '\\*\SYSVOL'; good = { param($v) (([string]$v) -match '(?i)RequireMutualAuthentication=1') -and (([string]$v) -match '(?i)RequireIntegrity=1') }; default = $null; label = 'Hardened UNC path for \\*\SYSVOL'; expected = 'RequireMutualAuthentication=1, RequireIntegrity=1'; sev = 'medium' },
            @{ key = 'hardened_unc_netlogon'; path = 'SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'; name = '\\*\NETLOGON'; good = { param($v) (([string]$v) -match '(?i)RequireMutualAuthentication=1') -and (([string]$v) -match '(?i)RequireIntegrity=1') }; default = $null; label = 'Hardened UNC path for \\*\NETLOGON'; expected = 'RequireMutualAuthentication=1, RequireIntegrity=1'; sev = 'medium' },
            @{ key = 'netlogon_sign_or_seal'; path = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; name = 'RequireSignOrSeal'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'Secure channel data always signed or encrypted (RequireSignOrSeal)'; expected = '1 (Enabled)'; sev = 'medium' },
            @{ key = 'machine_password_change_enabled'; path = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; name = 'DisablePasswordChange'; good = { param($v) [int]$v -eq 0 }; default = 0; label = 'Machine account password changes (DisablePasswordChange)'; expected = '0 (changes enabled)'; sev = 'low' },
            @{ key = 'netlogon_secure_channel_enforcement'; path = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; name = 'FullSecureChannelProtection'; good = { param($v) [int]$v -ge 1 }; default = 1; label = 'Netlogon secure channel enforcement (CVE-2020-1472)'; expected = '1 or absent (enforcement mode)'; sev = 'high' },
            @{ key = 'netlogon_rpc_seal'; path = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; name = 'RequireSeal'; good = { param($v) [int]$v -ge 2 }; default = 2; label = 'Netlogon RPC sealing enforcement (CVE-2022-38023)'; expected = '2 or absent (enforcement mode)'; sev = 'medium' },
            @{ key = 'kdc_pac_signature'; path = 'SYSTEM\CurrentControlSet\Services\Kdc'; name = 'KrbtgtFullPacSignature'; good = { param($v) [int]$v -ge 3 }; default = 3; label = 'KDC PAC signature enforcement (CVE-2022-37967)'; expected = '3 or absent (enforcement mode)'; sev = 'medium' },
            @{ key = 'kdc_strong_cert_binding'; path = 'SYSTEM\CurrentControlSet\Services\Kdc'; name = 'StrongCertificateBindingEnforcement'; good = { param($v) [int]$v -eq 2 }; default = 2; label = 'KDC strong certificate binding enforcement (KB5014754)'; expected = '2 or absent (full enforcement)'; sev = 'medium' },
            @{ key = 'ntlm_min_client_sec'; path = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; name = 'NTLMMinClientSec'; good = { param($v) ([int64]$v -band 0x20080000) -eq 0x20080000 }; default = 537395200; label = 'Minimum session security for NTLM SSP clients'; expected = '0x20080000 (NTLMv2 session security, 128-bit)'; sev = 'low' },
            @{ key = 'ntlm_min_server_sec'; path = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; name = 'NTLMMinServerSec'; good = { param($v) ([int64]$v -band 0x20080000) -eq 0x20080000 }; default = 537395200; label = 'Minimum session security for NTLM SSP servers'; expected = '0x20080000 (NTLMv2 session security, 128-bit)'; sev = 'low' },
            @{ key = 'null_session_fallback'; path = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'; name = 'allownullsessionfallback'; good = { param($v) [int]$v -eq 0 }; default = 0; label = 'LocalSystem NULL session fallback'; expected = '0 (Disabled)'; sev = 'low' },
            @{ key = 'limit_blank_password_use'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'LimitBlankPasswordUse'; good = { param($v) [int]$v -eq 1 }; default = 1; label = 'Local accounts with blank passwords limited to console logon'; expected = '1 (Enabled)'; sev = 'medium' },
            @{ key = 'restrict_remote_sam'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'RestrictRemoteSAM'; good = { param($v) ([string]$v) -match 'O:BAG:BAD:\(A;;RC;;;BA\)' }; default = 'O:BAG:BAD:(A;;RC;;;BA)'; label = 'Remote SAM calls restricted to Administrators (RestrictRemoteSAM)'; expected = 'O:BAG:BAD:(A;;RC;;;BA)'; sev = 'low' },
            @{ key = 'audit_subcategory_override'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'SCENoApplyLegacyAuditPolicy'; good = { param($v) [int]$v -eq 1 }; default = 0; label = 'Force audit policy subcategory settings (SCENoApplyLegacyAuditPolicy)'; expected = '1 (Enabled)'; sev = 'low' },
            @{ key = 'powershell_scriptblock_logging'; path = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; name = 'EnableScriptBlockLogging'; good = { param($v) [int]$v -eq 1 }; default = 0; label = 'PowerShell script block logging'; expected = '1 (Enabled)'; sev = 'low' },
            @{ key = 'dsrm_admin_logon'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'DsrmAdminLogonBehavior'; good = { param($v) [int]$v -eq 0 }; default = 0; label = 'DSRM administrator network logon (DsrmAdminLogonBehavior)'; expected = '0 or absent (DSRM account usable only in restore mode)'; sev = 'high' },
            @{ key = 'server_operators_schedule_tasks'; path = 'SYSTEM\CurrentControlSet\Control\Lsa'; name = 'SubmitControl'; good = { param($v) [int]$v -eq 0 }; default = 0; label = 'Server Operators allowed to schedule tasks (SubmitControl)'; expected = '0 (Disabled)'; sev = 'low' }
        )
        # LSA packages that Windows loads at boot; anything outside the Microsoft set is a credential-harvesting or
        # skeleton-key style persistence mechanism. Application control presence (AppLocker rules or a WDAC policy) is recorded.
        $knownLsaPackages = '(?i)^(kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|negoexts|wsauth|livessp|""|)$'
        $lsaPackageRows = @(); $appControlRows = @()
        $dcRows = @()
        foreach ($dc in $dcs) {
            $row = [ordered]@{ domain_controller = $dc; readable = $true }
            foreach ($c in $checks) {
                $r = & $readReg $dc $c.path $c.name
                if (-not $r.ok) { $row['readable'] = $false; $row[$c.key] = 'unreadable'; continue }
                $val = if ($null -eq $r.value) { $c.default } else { $r.value }
                $row[$c.key] = $val
                # an absent value is judged by the operating-system default it falls back to
                $compliant = $false
                try { $compliant = [bool](& $c.good $val) } catch { $compliant = $false }
                $row[$c.key + '_compliant'] = $compliant
                $row[$c.key + '_from_default'] = ($null -eq $r.value)
            }
            # LSA security / authentication packages and application control, per DC
            try {
                $secPk = Get-RRRegistryValue -ComputerName $dc -KeyPath 'SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'Security Packages'
                $authPk = Get-RRRegistryValue -ComputerName $dc -KeyPath 'SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'Authentication Packages'
                $osPk = Get-RRRegistryValue -ComputerName $dc -KeyPath 'SYSTEM\CurrentControlSet\Control\Lsa\OSConfig' -ValueName 'Security Packages'
                $allPk = @()
                foreach ($src in @($secPk, $authPk, $osPk)) { if ($src.ok -and $null -ne $src.value) { $allPk += @($src.value | ForEach-Object { ([string]$_).Trim() }) } }
                $unknownPk = @($allPk | Where-Object { $_ -and $_ -notmatch $knownLsaPackages } | Sort-Object -Unique)
                $lsaPackageRows += [pscustomobject]@{ domain_controller = $dc; readable = ($secPk.ok -and $authPk.ok); packages = @($allPk | Sort-Object -Unique); unknown_packages = @($unknownPk) }
            } catch { $lsaPackageRows += [pscustomobject]@{ domain_controller = $dc; readable = $false; packages = @(); unknown_packages = @() } }
            try {
                $srpRules = 0
                foreach ($coll in @(Get-RRRegistrySubKeys -ComputerName $dc -KeyPath 'SOFTWARE\Policies\Microsoft\Windows\SrpV2')) { $srpRules += @(Get-RRRegistrySubKeys -ComputerName $dc -KeyPath ('SOFTWARE\Policies\Microsoft\Windows\SrpV2\' + $coll)).Count }
                $wdac = Get-RRRegistryValue -ComputerName $dc -KeyPath 'SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' -ValueName 'DeployConfigCIPolicy'
                # A registry that was not read is 'not readable' (the row below), never 'no application control'
                if (-not $wdac.ok) { throw "registry read failed: $($wdac.error)" }
                $wdacOn = ($wdac.ok -and $null -ne $wdac.value -and [int]$wdac.value -eq 1)
                $appControlRows += [pscustomobject]@{ domain_controller = $dc; applocker_rules = $srpRules; wdac_policy_deployed = $wdacOn; application_control = (($srpRules -gt 0) -or $wdacOn) }
            } catch { $appControlRows += [pscustomobject]@{ domain_controller = $dc; applocker_rules = 0; wdac_policy_deployed = $false; application_control = $false; error = 'not readable' } }
            # NBT-NS: every interface should have NetbiosOptions = 2 (disabled)
            try {
                $ifaces = @(Get-RRRegistrySubKeys -ComputerName $dc -KeyPath 'SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces')
                $nbtEnabled = 0
                foreach ($i in $ifaces) { $v = Get-RRRegistryValue -ComputerName $dc -KeyPath ("SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\" + $i) -ValueName 'NetbiosOptions'; if ($v.ok -and ([int]$v.value) -ne 2) { $nbtEnabled++ } }
                $row['netbios_interfaces_enabled'] = $nbtEnabled
                $row['netbios_interfaces_total'] = $ifaces.Count
            } catch { $row['netbios_interfaces_enabled'] = 'unknown' }
            # Credential Guard presence (recorded; Microsoft does not support Credential Guard on domain controllers)
            $cg = Get-RRRegistryValue -ComputerName $dc -KeyPath 'SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'LsaCfgFlags'
            $row['credential_guard_flag'] = $(if ($cg.ok -and $null -ne $cg.value) { [int]$cg.value } else { 0 })
            # Print Spooler on a DC (PrintNightmare / RCE exposure)
            try { $svc = Get-Service -Name Spooler -ComputerName $dc -ErrorAction Stop; $row['print_spooler'] = [string]$svc.Status } catch { $row['print_spooler'] = 'unknown' }
            $dcRows += [pscustomobject]$row
        }
        $hardItems += [pscustomobject]@{ category = 'domain_controller_hardening'; data = @($dcRows) }
        foreach ($c in $checks) {
            $assessed = @($dcRows | Where-Object { $_.readable -and $_.PSObject.Properties[$c.key + '_compliant'] })
            $failing = @($assessed | Where-Object { -not $_.($c.key + '_compliant') } | Select-Object -ExpandProperty domain_controller)
            if ($failing.Count -gt 0) {
                $sev = $c.sev
                $hardFindings += Get-RRFinding -Id ("ONPREM-DCHARDEN-" + $c.key.ToUpperInvariant().Replace('_', '-')) -Severity $sev `
                    -Title "$($c.label) is not enforced on $($failing.Count) domain controller(s)" `
                    -Description "Expected $($c.expected). Domain controllers that accept unsigned or legacy protocol traffic, cache clear-text credentials or run unprotected LSASS are exposed to relay, downgrade and credential-theft attacks." `
                    -Observed ((@($dcRows | Where-Object { $failing -contains $_.domain_controller } | ForEach-Object { "$($_.domain_controller): $($c.name)=$($_.($c.key))$(if ($_.($c.key + '_from_default')) { ' (not set, default)' })" })) -join '; ') `
                    -Expected "$($c.name) = $($c.expected) on every domain controller." `
                    -Remediation "1) In Group Policy Management edit the Default Domain Controllers Policy (or the GPO that carries the domain controller security options) and set '$($c.label)' to $($c.expected); the value behind it is $($c.name) under HKLM\$($c.path).`n2) Confirm no legacy client or application depends on the weaker setting before the domain controllers refresh policy.`n3) Verify (read-only): Get-ItemProperty 'HKLM:\$($c.path)' -Name '$($c.name)' on each listed domain controller." `
                    -Verify "Run the collector again and confirm every domain controller reports the expected value for $($c.name)." `
                    -Evidence ([pscustomobject]@{ setting = $c.name; expected = $c.expected; domain_controllers = @($failing); values = @($dcRows | Where-Object { $failing -contains $_.domain_controller } | ForEach-Object { [pscustomobject]@{ dc = $_.domain_controller; value = $_.($c.key); from_default = $_.($c.key + '_from_default') } }) }) `
                    -Rollback "Set $($c.name) under HKLM\$($c.path) back to the observed value on each listed domain controller ($((@($dcRows | Where-Object { $failing -contains $_.domain_controller } | ForEach-Object { "$($_.domain_controller)=$(if ($_.($c.key + '_from_default')) { 'not set (' + [string]$_.($c.key) + ' by default)' } else { [string]$_.($c.key) })" })) -join '; ')) through the same Group Policy object ('$($c.label)'); where the value was not set, remove the policy setting rather than writing the default. The domain controllers pick it up at the next policy refresh." `
                    -Controls @('SC.L2-3.13.8', 'SC.L2-3.13.11', 'IA.L2-3.5.10')
            } elseif ($assessed.Count -gt 0) {
                $hardPositives += Get-RRPositive -Id ("ONPREM-POS-DCHARDEN-" + $c.key.ToUpperInvariant().Replace('_', '-')) -Title "$($c.label): expected value on all $($assessed.Count) readable domain controller(s)" -Evidence ([pscustomobject]@{ setting = $c.name; expected = $c.expected; domain_controllers = @($assessed | ForEach-Object { $_.domain_controller }) })
            }
        }
        $nbtDcs = @($dcRows | Where-Object { $_.readable -and $_.netbios_interfaces_enabled -is [int] -and $_.netbios_interfaces_enabled -gt 0 } | Select-Object -ExpandProperty domain_controller)
        if ($nbtDcs.Count -gt 0) {
            $hardFindings += Get-RRFinding -Id 'ONPREM-DCHARDEN-NBTNS' -Severity 'medium' `
                -Title "NetBIOS name resolution (NBT-NS) is enabled on $($nbtDcs.Count) domain controller(s)" `
                -Description 'NBT-NS (like LLMNR) answers broadcast name queries; an attacker on the subnet poisons them and captures NTLM hashes from the domain controller.' `
                -Observed "Interfaces with NetbiosOptions other than 2 on: $($nbtDcs -join ', ')" -Expected 'NetbiosOptions = 2 (disabled) on every interface.' `
                -Remediation 'Disable NetBIOS over TCP/IP on every domain controller interface (DHCP option or NetbiosOptions=2) after confirming no legacy dependency.' -Verify 'Run the collector again and confirm NBT-NS is disabled on every DC interface.' `
                -Evidence ([pscustomobject]@{ domain_controllers = @($nbtDcs) }) -Controls @('SC.L2-3.13.8')
        }
        $spoolers = @($dcRows | Where-Object { $_.print_spooler -eq 'Running' } | Select-Object -ExpandProperty domain_controller)
        if ($spoolers.Count -gt 0) {
            $hardFindings += Get-RRFinding -Id 'ONPREM-DCHARDEN-PRINT-SPOOLER' -Severity 'high' `
                -Title "Print Spooler is running on $($spoolers.Count) domain controller(s)" `
                -Description 'The Print Spooler service on a domain controller has repeatedly enabled remote code execution and coercion attacks; Microsoft recommends disabling it on all domain controllers.' `
                -Observed "Spooler service Running on: $($spoolers -join ', ')" -Expected 'Print Spooler stopped and disabled on every domain controller.' `
                -Remediation 'Stop and disable the Print Spooler service on every domain controller through Group Policy.' `
                -Verify 'Run the collector again and confirm the Print Spooler is stopped on every domain controller.' `
                -Evidence ([pscustomobject]@{ domain_controllers = @($spoolers) }) -Controls @('CM.L2-3.4.6', 'CM.L2-3.4.7')
        } elseif (@($dcRows | Where-Object { $_.print_spooler -ne 'unknown' }).Count -gt 0) { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-DCHARDEN-PRINT-SPOOLER' -Title 'Print Spooler is not running on any readable domain controller' -Evidence ([pscustomobject]@{ domain_controllers = @($dcRows | Where-Object { $_.print_spooler -ne 'unknown' } | ForEach-Object { $_.domain_controller }) }) }
        $unreadable = @($dcRows | Where-Object { -not $_.readable } | Select-Object -ExpandProperty domain_controller)
        if ($unreadable.Count -gt 0) { $hardErrors += "registry not readable on: $($unreadable -join ', ') (run on each DC or enable Remote Registry for the collection account)" }

        # LSA package review and application control (from the per-DC reads above)
        $hardItems += [pscustomobject]@{ category = 'lsa_packages'; data = @($lsaPackageRows) }
        $hardItems += [pscustomobject]@{ category = 'application_control'; data = @($appControlRows) }
        $badPk = @($lsaPackageRows | Where-Object { $_.readable -and @($_.unknown_packages).Count -gt 0 })
        if ($badPk.Count -gt 0) {
            $hardFindings += Get-RRFinding -Id 'ONPREM-DCHARDEN-LSA-PACKAGES' -Severity 'high' `
                -Title "$($badPk.Count) domain controller(s) load an LSA security or authentication package outside the Windows set" `
                -Description 'LSA loads the listed packages into lsass.exe at boot. A package that is not one of the Windows providers receives every clear-text credential at logon and can accept a master password for any account (a skeleton key); this is a known persistence technique on domain controllers.' `
                -Observed ((@($badPk | ForEach-Object { "$($_.domain_controller): $(@($_.unknown_packages) -join ', ')" })) -join '; ') -Expected 'Security Packages and Authentication Packages contain only the Windows providers (kerberos, msv1_0, schannel, wdigest, tspkg, pku2u, cloudap, negoexts).' `
                -Remediation "1) Treat the listed domain controller as showing evidence of exposure until the package is explained: identify the DLL behind each name in %SystemRoot%\System32 and check its publisher signature.`n2) If it is an approved third-party provider (some MFA and SSO products register one) record it as an exception with the vendor name; otherwise remove it from the registry value under incident response and reboot the DC.`n3) Verify (read-only): Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'Security Packages', 'Authentication Packages'." `
                -Verify 'Run the collector again and confirm every DC loads only the Windows LSA packages or documented exceptions.' `
                -Evidence ([pscustomobject]@{ domain_controllers = @($badPk | ForEach-Object { $_.domain_controller }); packages = @($badPk | ForEach-Object { [pscustomobject]@{ dc = $_.domain_controller; unknown = @($_.unknown_packages) } }) }) -Controls @('SI.L2-3.14.2', 'CM.L2-3.4.7')
        } elseif (@($lsaPackageRows | Where-Object { $_.readable }).Count -gt 0) { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-DCHARDEN-LSA-PACKAGES' -Title 'Every readable domain controller loads only the Windows LSA packages' -Evidence ([pscustomobject]@{ domain_controllers = @($lsaPackageRows | Where-Object { $_.readable } | ForEach-Object { $_.domain_controller }) }) }
        $noAppControl = @($appControlRows | Where-Object { -not $_.error -and -not $_.application_control })
        if ($noAppControl.Count -gt 0) {
            $hardFindings += Get-RRFinding -Id 'ONPREM-DCHARDEN-APPCONTROL' -Severity 'low' `
                -Title "No application control policy (AppLocker or App Control for Business) is observed on $($noAppControl.Count) domain controller(s)" `
                -Description 'A domain controller runs a fixed, small set of binaries. With no application control, any tool copied to the DC (credential dumpers, remote-execution services, scripts) runs as soon as someone with a session launches it; an allow-list policy turns that into a blocked event with a log entry.' `
                -Observed ((@($noAppControl | ForEach-Object { "$($_.domain_controller): AppLocker rules $($_.applocker_rules), WDAC policy $($_.wdac_policy_deployed)" })) -join '; ') -Expected 'An enforced AppLocker or App Control for Business policy applies to every domain controller.' `
                -Remediation "1) Build an allow-list policy from a reference DC (Windows, the AD DS binaries, the management agents in use) using the App Control for Business wizard or AppLocker default rules plus publisher rules.`n2) Deploy it in audit mode through a GPO linked to the Domain Controllers OU and review the 8003/3076 audit events for a few weeks.`n3) Switch to enforce.`n4) Verify (read-only): Get-AppLockerPolicy -Effective on a DC, or Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard." `
                -Verify 'Run the collector again and confirm every DC reports AppLocker rules or a deployed WDAC policy.' `
                -Evidence ([pscustomobject]@{ domain_controllers = @($noAppControl | ForEach-Object { $_.domain_controller }) }) -Controls @('CM.L2-3.4.8', 'CM.L2-3.4.7')
        } elseif (@($appControlRows | Where-Object { -not $_.error }).Count -gt 0) { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-DCHARDEN-APPCONTROL' -Title 'An application control policy is observed on every readable domain controller' -Evidence ([pscustomobject]@{ domain_controllers = @($appControlRows | ForEach-Object { $_.domain_controller }) }) }

        # DCShadow-style registration: an object outside the Domain Controllers OU carrying a global catalog or
        # directory replication SPN presents itself to the directory as a domain controller.
        try {
            $dcDns = @(Get-RRDomainControllers | ForEach-Object { $_.computer_dn })
            $rogue = @(Get-ADObject -LDAPFilter '(|(servicePrincipalName=GC/*)(servicePrincipalName=E3514235-4B06-11D1-AB04-00C04FC2DCD2/*))' -Properties servicePrincipalName, sAMAccountName, objectClass -ResultSetSize 500 | Where-Object { $dcDns -notcontains $_.DistinguishedName -and $_.DistinguishedName -notlike "*$($domain.DomainControllersContainer)" })
            $hardItems += [pscustomobject]@{ category = 'replication_spns_outside_dcs'; data = @($rogue | Select-Object -First 100 | ForEach-Object { [pscustomobject]@{ sam_account_name = [string]$_.sAMAccountName; distinguished_name = [string]$_.DistinguishedName; object_class = [string]$_.objectClass; spns = @($_.servicePrincipalName | Where-Object { $_ -match '^(GC/|E3514235-4B06-11D1-AB04-00C04FC2DCD2/)' } | Select-Object -First 10) } }) }
            if ($rogue.Count -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-DCSHADOW-001' -Severity 'high' `
                    -Title "$($rogue.Count) object(s) outside the Domain Controllers OU carry a domain controller replication SPN" `
                    -Description 'The GC/ and directory replication (E3514235-...) service principal names belong to domain controllers only. On any other object they are the footprint of a rogue domain controller registration (DCShadow), which pushes attacker-chosen changes into the directory through replication, or of a decommissioned DC whose account was never cleaned up.' `
                    -Observed ((@($rogue | Select-Object -First 10 | ForEach-Object { "$([string]$_.sAMAccountName) ($([string]$_.objectClass))" })) -join ', ') -Expected 'Only computer objects in the Domain Controllers OU carry GC/ or replication SPNs.' `
                    -Remediation "1) Identify each object: a former DC should be removed with the metadata clean-up procedure (ntdsutil or Active Directory Sites and Services); anything else is treated as an incident.`n2) Remove the SPNs from the object (setspn -D) and review the 4742 / 5137 events around their creation.`n3) Verify (read-only): Get-ADObject -LDAPFilter '(servicePrincipalName=GC/*)' -Properties servicePrincipalName." `
                    -Verify 'Run the collector again and confirm no object outside the Domain Controllers OU carries a replication SPN.' `
                    -Evidence ([pscustomobject]@{ accounts = @($rogue | Select-Object -First 50 | ForEach-Object { [string]$_.sAMAccountName }) }) -Controls @('AC.L2-3.1.1', 'SI.L2-3.14.6')
            } else { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-DCSHADOW' -Title 'No object outside the Domain Controllers OU carries a domain controller replication SPN' -Evidence ([pscustomobject]@{ domain_controllers = $dcDns.Count }) }
        } catch { $hardErrors += "replication SPN review failed: $($_.Exception.Message)" }

        # Kerberos encryption: accounts still allowing RC4 (or with no AES types) are kerberoast-friendly and block an
        # AES-only domain. Read from the directory, so it covers every DC regardless of registry reachability.
        try {
            $rc4Accounts = @()
            $desAccounts = @()
            $oldSpnPw = @()
            foreach ($u in @(Get-ADUser -LDAPFilter '(servicePrincipalName=*)' -Properties 'msDS-SupportedEncryptionTypes', Enabled, PasswordLastSet, AdminCount)) {
                if (-not $u.Enabled) { continue }
                $enc = [int]($u.'msDS-SupportedEncryptionTypes'); if ($enc -eq 0 -or ($enc -band 0x18) -eq 0) { $rc4Accounts += $u.SamAccountName }
                if (($enc -band 0x3) -ne 0) { $desAccounts += $u.SamAccountName }
                if ($u.PasswordLastSet -and $u.PasswordLastSet.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(-365)) { $oldSpnPw += [pscustomobject]@{ sam_account_name = $u.SamAccountName; password_last_set = (Get-RRIso $u.PasswordLastSet); is_tier0 = ([int]$u.AdminCount -eq 1) } }
            }
            $dcNoAes = @()
            foreach ($dcc in @(Get-ADComputer -LDAPFilter '(primaryGroupID=516)' -Properties 'msDS-SupportedEncryptionTypes')) {
                $enc = [int]($dcc.'msDS-SupportedEncryptionTypes'); if (($enc -band 0x18) -eq 0) { $dcNoAes += $dcc.Name }
            }
            $krb = Get-ADUser -Identity 'krbtgt' -Properties 'msDS-SupportedEncryptionTypes'
            $krbEnc = [int]($krb.'msDS-SupportedEncryptionTypes')
            $krbRc4 = ($krbEnc -eq 0 -or ($krbEnc -band 0x4) -ne 0)
            $hardItems += [pscustomobject]@{ category = 'kerberos_encryption'; data = @([pscustomobject]@{ spn_accounts_without_aes = @($rc4Accounts | Select-Object -First 100); spn_accounts_with_des = @($desAccounts | Select-Object -First 100); domain_controllers_without_aes = @($dcNoAes); krbtgt_supported_encryption_types = $krbEnc; krbtgt_rc4_allowed = $krbRc4; spn_accounts_password_over_365_days = @($oldSpnPw | Select-Object -First 100) }) }
            if ($rc4Accounts.Count -gt 0 -or $dcNoAes.Count -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-KERB-AES-001' -Severity 'high' `
                    -Title "Kerberos AES is not enforced: $($rc4Accounts.Count) service account(s) and $($dcNoAes.Count) domain controller(s) still allow RC4-only tickets" `
                    -Description 'Accounts without AES in msDS-SupportedEncryptionTypes receive RC4 service tickets, which are far cheaper to crack offline; domain controllers without AES block an AES-only policy.' `
                    -Observed "SPN accounts without AES: $(@($rc4Accounts | Select-Object -First 10) -join ', '); domain controllers without AES: $($dcNoAes -join ', ')" -Expected 'msDS-SupportedEncryptionTypes includes AES128/AES256 on every SPN account and domain controller.' `
                    -Remediation 'Set msDS-SupportedEncryptionTypes to AES128/AES256 (24) on service accounts and domain controllers after confirming no legacy client requires RC4, then rotate the affected passwords so new keys are AES.' `
                    -Verify 'Run the collector again and confirm every SPN account and domain controller advertises AES.' `
                    -Evidence ([pscustomobject]@{ accounts = @($rc4Accounts | Select-Object -First 50); domain_controllers = @($dcNoAes) }) -Controls @('SC.L2-3.13.11', 'IA.L2-3.5.10')
            } else { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-KERB-AES' -Title 'Every SPN account and domain controller advertises AES Kerberos keys' -Evidence ([pscustomobject]@{ spn_accounts = 0; domain_controllers = 0 }) }
            if ($krbRc4) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-KERB-KRBTGT-RC4-001' -Severity 'medium' `
                    -Title 'The krbtgt account still allows RC4 ticket-granting tickets' `
                    -Description 'While krbtgt advertises RC4, forged or downgraded TGTs can use the weaker RC4 key; the KDC also keeps RC4 as a fallback for every client.' `
                    -Observed "krbtgt msDS-SupportedEncryptionTypes = $krbEnc" -Expected 'krbtgt msDS-SupportedEncryptionTypes = 24 (AES128 + AES256) after all clients support AES.' `
                    -Remediation 'Once no client depends on RC4, set msDS-SupportedEncryptionTypes on krbtgt to 24 and rotate the krbtgt password twice.' -Verify 'Run the collector again and confirm krbtgt is AES-only.' `
                    -Evidence ([pscustomobject]@{ krbtgt_supported_encryption_types = $krbEnc }) -Controls @('SC.L2-3.13.11')
            } else { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-KERB-KRBTGT-AES' -Title 'krbtgt is AES-only' -Evidence ([pscustomobject]@{ krbtgt_supported_encryption_types = $krbEnc }) }
            if ($desAccounts.Count -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-KERB-DES-001' -Severity 'high' `
                    -Title "$($desAccounts.Count) service account(s) advertise DES Kerberos keys" `
                    -Description 'DES keys can be recovered in hours; a service that accepts DES tickets accepts forged ones.' `
                    -Observed "Accounts with DES bits in msDS-SupportedEncryptionTypes: $(@($desAccounts | Select-Object -First 10) -join ', ')" -Expected 'No account advertises DES.' `
                    -Remediation 'Clear the DES bits on the listed accounts and rotate their passwords.' -Verify 'Run the collector again and confirm no account advertises DES.' `
                    -Evidence ([pscustomobject]@{ accounts = @($desAccounts | Select-Object -First 50) }) -Controls @('SC.L2-3.13.11')
            }
            if ($oldSpnPw.Count -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-KERB-OLDPW-001' -Severity $(if (@($oldSpnPw | Where-Object { $_.is_tier0 }).Count -gt 0) { 'high' } else { 'medium' }) `
                    -Title "$($oldSpnPw.Count) SPN account(s) have a password older than one year (offline-crack surface)" `
                    -Description 'A service ticket for these accounts can be requested by any domain user and cracked offline; the older the password, the more likely it is weak and already exposed. Each account is also listed individually under the Kerberoastable-account findings.' `
                    -Observed ((@($oldSpnPw | Select-Object -First 10 | ForEach-Object { "$($_.sam_account_name) ($($_.password_last_set.Substring(0, 10)))" })) -join ', ') -Expected 'SPN accounts are gMSAs or rotate a long random password at least yearly.' `
                    -Remediation 'Convert the listed accounts to group managed service accounts, or rotate them to 25+ character random passwords with AES-only keys.' -Verify 'Run the collector again and confirm no SPN account has a password older than one year.' `
                    -Evidence ([pscustomobject]@{ accounts = @($oldSpnPw | Select-Object -First 50); related_finding = 'ONPREM-KERB-001' }) -Controls @('IA.L2-3.5.7', 'IA.L2-3.5.8')
            }
        } catch { $hardErrors += "Kerberos encryption review failed: $($_.Exception.Message)" }

        # Delegation (beyond the attack-path module): users with unconstrained delegation, protocol transition, RBCD to broad groups
        try {
            $uncUsers = @(Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=524288)' -Properties Enabled | Where-Object { $_.Enabled })
            $t2a4d = @(Get-ADObject -LDAPFilter '(&(|(objectClass=user)(objectClass=computer))(userAccountControl:1.2.840.113556.1.4.803:=16777216))' -Properties 'msDS-AllowedToDelegateTo', sAMAccountName, objectClass)
            $delegRow = [pscustomobject]@{
                users_unconstrained = @($uncUsers | Select-Object -First 50 -ExpandProperty SamAccountName)
                protocol_transition = @($t2a4d | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ sam_account_name = [string]$_.sAMAccountName; object_class = [string]$_.objectClass; targets = @($_.'msDS-AllowedToDelegateTo' | Select-Object -First 10) } })
            }
            $hardItems += [pscustomobject]@{ category = 'delegation_hardening'; data = @($delegRow) }
            if ($uncUsers.Count -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-DELEG-USER-001' -Severity 'critical' `
                    -Title "$($uncUsers.Count) user account(s) are trusted for unconstrained delegation" `
                    -Description 'A user account with unconstrained delegation receives and can replay the TGT of anyone who authenticates to its services, including domain controllers through coercion.' `
                    -Observed "Users with TRUSTED_FOR_DELEGATION: $(@($uncUsers | Select-Object -First 10 -ExpandProperty SamAccountName) -join ', ')" -Expected 'No user account is trusted for unconstrained delegation.' `
                    -Remediation 'Replace unconstrained delegation with constrained or resource-based delegation to the specific services, then clear the flag.' -Verify 'Run the collector again and confirm no user is trusted for unconstrained delegation.' `
                    -Evidence ([pscustomobject]@{ accounts = @($uncUsers | Select-Object -First 50 -ExpandProperty SamAccountName) }) -Controls @('AC.L2-3.1.1', 'IA.L2-3.5.3')
            } else { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-DELEG-USER' -Title 'No user account is trusted for unconstrained delegation' -Evidence ([pscustomobject]@{ accounts = 0 }) }
            if ($t2a4d.Count -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-DELEG-T2A4D-001' -Severity 'high' `
                    -Title "$($t2a4d.Count) account(s) use constrained delegation with protocol transition" `
                    -Description 'Protocol transition ("use any authentication protocol") lets the account obtain a service ticket for any user, with no proof the user ever authenticated; control of the account equals control of its delegation targets.' `
                    -Observed ((@($t2a4d | Select-Object -First 10 | ForEach-Object { "$([string]$_.sAMAccountName) -> $(@($_.'msDS-AllowedToDelegateTo' | Select-Object -First 3) -join ', ')" })) -join '; ') -Expected 'Constrained delegation uses Kerberos only; protocol transition is an approved exception with the targets documented.' `
                    -Remediation 'Switch the listed accounts to "Use Kerberos only" where the front-end service authenticates users with Kerberos; otherwise document the exception and protect the account as Tier 0.' -Verify 'Run the collector again and confirm the protocol-transition list contains only documented exceptions.' `
                    -Evidence $delegRow -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.5')
            } else { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-DELEG-T2A4D' -Title 'No account uses constrained delegation with protocol transition' -Evidence ([pscustomobject]@{ accounts = 0 }) }

            # Constrained delegation whose targets are services on a domain controller: control of the front-end
            # account becomes a ticket for any user to the DC (ldap/, cifs/, host/ on a DC = DCSync or SYSTEM on the DC).
            try {
                $dcHosts = @(@(Get-RRDomainControllers | ForEach-Object { @($_.hostname, $_.name) }) | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
                $cdAll = @(Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties 'msDS-AllowedToDelegateTo', sAMAccountName, objectClass, userAccountControl -ResultSetSize 1000)
                $cdToDc = @()
                foreach ($o in $cdAll) {
                    if ($o.DistinguishedName -like "*$($domain.DomainControllersContainer)") { continue }
                    $hits = @()
                    foreach ($t in @($o.'msDS-AllowedToDelegateTo')) {
                        $hostPart = ''; if (([string]$t) -match '^[^/]+/([^:/]+)') { $hostPart = $Matches[1].ToLowerInvariant() }
                        if ($hostPart -and ($dcHosts -contains $hostPart -or $dcHosts -contains $hostPart.Split('.')[0])) { $hits += [string]$t }
                    }
                    if ($hits.Count -gt 0) { $cdToDc += [pscustomobject]@{ sam_account_name = [string]$o.sAMAccountName; object_class = [string]$o.objectClass; protocol_transition = (([int64]$o.userAccountControl -band 16777216) -ne 0); dc_targets = @($hits | Select-Object -First 10) } }
                }
                $hardItems += [pscustomobject]@{ category = 'constrained_delegation_to_domain_controllers'; data = @($cdToDc | Select-Object -First 100) }
                if ($cdToDc.Count -gt 0) {
                    $hardFindings += Get-RRFinding -Id 'ONPREM-DELEG-CONSTRAINED-DC-001' -Severity $(if (@($cdToDc | Where-Object { $_.protocol_transition }).Count -gt 0) { 'critical' } else { 'high' }) `
                        -Title "$($cdToDc.Count) account(s) are allowed to delegate to services on a domain controller" `
                        -Description 'An account allowed to delegate to ldap/, cifs/ or host/ on a domain controller can obtain a service ticket to the DC as any user who authenticates to it (any user at all, with protocol transition). That ticket is a DCSync or a SYSTEM shell on the DC. Delegation to a domain controller has no legitimate application use.' `
                        -Observed ((@($cdToDc | Select-Object -First 10 | ForEach-Object { "$($_.sam_account_name) -> $(@($_.dc_targets | Select-Object -First 3) -join ', ')$(if ($_.protocol_transition) { ' (protocol transition)' })" })) -join '; ') -Expected 'No account lists a domain controller service in msDS-AllowedToDelegateTo.' `
                        -Remediation "1) In Active Directory Users and Computers open each listed account > Delegation and remove the domain controller services from the list (or switch to Do not trust this account for delegation).`n2) Rotate the account password; review the 4769 events for S4U2Proxy requests from it.`n3) Verify (read-only): Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties msDS-AllowedToDelegateTo." `
                        -Verify 'Run the collector again and confirm no account delegates to a domain controller service.' `
                        -Evidence ([pscustomobject]@{ accounts = @($cdToDc | Select-Object -First 50 -ExpandProperty sam_account_name); targets = @($cdToDc | Select-Object -First 25) }) -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.5')
                } else { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-DELEG-CONSTRAINED-DC' -Title 'No account is allowed to delegate to a domain controller service' -Evidence ([pscustomobject]@{ constrained_delegation_accounts = $cdAll.Count }) }
            } catch { $hardErrors += "constrained delegation to DC review failed: $($_.Exception.Message)" }
        } catch { $hardErrors += "delegation review failed: $($_.Exception.Message)" }

        # Directory-level hardening settings
        try {
            $maq = [int](Get-ADObject -Identity $domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
            # A group or an object that could not be read is a named gap: its 'nothing found' positive is
            # recorded only after the read answered (an unset dSHeuristics that was read is still "blocked").
            $preWin2k = @(); $preWin2kRead = $true
            try { $preWin2k = @(Get-ADGroupMember -Identity 'Pre-Windows 2000 Compatible Access' | ForEach-Object { $_.SamAccountName }) } catch { $preWin2kRead = $false; $hardErrors += "Pre-Windows 2000 Compatible Access group read failed: $($_.Exception.Message)" }
            $dsHeuristics = ''; $dsHeuristicsRead = $true
            try { $dsHeuristics = [string](Get-ADObject -Identity ("CN=Directory Service,CN=Windows NT,CN=Services," + $rootDse.ConfigurationNamingContext) -Properties dSHeuristics).dSHeuristics } catch { $dsHeuristicsRead = $false; $hardErrors += "dSHeuristics read failed (anonymous LDAP and AdminSDHolder exclusions not assessed): $($_.Exception.Message)" }
            $anonymousLdap = ($dsHeuristics.Length -ge 7 -and $dsHeuristics[6] -eq '2')
            $adminSdExMask = $(if ($dsHeuristics.Length -ge 16) { [string]$dsHeuristics[15] } else { '0' })
            $domainLevel = [string]$domain.DomainMode; $forestLevel = [string]$forest.ForestMode
            $domainYear = 0; $forestYear = 0
            if ($domainLevel -match '(\d{4})') { $domainYear = [int]$Matches[1] }
            if ($forestLevel -match '(\d{4})') { $forestYear = [int]$Matches[1] }
            $hardItems += [pscustomobject]@{ category = 'directory_hardening'; data = @([pscustomobject]@{ machine_account_quota = $maq; pre_windows_2000_members = @($preWin2k); ds_heuristics = $dsHeuristics; anonymous_ldap_enabled = $anonymousLdap; admin_sd_ex_mask = $adminSdExMask; domain_functional_level = $domainLevel; forest_functional_level = $forestLevel }) }
            if ($maq -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-MAQ-001' -Severity 'medium' `
                    -Title "Any user can join $maq computer(s) to the domain (ms-DS-MachineAccountQuota)" `
                    -Description 'The default quota lets every authenticated user create computer accounts, which is the first step of resource-based constrained delegation and certificate-based attacks.' `
                    -Observed "ms-DS-MachineAccountQuota = $maq" -Expected 'ms-DS-MachineAccountQuota = 0.' `
                    -Remediation 'Set ms-DS-MachineAccountQuota to 0 and delegate computer-join rights to the provisioning accounts that need them.' `
                    -Verify 'Run the collector again and confirm the quota is 0.' `
                    -Evidence ([pscustomobject]@{ machine_account_quota = $maq }) -Controls @('AC.L2-3.1.1', 'CM.L2-3.4.6')
            } else { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-MAQ' -Title 'ms-DS-MachineAccountQuota is 0' -Evidence ([pscustomobject]@{ machine_account_quota = 0 }) }
            if (@($preWin2k | Where-Object { $_ -match '(?i)^(Authenticated Users|Everyone|Anonymous Logon)$' }).Count -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-PREWIN2K-001' -Severity 'medium' `
                    -Title 'Pre-Windows 2000 Compatible Access contains a broad principal' `
                    -Description 'Membership of Authenticated Users, Everyone or Anonymous Logon in this group grants wide read access to user and group attributes, which feeds reconnaissance and password spraying.' `
                    -Observed "Members: $($preWin2k -join ', ')" -Expected 'Pre-Windows 2000 Compatible Access contains no broad principal.' `
                    -Remediation 'Remove the broad principals from Pre-Windows 2000 Compatible Access after confirming no legacy application depends on them.' `
                    -Verify 'Run the collector again and confirm only required members remain.' `
                    -Evidence ([pscustomobject]@{ members = @($preWin2k) }) -Controls @('AC.L2-3.1.1', 'AC.L2-3.1.5')
            } elseif ($preWin2kRead) { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-PREWIN2K' -Title 'Pre-Windows 2000 Compatible Access contains no broad principal' -Evidence ([pscustomobject]@{ members = @($preWin2k) }) }
            if ($anonymousLdap) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-ANONLDAP-001' -Severity 'high' `
                    -Title 'Anonymous LDAP access is enabled (dSHeuristics)' `
                    -Description 'Unauthenticated LDAP reads expose directory structure, users and groups to anyone who can reach a domain controller.' `
                    -Observed "dSHeuristics = '$dsHeuristics' (7th character is 2)" -Expected 'The 7th character of dSHeuristics is 0 (anonymous LDAP operations blocked).' `
                    -Remediation 'Reset the seventh character of dSHeuristics to 0 after confirming no application performs anonymous binds.' `
                    -Verify 'Run the collector again and confirm anonymous LDAP is disabled.' `
                    -Evidence ([pscustomobject]@{ ds_heuristics = $dsHeuristics }) -Controls @('AC.L2-3.1.1', 'SC.L2-3.13.1')
            } elseif ($dsHeuristicsRead) { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-ANONLDAP' -Title 'Anonymous LDAP operations are blocked' -Evidence ([pscustomobject]@{ ds_heuristics = $dsHeuristics }) }
            if ($adminSdExMask -ne '0') {
                $hardFindings += Get-RRFinding -Id 'ONPREM-DSHEURISTICS-ADMINSDEX-001' -Severity 'high' `
                    -Title "dSHeuristics excludes operator groups from AdminSDHolder protection (dwAdminSDExMask=$adminSdExMask)" `
                    -Description 'With dwAdminSDExMask set, members of the excluded operator groups no longer get the protected AdminSDHolder ACL, so their permissions can be delegated away by anyone with write access to their OU.' `
                    -Observed "dSHeuristics = '$dsHeuristics' (16th character is $adminSdExMask)" -Expected 'The 16th character of dSHeuristics is 0 (all protected groups covered).' `
                    -Remediation 'Reset the 16th character of dSHeuristics to 0 after confirming why the exclusion was added.' -Verify 'Run the collector again and confirm dwAdminSDExMask is 0.' `
                    -Evidence ([pscustomobject]@{ ds_heuristics = $dsHeuristics }) -Controls @('AC.L2-3.1.5')
            }
            if (($domainYear -gt 0 -and $domainYear -lt 2016) -or ($forestYear -gt 0 -and $forestYear -lt 2016)) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-FUNCTIONAL-LEVEL-001' -Severity 'medium' `
                    -Title "Functional level below Windows Server 2016 (domain: $domainLevel, forest: $forestLevel)" `
                    -Description 'Functional levels before 2016 cannot use Protected Users with rolling NTLM secrets, privileged access management or the newer Kerberos protections, and they usually mean domain controllers on old operating systems.' `
                    -Observed "DomainMode=$domainLevel, ForestMode=$forestLevel" -Expected 'Domain and forest functional level Windows Server 2016 or later.' `
                    -Remediation 'Retire the remaining pre-2016 domain controllers and raise the domain and forest functional levels.' -Verify 'Run the collector again and confirm both functional levels are 2016 or later.' `
                    -Evidence ([pscustomobject]@{ domain_functional_level = $domainLevel; forest_functional_level = $forestLevel }) -Controls @('CM.L2-3.4.1', 'SI.L2-3.14.1')
            } elseif ($domainYear -ge 2016) { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-FUNCTIONAL-LEVEL' -Title "Functional levels are 2016 or later (domain: $domainLevel, forest: $forestLevel)" -Evidence ([pscustomobject]@{ domain_functional_level = $domainLevel; forest_functional_level = $forestLevel }) }
        } catch { $hardErrors += "directory hardening review failed: $($_.Exception.Message)" }

        # Fine-grained password policies weaker than the default domain policy
        try {
            $defaultPolicy = Get-ADDefaultDomainPasswordPolicy
            $fgpps = @(Get-ADFineGrainedPasswordPolicy -Filter * -Properties AppliesTo)
            $fgppRows = @(); $weakFgpp = @()
            foreach ($p in $fgpps) {
                $applies = @($p.AppliesTo | ForEach-Object { (($_ -split ',')[0] -replace '^CN=', '') })
                $weakReasons = @()
                if ([int]$p.MinPasswordLength -lt [int]$defaultPolicy.MinPasswordLength) { $weakReasons += "minimum length $($p.MinPasswordLength) < $($defaultPolicy.MinPasswordLength)" }
                if (-not $p.ComplexityEnabled -and $defaultPolicy.ComplexityEnabled) { $weakReasons += 'complexity disabled' }
                if ([int]$p.LockoutThreshold -eq 0 -and [int]$defaultPolicy.LockoutThreshold -gt 0) { $weakReasons += 'no lockout' }
                if ([bool]$p.ReversibleEncryptionEnabled) { $weakReasons += 'reversible encryption' }
                $fgppRows += [pscustomobject]@{ name = $p.Name; precedence = [int]$p.Precedence; min_password_length = [int]$p.MinPasswordLength; complexity_enabled = [bool]$p.ComplexityEnabled; lockout_threshold = [int]$p.LockoutThreshold; applies_to = @($applies | Select-Object -First 20); weaker_than_default = @($weakReasons) }
                if ($weakReasons.Count -gt 0) { $weakFgpp += "$($p.Name) ($($weakReasons -join ', ')) applies to $($applies -join ', ')" }
            }
            $hardItems += [pscustomobject]@{ category = 'fine_grained_password_policies'; data = @($fgppRows) }
            if ($weakFgpp.Count -gt 0) {
                $hardFindings += Get-RRFinding -Id 'ONPREM-FGPP-WEAK-001' -Severity 'medium' `
                    -Title "$($weakFgpp.Count) fine-grained password policy(ies) are weaker than the default domain policy" `
                    -Description 'A fine-grained policy wins over the default for the groups it applies to; a weaker one is a quiet exemption from the domain baseline, often for service or administrative accounts.' `
                    -Observed ($weakFgpp -join '; ') -Expected 'Every fine-grained policy is at least as strict as the default domain policy.' `
                    -Remediation 'Raise the listed policies to the baseline or document the exception with an owner and an expiry.' -Verify 'Run the collector again and confirm no fine-grained policy is weaker than the default.' `
                    -Evidence ([pscustomobject]@{ policies = @($fgppRows | Where-Object { $_.weaker_than_default.Count -gt 0 }) }) -Controls @('IA.L2-3.5.7')
            } elseif ($fgpps.Count -gt 0) { $hardPositives += Get-RRPositive -Id 'ONPREM-POS-FGPP' -Title "All $($fgpps.Count) fine-grained password policies are at least as strict as the default" -Evidence ([pscustomobject]@{ policies = $fgpps.Count }) }
        } catch { $hardErrors += "fine-grained password policy review failed: $($_.Exception.Message)" }

        # sIDHistory is raised per account by the attack-path module; here only the count is recorded.
        try { $sidHistCount = @(Get-ADObject -LDAPFilter '(sIDHistory=*)' -ResultSetSize 1000).Count; $hardItems += [pscustomobject]@{ category = 'sid_history_summary'; data = @([pscustomobject]@{ objects_with_sid_history = $sidHistCount; related_finding = 'ONPREM-SIDHISTORY-001' }) } } catch { }
    } catch {
        $hardErrors += $_.Exception.Message
    }
    $moduleResults['ADHardening'] = Get-RRModuleResult -Items $hardItems -Findings $hardFindings -Errors $hardErrors -Positives $hardPositives
}

# ---- Directory health ----------------------------------------------------
# Runs the built-in diagnostics read-only when they are available (domain controller or RSAT). A clean dcdiag is a
# positive, never a finding; each failing test is its own finding, named by test and domain controller.
if (Test-RRModule 'ADHealth') {
    $healthItems = @()
    $healthFindings = @()
    $healthPositives = @()
    $healthErrors = @()
    try {
        $dcdiag = Get-Command dcdiag.exe -ErrorAction SilentlyContinue
        if ($dcdiag) {
            # "no failing test" needs a dcdiag that ran, exited 0 and printed nothing. A run that failed, a
            # non-zero exit code, or output that names no failed test (dcdiag could not reach a directory server) is a
            # named gap. The exit code is read before the output is cut to 120 lines.
            $lines = @(); $dcdiagOut = @(); $dcdiagRan = $false; $dcdiagExit = $null
            try {
                $global:LASTEXITCODE = 0
                $dcdiagOut = @(& $dcdiag.Source /q 2>&1 | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() -ne '' })
                $dcdiagExit = $LASTEXITCODE
                $lines = @($dcdiagOut | Select-Object -First 120)
                $dcdiagRan = $true
            } catch { $healthErrors += "dcdiag failed to run: $($_.Exception.Message)" }
            $failedPairs = @()
            # Failed tests are matched in the whole output; only the stored copy is cut to 120 lines
            foreach ($l in @($dcdiagOut)) { if ($l -match '(?i)(\S+)\s+failed test\s+(\w+)') { $failedPairs += [pscustomobject]@{ domain_controller = $Matches[1]; test = $Matches[2] } } }
            $failedTests = @($failedPairs | ForEach-Object { $_.test } | Sort-Object -Unique)
            $healthItems += [pscustomobject]@{ category = 'dcdiag_quiet'; data = @([pscustomobject]@{ available = $true; failed_tests = @($failedTests); failed = @($failedPairs); output = @($lines | Select-Object -First 60) }) }
            $dcdiagFirst = $(if ($lines.Count -gt 0) { ([string]$lines[0]).Trim() } else { '' })
            if ($dcdiagFirst.Length -gt 200) { $dcdiagFirst = $dcdiagFirst.Substring(0, 200) }
            if ($failedTests.Count -eq 0) {
                if (-not $dcdiagRan) { }
                elseif ($null -ne $dcdiagExit -and [int]$dcdiagExit -ne 0) { $healthErrors += "dcdiag not assessable: dcdiag /q exited with code $dcdiagExit and named no failed test$(if ($dcdiagFirst) { ": $dcdiagFirst" })" }
                elseif ($lines.Count -gt 0) { $healthErrors += "dcdiag not assessable: dcdiag /q printed $($lines.Count) line(s) that name no failed test: $dcdiagFirst" }
                else { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-DCDIAG' -Title 'dcdiag /q reports no failing test' -Evidence ([pscustomobject]@{ failed_tests = 0; output_lines = $lines.Count }) }
            } else {
                foreach ($t in $failedTests) {
                    $onDcs = @($failedPairs | Where-Object { $_.test -eq $t } | ForEach-Object { $_.domain_controller } | Sort-Object -Unique)
                    $context = @($lines | Where-Object { $_ -match [regex]::Escape($t) } | Select-Object -First 25)
                    $healthFindings += Get-RRFinding -Id ('ONPREM-DCDIAG-001-' + $t.ToUpperInvariant()) -Severity 'high' `
                        -Title "dcdiag test '$t' fails on $($onDcs -join ', ')" `
                        -Description "The domain controller diagnostic reports the $t test failing; failing replication, DNS, SYSVOL or advertising tests undermine every other control that depends on a healthy directory." `
                        -Observed "dcdiag /q: '$t' failed on $($onDcs -join ', ')." -Expected 'dcdiag /q is silent (every test passes on every domain controller).' `
                        -Remediation "Run dcdiag /test:$t /v on the listed domain controller(s), resolve the reported cause, then re-run dcdiag /q until it is silent." `
                        -Verify "Run the collector again and confirm dcdiag no longer reports '$t' failing." `
                        -Evidence ([pscustomobject]@{ test = $t; domain_controllers = @($onDcs); output = @($context) }) -Controls @('SI.L2-3.14.1', 'CM.L2-3.4.1')
                }
            }
        } else {
            $healthItems += [pscustomobject]@{ category = 'dcdiag_quiet'; data = @([pscustomobject]@{ available = $false; failed_tests = @(); failed = @(); output = @(); note = 'dcdiag.exe not available on this host (install RSAT AD DS tools or run on a domain controller)' }) }
            $healthErrors += 'dcdiag not assessable: dcdiag.exe is not available on this host'
        }
        $repadmin = Get-Command repadmin.exe -ErrorAction SilentlyContinue
        if ($repadmin) {
            # "no replication link reports failures" needs a repadmin that ran, exited 0, printed its column row
            # and read every link: a run that failed, a non-zero exit code, output without the column row, a row for a
            # domain controller it could not read (showrepl_ERROR), a failure count that is not a number, or no link row
            # at all in a domain with more than one domain controller is a named gap. A finding is still raised from
            # the links that were read.
            $replRows = @(); $replUnread = @(); $replLinks = 0
            try {
                $global:LASTEXITCODE = 0
                $csv = @(& $repadmin.Source /showrepl * /csv 2>&1 | ForEach-Object { [string]$_ } | Where-Object { $_ -notmatch '^\s*$' })
                $replExit = $LASTEXITCODE
                $replFirst = $(if ($csv.Count -gt 0) { ([string]$csv[0]).Trim() } else { '' })
                if ($replFirst.Length -gt 200) { $replFirst = $replFirst.Substring(0, 200) }
                $replHasColumns = ($replFirst -match '^"?showrepl_COLUMNS"?,')
                if ($null -ne $replExit -and [int]$replExit -ne 0) { $replUnread += "repadmin /showrepl exited with code $replExit$(if ($replFirst -and -not $replHasColumns) { ": $replFirst" })" }
                elseif (-not $replHasColumns) { $replUnread += "repadmin /showrepl printed no column row$(if ($replFirst) { ": $replFirst" })" }
                if ($replHasColumns) {
                    foreach ($r in @($csv | ConvertFrom-Csv)) {
                        if ([string]$r.showrepl_COLUMNS -eq 'showrepl_ERROR') {
                            $rowText = (@($r.PSObject.Properties | Where-Object { $_.Name -ne 'showrepl_COLUMNS' -and [string]$_.Value -ne '' } | ForEach-Object { [string]$_.Value }) -join ' ')
                            if ($rowText.Length -gt 200) { $rowText = $rowText.Substring(0, 200) }
                            $replUnread += "repadmin could not read a domain controller: $rowText"
                            continue
                        }
                        $replLinks++
                        $failures = 0
                        if (-not [int]::TryParse(([string]$r.'Number of Failures').Trim(), [ref]$failures)) {
                            $replUnread += "the failure count of link $($r.'Source DSA') -> $($r.'Destination DSA') [$($r.'Naming Context')] is not a number ('$($r.'Number of Failures')')"
                            continue
                        }
                        if ($failures -gt 0) { $replRows += [pscustomobject]@{ destination = $r.'Destination DSA'; source = $r.'Source DSA'; naming_context = $r.'Naming Context'; failures = $failures; last_failure = $r.'Last Failure Time'; status = $r.'Last Failure Status' } }
                    }
                    if ($replLinks -eq 0 -and $replUnread.Count -eq 0 -and @(Get-RRDomainControllers).Count -gt 1) { $replUnread += 'repadmin /showrepl listed no replication link in a domain with more than one domain controller' }
                }
            } catch { $healthErrors += "repadmin failed to run: $($_.Exception.Message)"; $replUnread += 'repadmin failed to run' }
            foreach ($u in @($replUnread | Where-Object { $_ -ne 'repadmin failed to run' } | Select-Object -First 10)) { $healthErrors += "replication not assessable: $u" }
            $healthItems += [pscustomobject]@{ category = 'replication_failures'; data = @($replRows | Select-Object -First 100) }
            if ($replRows.Count -gt 0) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-REPL-001' -Severity 'high' `
                    -Title "$($replRows.Count) replication link(s) are failing" `
                    -Description 'Directory replication failures mean security changes (password resets, group removals, account disables) do not reach every domain controller.' `
                    -Observed ((@($replRows | Select-Object -First 10 | ForEach-Object { "$($_.source) -> $($_.destination) [$($_.naming_context)]: $($_.failures) failure(s), status $($_.status)" })) -join '; ') -Expected 'No replication link reports failures.' `
                    -Remediation 'Resolve the failing replication links (repadmin /showrepl, event log 1311/1865/2042), then confirm with repadmin /replsummary.' `
                    -Verify 'Run the collector again and confirm no replication link reports failures.' `
                    -Evidence ([pscustomobject]@{ links = @($replRows | Select-Object -First 25) }) -Controls @('SI.L2-3.14.1', 'AC.L2-3.1.1')
            } elseif ($replUnread.Count -eq 0) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-REPL' -Title 'No replication link reports failures (repadmin /showrepl)' -Evidence ([pscustomobject]@{ failing_links = 0 }) }
            # replsummary: largest delta per DC
            try {
                $sumLines = @(& $repadmin.Source /replsummary 2>&1 | ForEach-Object { [string]$_ })
                $deltas = @()
                foreach ($l in $sumLines) {
                    if ($l -match '^\s*(\S+)\s+(?:(\d+)d\.)?(\d+)h:(\d+)m:(\d+)s\s+(\d+)\s*/\s*(\d+)\s+(\d+)') {
                        $days = $(if ($Matches[2]) { [int]$Matches[2] } else { 0 })
                        $hours = $days * 24 + [int]$Matches[3] + ([int]$Matches[4] / 60.0)
                        $deltas += [pscustomobject]@{ dsa = $Matches[1]; largest_delta_hours = [Math]::Round($hours, 1); fails = [int]$Matches[6]; total = [int]$Matches[7]; error_code = [int]$Matches[8] }
                    }
                }
                $healthItems += [pscustomobject]@{ category = 'replication_summary'; data = @($deltas | Select-Object -First 100) }
                $lateDsas = @($deltas | Where-Object { $_.largest_delta_hours -gt 24 })
                if ($lateDsas.Count -gt 0) {
                    $healthFindings += Get-RRFinding -Id 'ONPREM-REPL-DELTA-001' -Severity 'medium' `
                        -Title "$($lateDsas.Count) domain controller(s) have not replicated for more than 24 hours" `
                        -Description 'A large replication delta means that DC serves stale security state (old group membership, un-reset passwords) and will tombstone if it stays behind.' `
                        -Observed ((@($lateDsas | Select-Object -First 10 | ForEach-Object { "$($_.dsa): $($_.largest_delta_hours)h" })) -join ', ') -Expected 'Largest replication delta under 24 hours on every DC.' `
                        -Remediation 'Investigate the lagging domain controllers (connectivity, site links, KCC) and force replication once the cause is fixed.' -Verify 'Run the collector again and confirm every DC replicated within 24 hours.' `
                        -Evidence ([pscustomobject]@{ domain_controllers = @($lateDsas) }) -Controls @('SI.L2-3.14.1')
                } elseif ($deltas.Count -gt 0) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-REPL-DELTA' -Title 'Every domain controller replicated within the last 24 hours (repadmin /replsummary)' -Evidence ([pscustomobject]@{ domain_controllers = $deltas.Count; largest_delta_hours = (@($deltas | ForEach-Object { $_.largest_delta_hours } | Sort-Object -Descending | Select-Object -First 1)) }) }
            } catch { $healthErrors += "repadmin /replsummary failed: $($_.Exception.Message)" }
            # last system-state backup per naming context (dSASignature from repadmin /showbackup)
            try {
                $bk = @(& $repadmin.Source /showbackup 2>&1 | ForEach-Object { [string]$_ })
                $backupRows = @(); $ncName = ''
                foreach ($l in $bk) {
                    if ($l -match '^(DC=|CN=)') { $ncName = $l.Trim() }
                    elseif ($l -match '(?i)dSASignature') {
                        $when = [DateTime]::MinValue
                        $readDate = $l -match '(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})' -and [DateTime]::TryParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$when)
                        if (-not $readDate) { $healthErrors += "${ncName}: directory backup date could not be read." }
                        $backupRows += [pscustomobject]@{ naming_context = $ncName; last_backup = if ($readDate) { $when.ToUniversalTime().ToString('o') } else { $null }; age_days = if ($readDate) { [int]([DateTime]::Now - $when).TotalDays } else { $null } }
                    }
                }
                if ($backupRows.Count -gt 0) {
                    $healthItems += [pscustomobject]@{ category = 'backup_freshness'; data = @($backupRows) }
                    $dated = @($backupRows | Where-Object { $null -ne $_.age_days } | Sort-Object age_days -Descending)
                    $oldest = $dated | Select-Object -First 1
                    $problem = $dated | Where-Object { $_.age_days -gt 7 -or $_.age_days -lt 0 } | Select-Object -First 1
                    if ($problem) {
                        $oldest = $problem
                        $healthFindings += Get-RRFinding -Id 'ONPREM-BACKUP-001' -Severity 'high' `
                            -Title "Last directory backup is $($oldest.age_days) day(s) old ($($oldest.naming_context))" `
                            -Description 'Without a recent system-state backup, a destructive attack (ransomware on domain controllers, mass deletion) cannot be recovered to a trustworthy point.' `
                            -Observed ((@($backupRows | ForEach-Object { "$($_.naming_context): $($_.last_backup)" })) -join '; ') -Expected 'A system-state backup of every naming context within the last 7 days.' `
                            -Remediation 'Schedule a daily system-state backup of at least two domain controllers (one per domain) with an offline copy, and test a forest recovery.' -Verify 'Run the collector again and confirm every naming context shows a backup under 7 days old.' `
                            -Evidence ([pscustomobject]@{ backups = @($backupRows) }) -Controls @('RE.L2-3.8.9')
                    } elseif ($dated.Count -eq $backupRows.Count) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-BACKUP' -Title "Directory backup is $($oldest.age_days) day(s) old (under 7)" -Evidence ([pscustomobject]@{ backups = @($backupRows) }) }
                } else {
                    $healthItems += [pscustomobject]@{ category = 'backup_freshness'; data = @([pscustomobject]@{ assessable = $false; note = 'repadmin /showbackup returned no dSASignature; backup freshness not assessable from this host' }) }
                }
            } catch { $healthErrors += "backup freshness not assessable: $($_.Exception.Message)" }
        } else { $healthErrors += 'replication not assessable: repadmin.exe is not available on this host' }

        # SYSVOL replication: FRS vs DFSR, and the DFSR replicated-folder state on each DC (4 = Normal)
        try {
            $dfsrState = ''
            $dfsrmig = Get-Command dfsrmig.exe -ErrorAction SilentlyContinue
            if ($dfsrmig) { $dfsrState = ((@(& $dfsrmig.Source /getglobalstate 2>&1 | ForEach-Object { [string]$_ })) -join ' ').Trim() }
            $folderRows = @()
            foreach ($dc in @(Get-RRDomainControllers | ForEach-Object { $_.hostname })) {
                try {
                    $folders = @()
                    if (Test-RRLocalHost $dc) { $folders = @(Get-CimInstance -Namespace 'root\MicrosoftDFS' -ClassName DfsrReplicatedFolderInfo -ErrorAction Stop) }
                    elseif (Test-RRPort $dc 135) { $folders = @(Get-CimInstance -ComputerName $dc -Namespace 'root\MicrosoftDFS' -ClassName DfsrReplicatedFolderInfo -ErrorAction Stop) }
                    else { $folderRows += [pscustomobject]@{ domain_controller = $dc; folder = ''; state = 'unreachable' }; continue }
                    foreach ($f in $folders) { $folderRows += [pscustomobject]@{ domain_controller = $dc; folder = [string]$f.ReplicatedFolderName; state = [int]$f.State; state_text = @('Uninitialized', 'Initialized', 'Initial Sync', 'Auto Recovery', 'Normal', 'In Error')[[int]$f.State] } }
                } catch { $folderRows += [pscustomobject]@{ domain_controller = $dc; folder = ''; state = 'unknown'; error = $_.Exception.Message } }
            }
            $healthItems += [pscustomobject]@{ category = 'sysvol_replication'; data = @([pscustomobject]@{ dfsrmig_global_state = $dfsrState; replicated_folders = @($folderRows | Select-Object -First 100) }) }
            if ($dfsrState -and $dfsrState -notmatch '(?i)Eliminated|state 3' -and $dfsrState -match '(?i)Start|Prepared|Redirected|state [012]') {
                $healthFindings += Get-RRFinding -Id 'ONPREM-SYSVOL-FRS-001' -Severity 'high' `
                    -Title 'SYSVOL is still replicated by FRS (DFSR migration not at Eliminated)' `
                    -Description 'FRS is deprecated and unsupported on Windows Server 2019 and later; SYSVOL on FRS blocks new domain controllers and silently stops replicating Group Policy.' `
                    -Observed $dfsrState -Expected 'dfsrmig /getglobalstate reports Eliminated (DFSR).' `
                    -Remediation 'Complete the FRS-to-DFSR SYSVOL migration (dfsrmig /setglobalstate 1, 2, 3 with verification between states).' -Verify 'Run the collector again and confirm the global state is Eliminated.' `
                    -Evidence ([pscustomobject]@{ dfsrmig_global_state = $dfsrState }) -Controls @('CM.L2-3.4.1')
            } elseif ($dfsrState -match '(?i)Eliminated|state 3') { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-SYSVOL-DFSR' -Title 'SYSVOL is replicated by DFSR (FRS eliminated)' -Evidence ([pscustomobject]@{ dfsrmig_global_state = $dfsrState }) }
            $badFolders = @($folderRows | Where-Object { $_.state -is [int] -and $_.state -ne 4 })
            if ($badFolders.Count -gt 0) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-SYSVOL-DFSR-STATE-001' -Severity 'high' `
                    -Title "$($badFolders.Count) DFSR replicated folder(s) are not in the Normal state" `
                    -Description 'A SYSVOL replica that is not Normal serves stale or missing Group Policy and scripts on that domain controller.' `
                    -Observed ((@($badFolders | Select-Object -First 10 | ForEach-Object { "$($_.domain_controller) $($_.folder): $($_.state_text)" })) -join '; ') -Expected 'Every DFSR replicated folder on every DC is in state 4 (Normal).' `
                    -Remediation 'Investigate the DFSR event log (2213, 4012, 5002) on the listed DCs and recover the replicated folder.' -Verify 'Run the collector again and confirm every replicated folder is Normal.' `
                    -Evidence ([pscustomobject]@{ folders = @($badFolders | Select-Object -First 25) }) -Controls @('SI.L2-3.14.1')
            } elseif (@($folderRows | Where-Object { $_.state -is [int] }).Count -gt 0) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-SYSVOL-STATE' -Title 'Every readable DFSR replicated folder is in the Normal state' -Evidence ([pscustomobject]@{ folders = @($folderRows | Where-Object { $_.state -is [int] }).Count }) }
        } catch { $healthErrors += "SYSVOL replication review failed: $($_.Exception.Message)" }

        # Time synchronisation per DC (w32tm /query /status): stratum and source
        # A query that was refused is a gap, not a fault of the directory. A domain controller is assessed
        # only when w32tm ran, exited 0 and printed a stratum or a source; a call that could not be run, a non-zero
        # exit code and an answer with neither are named in the module errors, raise no ONPREM-TIMESYNC-001 and
        # withhold the positive (its row carries 'error'). One answer with a non-zero code is still a fault: w32tm
        # saying the Windows Time service is not started is what the domain controller reports about its own clock.
        try {
            $w32tm = Get-Command w32tm.exe -ErrorAction SilentlyContinue
            $timeRows = @()
            $timeUnread = @()
            if ($w32tm) {
                foreach ($dcInfo in @(Get-RRDomainControllers)) {
                    $dc = $dcInfo.hostname
                    $out = @(); $timeFault = ''
                    $timeLocal = (Test-RRLocalHost $dc)
                    if (-not $timeLocal -and -not (Test-RRPort $dc 135)) { $timeRows += [pscustomobject]@{ domain_controller = $dc; reachable = $false; stratum = $null; source = '' }; continue }
                    $global:LASTEXITCODE = 0
                    try {
                        if ($timeLocal) { $out = @(& $w32tm.Source /query /status 2>&1 | ForEach-Object { [string]$_ }) }
                        else { $out = @(& $w32tm.Source /query /status "/computer:$dc" 2>&1 | ForEach-Object { [string]$_ }) }
                    } catch { $timeFault = "w32tm /query /status could not be run: $($_.Exception.Message)" }
                    $timeExit = $LASTEXITCODE
                    $stratum = $null; $source = ''
                    foreach ($l in $out) { if ($l -match '(?i)^\s*Stratum:\s*(\d+)') { $stratum = [int]$Matches[1] }; if ($l -match '(?i)^\s*Source:\s*(.+)$') { $source = $Matches[1].Trim() } }
                    $timeSaid = ((@($out | Where-Object { ([string]$_).Trim() } | Select-Object -First 3) -join ' | ').Trim())
                    if ($timeSaid.Length -gt 300) { $timeSaid = $timeSaid.Substring(0, 300) }
                    $timeStopped = (-not $timeFault -and @($out | Where-Object { $_ -match '(?i)0x80070426|service has not been started' }).Count -gt 0)
                    if ($timeStopped) { $stratum = $null; $source = 'Windows Time service not started' }
                    elseif (-not $timeFault -and $timeExit -ne 0) { $timeFault = "w32tm /query /status exited with code ${timeExit}: $timeSaid" }
                    elseif (-not $timeFault -and $null -eq $stratum -and $source -eq '') { $timeFault = "w32tm /query /status printed no stratum and no source: $timeSaid" }
                    if ($timeFault) {
                        $timeUnread += $dc
                        $healthErrors += "time synchronisation not assessable on ${dc}: $timeFault"
                        $timeRows += [pscustomobject]@{ domain_controller = $dc; reachable = $true; stratum = $null; source = ''; is_pdc = ($dcInfo.roles -contains 'PDCEmulator'); error = $timeFault }
                        continue
                    }
                    # A partial answer can establish a specific fault, but cannot establish healthy time sync.
                    if (-not $timeStopped -and ($null -eq $stratum -or -not $source)) {
                        $missing = if (-not $source) { 'source' } else { 'stratum' }
                        $timeUnread += $dc
                        $healthErrors += "time synchronisation not fully assessable on ${dc}: w32tm /query /status printed no $missing"
                    }
                    $timeRows += [pscustomobject]@{ domain_controller = $dc; reachable = $true; stratum = $stratum; source = $source; is_pdc = ($dcInfo.roles -contains 'PDCEmulator') }
                }
            } else { $healthErrors += 'time synchronisation not assessable: w32tm.exe was not found on this host' }
            $healthItems += [pscustomobject]@{ category = 'time_synchronisation'; data = @($timeRows) }
            $timeRead = @($timeRows | Where-Object { $_.reachable -and -not $_.error })
            $badTime = @($timeRead | Where-Object { $_.source -match '(?i)Local CMOS Clock|Free-running|Windows Time service not started' -or ($null -ne $_.stratum -and $_.stratum -ge 10) })
            if ($badTime.Count -gt 0) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-TIMESYNC-001' -Severity $(if (@($badTime | Where-Object { $_.is_pdc }).Count -gt 0) { 'high' } else { 'medium' }) `
                    -Title "$($badTime.Count) domain controller(s) are not synchronised to a reliable time source" `
                    -Description 'Kerberos tolerates five minutes of skew; a DC on its local clock drifts until authentication fails, and event timestamps become useless for investigation.' `
                    -Observed ((@($badTime | ForEach-Object { "$($_.domain_controller): stratum $($_.stratum), source '$($_.source)'" })) -join '; ') -Expected 'The PDC emulator syncs from an external NTP source; every other DC syncs from the domain hierarchy.' `
                    -Remediation 'Configure the PDC emulator with reliable NTP peers (w32tm /config /manualpeerlist) and the other DCs with /syncfromflags:domhier.' -Verify 'Run the collector again and confirm every DC reports a stratum below 10 and a network time source.' `
                    -Evidence ([pscustomobject]@{ domain_controllers = @($badTime) }) -Controls @('AU.L2-3.3.7')
            } elseif ($timeRead.Count -gt 0 -and $timeUnread.Count -eq 0) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-TIMESYNC' -Title 'Every reachable domain controller syncs time from a network source' -Evidence ([pscustomobject]@{ domain_controllers = @($timeRead | ForEach-Object { "$($_.domain_controller) (stratum $($_.stratum))" }) }) }
        } catch { $healthErrors += "time synchronisation review failed: $($_.Exception.Message)" }

        # FSMO holders reachable (LDAP 389)
        try {
            $fsmo = @(
                [pscustomobject]@{ role = 'PDCEmulator'; holder = [string]$domain.PDCEmulator }, [pscustomobject]@{ role = 'RIDMaster'; holder = [string]$domain.RIDMaster }, [pscustomobject]@{ role = 'InfrastructureMaster'; holder = [string]$domain.InfrastructureMaster },
                [pscustomobject]@{ role = 'SchemaMaster'; holder = [string]$forest.SchemaMaster }, [pscustomobject]@{ role = 'DomainNamingMaster'; holder = [string]$forest.DomainNamingMaster }
            )
            $fsmoRows = @($fsmo | ForEach-Object { [pscustomobject]@{ role = $_.role; holder = $_.holder; reachable = $(if ($_.holder) { Test-RRPort $_.holder 389 } else { $false }) } })
            $healthItems += [pscustomobject]@{ category = 'fsmo_roles'; data = @($fsmoRows) }
            $downFsmo = @($fsmoRows | Where-Object { -not $_.reachable })
            if ($downFsmo.Count -gt 0) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-FSMO-001' -Severity 'high' `
                    -Title "$($downFsmo.Count) operations-master role holder(s) are unreachable" `
                    -Description 'An unreachable FSMO holder blocks password changes (PDC), new RID pools, schema changes or domain additions, and usually means a dead or stuck domain controller.' `
                    -Observed ((@($downFsmo | ForEach-Object { "$($_.role): $($_.holder)" })) -join '; ') -Expected 'Every operations-master holder answers on LDAP (389).' `
                    -Remediation 'Restore the listed domain controller or seize the role to a healthy DC under the documented procedure.' -Verify 'Run the collector again and confirm every FSMO holder is reachable.' `
                    -Evidence ([pscustomobject]@{ roles = @($downFsmo) }) -Controls @('SI.L2-3.14.1')
            } else { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-FSMO' -Title 'Every operations-master role holder is reachable' -Evidence ([pscustomobject]@{ roles = @($fsmoRows | ForEach-Object { "$($_.role)=$($_.holder)" }) }) }
        } catch { $healthErrors += "FSMO reachability failed: $($_.Exception.Message)" }

        # Tombstone lifetime and the AD Recycle Bin
        try {
            $dsObj = Get-ADObject -Identity ("CN=Directory Service,CN=Windows NT,CN=Services," + $rootDse.ConfigurationNamingContext) -Properties tombstoneLifetime
            $tsl = $(if ($null -ne $dsObj.tombstoneLifetime) { [int]$dsObj.tombstoneLifetime } else { 60 })
            # A feature read that failed, or that returned no feature object, is a named gap: the Recycle Bin
            # is then neither "not enabled" (a finding) nor "enabled" (a positive), and the row says null.
            $recycleBin = $null
            try {
                $rb = @(Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'") | Where-Object { $null -ne $_ } | Select-Object -First 1
                if ($null -eq $rb) { throw 'the directory returned no Recycle Bin Feature object' }
                $recycleBin = (@($rb.EnabledScopes | Where-Object { $_ }).Count -gt 0)
            } catch { $recycleBin = $null; $healthErrors += "Recycle Bin feature read failed (not assessed): $($_.Exception.Message)" }
            $healthItems += [pscustomobject]@{ category = 'directory_lifecycle'; data = @([pscustomobject]@{ tombstone_lifetime_days = $tsl; tombstone_lifetime_explicit = ($null -ne $dsObj.tombstoneLifetime); recycle_bin_enabled = $recycleBin }) }
            if ($tsl -lt 180) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-TOMBSTONE-001' -Severity 'medium' `
                    -Title "Tombstone lifetime is $tsl days" `
                    -Description 'A short tombstone lifetime limits how old a backup can be restored and how long a disconnected DC can rejoin; 60 days is the legacy default.' `
                    -Observed "tombstoneLifetime = $tsl$(if ($null -eq $dsObj.tombstoneLifetime) { ' (attribute not set, legacy default)' })" -Expected 'tombstoneLifetime of 180 days or more.' `
                    -Remediation 'Set tombstoneLifetime to 180 on CN=Directory Service under change control.' -Verify 'Run the collector again and confirm the tombstone lifetime is at least 180 days.' `
                    -Evidence ([pscustomobject]@{ tombstone_lifetime_days = $tsl }) -Controls @('RE.L2-3.8.9')
            } else { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-TOMBSTONE' -Title "Tombstone lifetime is $tsl days" -Evidence ([pscustomobject]@{ tombstone_lifetime_days = $tsl }) }
            if ($null -eq $recycleBin) { }
            elseif (-not $recycleBin) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-RECYCLEBIN-001' -Severity 'low' `
                    -Title 'The Active Directory Recycle Bin is not enabled' `
                    -Description 'Without the Recycle Bin, a deleted user, group or OU loses its attributes and membership and must be restored from backup.' `
                    -Observed 'Recycle Bin Feature has no enabled scope.' -Expected 'The Recycle Bin optional feature is enabled for the forest.' `
                    -Remediation 'Enable the Recycle Bin optional feature (irreversible) under change control.' -Verify 'Run the collector again and confirm the Recycle Bin is enabled.' `
                    -Evidence ([pscustomobject]@{ recycle_bin_enabled = $false }) -Controls @('RE.L2-3.8.9')
            } else { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-RECYCLEBIN' -Title 'The Active Directory Recycle Bin is enabled' -Evidence ([pscustomobject]@{ recycle_bin_enabled = $true }) }
        } catch { $healthErrors += "lifecycle review failed: $($_.Exception.Message)" }

        # DNS scavenging on each DNS-hosting DC (root\MicrosoftDNS, read-only)
        try {
            $dnsRows = @()
            foreach ($dc in @(Get-RRDomainControllers | ForEach-Object { $_.hostname })) {
                try {
                    $srv = $null
                    if (Test-RRLocalHost $dc) { $srv = Get-CimInstance -Namespace 'root\MicrosoftDNS' -ClassName MicrosoftDNS_Server -ErrorAction Stop | Select-Object -First 1 }
                    elseif ((Test-RRPort $dc 53 1000) -and (Test-RRPort $dc 135 1000)) { $srv = Get-CimInstance -ComputerName $dc -Namespace 'root\MicrosoftDNS' -ClassName MicrosoftDNS_Server -ErrorAction Stop | Select-Object -First 1 }
                    if ($srv) { $dnsRows += [pscustomobject]@{ domain_controller = $dc; dns_server = $true; scavenging_interval_hours = [int]$srv.ScavengingInterval; scavenging_enabled = ([int]$srv.ScavengingInterval -gt 0) } }
                    else { $dnsRows += [pscustomobject]@{ domain_controller = $dc; dns_server = $false; scavenging_interval_hours = $null; scavenging_enabled = $null } }
                } catch { $dnsRows += [pscustomobject]@{ domain_controller = $dc; dns_server = $null; scavenging_interval_hours = $null; scavenging_enabled = $null; error = 'not readable' } }
            }
            $healthItems += [pscustomobject]@{ category = 'dns_scavenging'; data = @($dnsRows) }
            $dnsServers = @($dnsRows | Where-Object { $_.dns_server -eq $true })
            if ($dnsServers.Count -gt 0 -and @($dnsServers | Where-Object { $_.scavenging_enabled }).Count -eq 0) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-DNS-SCAVENGING-001' -Severity 'low' `
                    -Title 'DNS scavenging is disabled on every DNS server' `
                    -Description 'Without scavenging, stale records accumulate and old host names keep resolving to re-used addresses, which enables spoofing of decommissioned servers.' `
                    -Observed ((@($dnsServers | ForEach-Object { "$($_.domain_controller): interval $($_.scavenging_interval_hours)h" })) -join '; ') -Expected 'Scavenging enabled on at least one DNS server with aging on the AD-integrated zones.' `
                    -Remediation 'Enable aging on the zones and scavenging on one DNS server (7-day no-refresh and refresh intervals are the usual baseline).' -Verify 'Run the collector again and confirm scavenging is enabled.' `
                    -Evidence ([pscustomobject]@{ dns_servers = @($dnsServers) }) -Controls @('CM.L2-3.4.1')
            } elseif ($dnsServers.Count -gt 0) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-DNS-SCAVENGING' -Title 'DNS scavenging is enabled' -Evidence ([pscustomobject]@{ dns_servers = @($dnsServers | Where-Object { $_.scavenging_enabled } | ForEach-Object { $_.domain_controller }) }) }
        } catch { $healthErrors += "DNS scavenging review failed: $($_.Exception.Message)" }

        # DNS zone settings (root\MicrosoftDNS, read-only): zone transfers open to any host and dynamic updates
        # that accept unauthenticated writes. Read from the first reachable DNS server (zones are AD-integrated).
        try {
            $zoneRows = @(); $zoneSource = ''
            foreach ($dc in @(Get-RRDomainControllers | ForEach-Object { $_.hostname })) {
                $zones = @()
                try {
                    if (Test-RRLocalHost $dc) { $zones = @(Get-CimInstance -Namespace 'root\MicrosoftDNS' -ClassName MicrosoftDNS_Zone -ErrorAction Stop) }
                    elseif ((Test-RRPort $dc 53 1000) -and (Test-RRPort $dc 135 1000)) { $zones = @(Get-CimInstance -ComputerName $dc -Namespace 'root\MicrosoftDNS' -ClassName MicrosoftDNS_Zone -ErrorAction Stop) }
                    else { continue }
                } catch { continue }
                $zoneSource = $dc
                foreach ($z in @($zones | Select-Object -First 500)) {
                    $zName = [string]$z.Name
                    # root hints ('.'), TrustAnchors and secondary/stub/forwarder zones carry no transfer or update policy of their own
                    if ($zName -match '(?i)^(\.$|TrustAnchors$)' -or [int]$z.ZoneType -ne 1) { continue }
                    $parsedValue = 0
                    $allowUpdate = if ([int]::TryParse([string]$z.AllowUpdate, [ref]$parsedValue) -and $parsedValue -in 0,1,2) { $parsedValue } else { $null }
                    $secSecondaries = if ([int]::TryParse([string]$z.SecureSecondaries, [ref]$parsedValue) -and $parsedValue -in 0,1,2,3) { $parsedValue } else { $null }
                    if ($null -eq $allowUpdate) { $healthErrors += "DNS zone ${zName}: AllowUpdate could not be read." }
                    if ($null -eq $secSecondaries) { $healthErrors += "DNS zone ${zName}: SecureSecondaries could not be read." }
                    $zoneRows += [pscustomobject]@{
                        zone = $zName; zone_type = [int]$z.ZoneType; ds_integrated = [bool]$z.DsIntegrated; reverse = [bool]$z.Reverse
                        allow_update = $allowUpdate; allow_update_text = if ($null -eq $allowUpdate) { 'unknown' } else { @('none', 'nonsecure and secure', 'secure only')[$allowUpdate] }
                        secure_secondaries = $secSecondaries; zone_transfer_text = if ($null -eq $secSecondaries) { 'unknown' } else { @('any server', 'name servers listed in the zone', 'listed servers only', 'disabled')[$secSecondaries] }
                    }
                }
                break
            }
            $healthItems += [pscustomobject]@{ category = 'dns_zones'; data = @([pscustomobject]@{ source = $zoneSource; zones = @($zoneRows) }) }
            $openTransfer = @($zoneRows | Where-Object { $_.secure_secondaries -eq 0 })
            if ($openTransfer.Count -gt 0) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-DNS-ZONETRANSFER-001' -Severity 'high' `
                    -Title "$($openTransfer.Count) DNS zone(s) allow zone transfers to any server" `
                    -Description 'A zone transfer hands the complete host list of the domain (every server name and address, service records for domain controllers, Exchange, SQL) to anyone who asks on TCP 53; it is the first reconnaissance step in most intrusions and needs no credentials.' `
                    -Observed ((@($openTransfer | Select-Object -First 10 | ForEach-Object { "$($_.zone): transfers to $($_.zone_transfer_text)" })) -join '; ') -Expected 'Zone transfers are disabled or limited to the listed name servers on every zone.' `
                    -Remediation "1) In DNS Manager open each listed zone > Properties > Zone Transfers and either clear Allow zone transfers (AD-integrated zones replicate through AD) or restrict it to the servers listed on the Name Servers tab.`n2) Verify (read-only): Get-DnsServerZone | Select-Object ZoneName, SecureSecondaries." `
                    -Verify 'Run the collector again and confirm no zone allows transfers to any server.' `
                    -Evidence ([pscustomobject]@{ zones = @($openTransfer | ForEach-Object { $_.zone }) }) -Controls @('SC.L2-3.13.1', 'CM.L2-3.4.6')
            } elseif ($zoneRows.Count -gt 0 -and @($zoneRows | Where-Object { $null -eq $_.secure_secondaries }).Count -eq 0) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-DNS-ZONETRANSFER' -Title "No DNS zone allows transfers to any server ($($zoneRows.Count) zone(s) read on $zoneSource)" -Evidence ([pscustomobject]@{ zones = $zoneRows.Count }) }
            $insecureUpdate = @($zoneRows | Where-Object { $_.allow_update -eq 1 })
            if ($insecureUpdate.Count -gt 0) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-DNS-INSECUREUPDATE-001' -Severity 'high' `
                    -Title "$($insecureUpdate.Count) DNS zone(s) accept nonsecure dynamic updates" `
                    -Description 'With nonsecure updates allowed, any host on the network can overwrite any record in the zone without authenticating: point a file server, a domain controller alias or the WPAD name at an attacker machine and every client follows. Secure-only updates require the Kerberos-authenticated owner of the record.' `
                    -Observed ((@($insecureUpdate | Select-Object -First 10 | ForEach-Object { "$($_.zone): $($_.allow_update_text)" })) -join '; ') -Expected 'Every AD-integrated zone accepts secure dynamic updates only.' `
                    -Remediation "1) In DNS Manager open each listed zone > Properties > General > Dynamic updates and choose Secure only (the zone must be AD-integrated).`n2) Where non-domain devices need to register, let the DHCP server register on their behalf (DHCP name protection) instead of opening the zone.`n3) Verify (read-only): Get-DnsServerZone | Select-Object ZoneName, DynamicUpdate." `
                    -Verify 'Run the collector again and confirm every zone accepts secure dynamic updates only.' `
                    -Evidence ([pscustomobject]@{ zones = @($insecureUpdate | ForEach-Object { $_.zone }) }) -Controls @('SC.L2-3.13.1', 'IA.L2-3.5.2')
            } elseif ($zoneRows.Count -gt 0 -and @($zoneRows | Where-Object { $null -eq $_.allow_update }).Count -eq 0) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-DNS-SECUREUPDATE' -Title 'Every DNS zone read accepts secure dynamic updates only (or none)' -Evidence ([pscustomobject]@{ zones = $zoneRows.Count }) }
            if ($zoneRows.Count -eq 0) { $healthErrors += 'DNS zones not readable from this host (root\MicrosoftDNS on a DNS-hosting DC); zone transfer and dynamic update settings not evaluated' }
        } catch { $healthErrors += "DNS zone review failed: $($_.Exception.Message)" }

        # DHCP: the authorised DHCP servers (directory inventory) and the DnsUpdateProxy group. Records that a
        # DnsUpdateProxy member registers are unsecured until another host overwrites them, so DHCP servers in that group
        # need DHCP name protection and a dedicated DNS update credential.
        try {
            $dhcpServers = @()
            try { $dhcpServers = @(Get-ADObject -SearchBase ("CN=NetServices,CN=Services," + $rootDse.ConfigurationNamingContext) -LDAPFilter '(objectClass=dHCPClass)' -Properties dhcpServers | Where-Object { $_.Name -ne 'DhcpRoot' } | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; dhcp_servers = @($_.dhcpServers | ForEach-Object { [string]$_ } | Select-Object -First 5) } } | Select-Object -First 100) } catch { $dhcpServers = @() }
            $proxyMembers = @()
            # A DnsUpdateProxy that could not be read is a named gap, not an empty group. A domain that does not
            # hold the group ("Cannot find an object with identity") has no member in it, as before.
            $proxyRead = $true
            try { $proxyMembers = @(Get-ADGroupMember -Identity 'DnsUpdateProxy' | ForEach-Object { [string]$_.SamAccountName }) } catch {
                $proxyMembers = @()
                if ($_.Exception.Message -notmatch '(?i)cannot find an object with identity' -and $_.Exception.GetType().Name -ne 'ADIdentityNotFoundException') { $proxyRead = $false; $healthErrors += "DnsUpdateProxy group read failed: $($_.Exception.Message)" }
            }
            $healthItems += [pscustomobject]@{ category = 'dhcp_and_dns_update_proxy'; data = @([pscustomobject]@{ authorized_dhcp_servers = @($dhcpServers); dns_update_proxy_members = @($proxyMembers | Select-Object -First 50) }) }
            if ($proxyMembers.Count -gt 0) {
                $healthFindings += Get-RRFinding -Id 'ONPREM-DNSUPDATEPROXY-001' -Severity 'low' `
                    -Title "DnsUpdateProxy has $($proxyMembers.Count) member(s); records they register are unsecured" `
                    -Description 'A DNS record created by a DnsUpdateProxy member has no owner, so the first other host to update it takes ownership; with a DHCP server in the group that applies to every client record it registers. Any domain host can then hijack those names. DHCP name protection and a dedicated DNS update credential on the DHCP server close this.' `
                    -Observed "DnsUpdateProxy members: $(@($proxyMembers | Select-Object -First 10) -join ', '); authorised DHCP servers: $($dhcpServers.Count)." -Expected 'DnsUpdateProxy is empty, or every DHCP server in it uses DNS name protection and a dedicated update credential.' `
                    -Remediation "1) On each DHCP server configure a dedicated low-privilege DNS dynamic update credential (DHCP console > IPv4 > Properties > Advanced > Credentials) and enable Name Protection on each scope.`n2) Remove the DHCP server computer accounts from DnsUpdateProxy once the credential is in place.`n3) Verify (read-only): Get-ADGroupMember DnsUpdateProxy and Get-DhcpServerDnsCredential on the DHCP server." `
                    -Verify 'Run the collector again and confirm DnsUpdateProxy is empty or its members are documented with name protection enabled.' `
                    -Evidence ([pscustomobject]@{ accounts = @($proxyMembers | Select-Object -First 50); dhcp_servers = @($dhcpServers | ForEach-Object { $_.name }) }) -Controls @('SC.L2-3.13.1', 'CM.L2-3.4.2')
            } elseif ($proxyRead) { $healthPositives += Get-RRPositive -Id 'ONPREM-POS-DNSUPDATEPROXY' -Title 'DnsUpdateProxy is empty' -Evidence ([pscustomobject]@{ dhcp_servers = @($dhcpServers | ForEach-Object { $_.name }) }) }
        } catch { $healthErrors += "DHCP / DnsUpdateProxy review failed: $($_.Exception.Message)" }
    } catch {
        $healthErrors += $_.Exception.Message
    }
    $moduleResults['ADHealth'] = Get-RRModuleResult -Items $healthItems -Findings $healthFindings -Errors $healthErrors -Positives $healthPositives
}

# ---- Network / replication topology (C-3) -----------------------------
# Read-only inventory of the forest/domain layout, AD sites, site links (with COST + replication interval),
# subnets, domain controllers, and estate object counts. Feeds the On-Prem Topology view. Each sub-collection
# is independently guarded so a single failure degrades to partial evidence instead of losing the module.
if (Test-RRModule 'ADTopology') {
    $topoItems = @()
    $topoFindings = @()
    $topoPositives = @()
    $topoErrors = @()
    $cnOf = { param($dn) if ([string]::IsNullOrWhiteSpace($dn)) { '' } else { (($dn -split ',')[0] -replace '^CN=', '') } }
    try {
        # forest_summary
        try {
            $fsmoSchema = ''; $fsmoNaming = ''
            try { $fsmoSchema = [string]$forest.SchemaMaster } catch { }
            try { $fsmoNaming = [string]$forest.DomainNamingMaster } catch { }
            $recycleBin = $null
            try { $rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'"; $recycleBin = @($rb.EnabledScopes).Count -gt 0 } catch { }
            $schemaVer = 0
            try { $schemaVer = [int](Get-ADObject $rootDse.SchemaNamingContext -Properties objectVersion).objectVersion } catch { $schemaVer = 0 }
            $topoItems += [pscustomobject]@{ category = 'forest_summary'; data = @([pscustomobject]@{
                forest = $forest.Name
                forest_functional_level = [string]$forest.ForestMode
                schema_version = $schemaVer
                domain_count = @($forest.Domains).Count
                global_catalog_count = @($forest.GlobalCatalogs).Count
                upn_suffixes = @($forest.UPNSuffixes)
                schema_master = $fsmoSchema
                domain_naming_master = $fsmoNaming
                recycle_bin_enabled = $recycleBin
            }) }
        } catch { $topoErrors += "forest summary failed: $($_.Exception.Message)" }

        # domain_summary (this domain; multi-domain forests still get the connected domain here)
        try {
            $topoItems += [pscustomobject]@{ category = 'domain_summary'; data = @([pscustomobject]@{
                domain = $domain.DNSRoot
                netbios = $domain.NetBIOSName
                domain_functional_level = [string]$domain.DomainMode
                dc_count = @(Get-RRDomainControllers).Count
                pdc_emulator = [string]$domain.PDCEmulator
                rid_master = [string]$domain.RIDMaster
                infrastructure_master = [string]$domain.InfrastructureMaster
            }) }
        } catch { $topoErrors += "domain summary failed: $($_.Exception.Message)" }

        # domain_controllers
        $dcRows = @()
        try {
            foreach ($dc in @(Get-ADDomainController -Filter *)) {
                $dcRows += [pscustomobject]@{
                    hostname = [string]$dc.HostName
                    site = [string]$dc.Site
                    ipv4 = Get-RRSafeName $dc.IPv4Address
                    os = Get-RRSafeName $dc.OperatingSystem
                    is_global_catalog = [bool]$dc.IsGlobalCatalog
                    is_read_only = [bool]$dc.IsReadOnly
                    operation_master_roles = @($dc.OperationMasterRoles | ForEach-Object { [string]$_ })
                    reachable = (Test-RRPort ([string]$dc.HostName) 389)
                }
            }
        } catch { $topoErrors += "domain controllers failed: $($_.Exception.Message)" }
        $topoItems += [pscustomobject]@{ category = 'domain_controllers'; data = @($dcRows) }

        # subnets
        $subnetRows = @()
        try {
            foreach ($sn in @(Get-ADReplicationSubnet -Filter * -Properties Site, Location)) {
                $subnetRows += [pscustomobject]@{ name = [string]$sn.Name; site = (& $cnOf $sn.Site); location = Get-RRSafeName $sn.Location }
            }
        } catch { $topoErrors += "subnets failed: $($_.Exception.Message)" }
        $topoItems += [pscustomobject]@{ category = 'subnets'; data = @($subnetRows) }

        # sites (dc/subnet counts derived from the rows above)
        $siteRows = @()
        $siteNames = @()
        try {
            foreach ($site in @(Get-ADReplicationSite -Filter *)) {
                $sName = [string]$site.Name
                $siteNames += $sName
                $dcInSite = @($dcRows | Where-Object { $_.site -eq $sName }).Count
                $snInSite = @($subnetRows | Where-Object { $_.site -eq $sName }).Count
                $siteRows += [pscustomobject]@{ name = $sName; dc_count = $dcInSite; subnet_count = $snInSite; is_empty = ($dcInSite -eq 0) }
            }
        } catch { $topoErrors += "sites failed: $($_.Exception.Message)" }
        $topoItems += [pscustomobject]@{ category = 'sites'; data = @($siteRows) }

        # site_links (COST + replication interval + transport + change notification)
        $linkRows = @()
        try {
            foreach ($link in @(Get-ADReplicationSiteLink -Filter * -Properties Cost, ReplicationFrequencyInMinutes, SitesIncluded, InterSiteTransportProtocol, Options)) {
                $linkSites = @($link.SitesIncluded | ForEach-Object { & $cnOf $_ })
                $changeNotify = $false
                try { $changeNotify = ([int]$link.Options -band 1) -ne 0 } catch { }
                $interval = 0
                try { $interval = [int]$link.ReplicationFrequencyInMinutes } catch { }
                $cost = 0
                try { $cost = [int]$link.Cost } catch { }
                $linkRows += [pscustomobject]@{
                    name = [string]$link.Name; sites = @($linkSites); cost = $cost
                    replication_interval_minutes = $interval
                    transport = Get-RRSafeName $link.InterSiteTransportProtocol
                    options_change_notification = $changeNotify
                }
                # A link that joins fewer than two sites (the default single-site DEFAULTIPSITELINK) replicates nothing across a WAN.
                if ($interval -ge 180 -and @($linkSites | Sort-Object -Unique).Count -ge 2) {
                    $topoFindings += Get-RRFinding -Id ("ONPREM-TOPO-REPL-" + $link.Name.Replace(' ', '-')) -Severity 'low' `
                        -Title "Site link '$($link.Name)' replicates every $interval minutes" `
                        -Description 'A long replication interval slows convergence of security-relevant directory changes across sites.' `
                        -Observed "Site link '$($link.Name)' joins $($linkSites -join ', ') with a $interval-minute interval." -Expected 'Inter-site replication every 15 to 60 minutes, or change notification enabled.' `
                        -Remediation "Review site link '$($link.Name)' and lower the replication interval (and enable change notification) where the WAN link supports it." `
                        -Verify "Run the collector again and confirm '$($link.Name)' replicates on a shorter interval." `
                        -Evidence ([pscustomobject]@{ site_link = $link.Name; interval_minutes = $interval }) -Controls @('CM.L2-3.4.1')
                }
            }
        } catch { $topoErrors += "site links failed: $($_.Exception.Message)" }
        $topoItems += [pscustomobject]@{ category = 'site_links'; data = @($linkRows) }

        # island sites (a site not referenced by any site link) + unmapped subnets
        $linkedSites = @($linkRows | ForEach-Object { $_.sites } | Sort-Object -Unique)
        foreach ($sName in $siteNames) {
            if ($linkedSites -notcontains $sName -and @($siteRows | Where-Object { $_.name -eq $sName }).Count -gt 0) {
                $topoFindings += Get-RRFinding -Id ("ONPREM-TOPO-ISLAND-" + $sName.Replace(' ', '-')) -Severity 'medium' `
                    -Title "AD site '$sName' has no site link" `
                    -Description "Site '$sName' is not connected by any site link, so replication and site-aware client behavior are undefined for it." `
                    -Observed "Site '$sName' is not a member of any site link." -Expected 'Every site is a member of at least one site link.' `
                    -Remediation "Add '$sName' to an appropriate site link (or remove the unused site) after confirming intended topology." `
                    -Verify "Run the collector again and confirm '$sName' participates in a site link." `
                    -Evidence ([pscustomobject]@{ site = $sName }) -Controls @('CM.L2-3.4.1')
            }
        }
        $unmappedSubnets = @($subnetRows | Where-Object { [string]::IsNullOrWhiteSpace($_.site) })
        if ($unmappedSubnets.Count -gt 0) {
            $topoFindings += Get-RRFinding -Id 'ONPREM-TOPO-SUBNET-001' -Severity 'medium' `
                -Title "$($unmappedSubnets.Count) subnet(s) are not mapped to an AD site" `
                -Description 'Clients on subnets without a site mapping authenticate against an arbitrary domain controller, weakening locality and monitoring.' `
                -Observed "Unmapped subnets: $(@($unmappedSubnets | Select-Object -First 10 -ExpandProperty name) -join ', ')" -Expected 'Every subnet is mapped to a site.' `
                -Remediation 'Map every subnet to the correct AD site.' `
                -Verify 'Run the collector again and confirm every subnet is mapped to a site.' `
                -Evidence ([pscustomobject]@{ unmapped = @($unmappedSubnets | Select-Object -First 25 -ExpandProperty name) }) -Controls @('CM.L2-3.4.1')
        } elseif ($subnetRows.Count -gt 0) { $topoPositives += Get-RRPositive -Id 'ONPREM-POS-TOPO-SUBNETS' -Title "All $($subnetRows.Count) subnets are mapped to a site" -Evidence ([pscustomobject]@{ subnets = $subnetRows.Count }) }

        # object_counts  -  users / computers / groups / OUs / GPOs breakdown
        try {
            $allUsers = @(Get-ADUser -Filter * -Properties Enabled)
            $allComputers = @(Get-ADComputer -Filter * -Properties Enabled, OperatingSystem)
            $allGroups = @(Get-ADGroup -Filter * -Properties GroupCategory)
            $ouCount = @(Get-ADOrganizationalUnit -Filter *).Count
            $gpoCount = 0
            try { $gpoCount = @($gpoItems | Where-Object { $_.category -eq 'group_policy_inventory' } | ForEach-Object { $_.data }).Count } catch { }
            if ($gpoCount -eq 0) { try { $gpoCount = @(Get-ADObject -LDAPFilter '(objectClass=groupPolicyContainer)' -SearchBase "CN=Policies,CN=System,$($domain.DistinguishedName)").Count } catch { } }
            $servers = @($allComputers | Where-Object { $_.OperatingSystem -match 'Server' }).Count
            $privCount = 0
            try {
                $privCount = @(Get-ADGroupMember -Identity 'Domain Admins' -Recursive).Count
                try { $privCount += @(Get-ADGroupMember -Identity 'Enterprise Admins' -Recursive).Count } catch { }
            } catch { $privCount = 0 }
            $topoItems += [pscustomobject]@{ category = 'object_counts'; data = @([pscustomobject]@{
                users_total = $allUsers.Count
                users_enabled = @($allUsers | Where-Object { $_.Enabled }).Count
                users_disabled = @($allUsers | Where-Object { -not $_.Enabled }).Count
                computers_total = $allComputers.Count
                computers_enabled = @($allComputers | Where-Object { $_.Enabled }).Count
                servers = $servers
                workstations = ($allComputers.Count - $servers)
                groups_security = @($allGroups | Where-Object { [string]$_.GroupCategory -eq 'Security' }).Count
                groups_distribution = @($allGroups | Where-Object { [string]$_.GroupCategory -eq 'Distribution' }).Count
                ous = $ouCount
                gpos = $gpoCount
                privileged_admins = $privCount
            }) }
        } catch { $topoErrors += "object counts failed: $($_.Exception.Message)" }

        # trust_topology (mirror of the ADTrusts inventory, in the topology module for the site/trust map)
        try {
            $topoTrusts = @(Get-ADTrust -Filter * | ForEach-Object {
                [pscustomobject]@{
                    partner = [string]$_.Name; direction = Get-RRSafeName $_.Direction; trust_type = Get-RRSafeName $_.TrustType
                    transitive = [bool]$_.IntraForest -or (-not [bool]$_.SelectiveAuthentication)
                    sid_filtering = [bool]$_.SIDFilteringQuarantined
                    selective_authentication = [bool]$_.SelectiveAuthentication
                }
            })
            $topoItems += [pscustomobject]@{ category = 'trust_topology'; data = @($topoTrusts) }
        } catch { $topoErrors += "trust topology failed: $($_.Exception.Message)" }
    } catch {
        $topoErrors += $_.Exception.Message
    }
    $moduleResults['ADTopology'] = Get-RRModuleResult -Items $topoItems -Findings $topoFindings -Errors $topoErrors -Positives $topoPositives
}

# ---- Tier-0 access control lists (ADAcl) --------------------------------
# Dangerous entries on every Tier-0 object beyond the three the attack-path module already reports (AdminSDHolder,
# Domain Admins, Domain Controllers OU): the domain root (replication rights = directory-wide credential theft),
# each domain controller computer object, every privileged group and its direct user members, krbtgt, the GPOs
# linked to the domain and the DC OU, OU rights that let broad groups create objects or link policies, and the
# ownership of each Tier-0 object. All reads; SIDs are resolved to names and the default grants are whitelisted.
if (Test-RRModule 'ADAcl') {
    $aclItems = @()
    $aclFindings = @()
    $aclPositives = @()
    $aclErrors = @()
    try {
        $aclMax = 200
        $aclRowsOut = @()
        $ownershipRows = @()
        $findingCount = 0
        $addAclFinding = {
            param($Id, $Severity, $Title, $Description, $Observed, $Expected, $Remediation, $Verify, $Evidence)
            if ($script:aclFindingCount -ge $aclMax) { return }
            $script:aclFindingCount++
            $script:aclFindingsRef += Get-RRFinding -Id $Id -Severity $Severity -Title $Title -Description $Description -Observed $Observed -Expected $Expected -Remediation $Remediation -Verify $Verify -Evidence $Evidence -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.7')
        }
        $script:aclFindingCount = 0
        $script:aclFindingsRef = @()
        $tier0Groups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'Key Admins', 'Enterprise Key Admins', 'Group Policy Creator Owners', 'DnsAdmins')
        $tier0Members = @(Get-RRTier0Users)
        # $aclObjectsUnread counts every Tier-0 object whose security descriptor could not be read (the domain
        # root is the first of them); a positive is recorded only when every object it speaks for was read.
        $aclObjectsUnread = 0
        # A Tier-0 group whose members could not be listed leaves its accounts out of $tier0Members, so their descriptors
        # are never read: the group is named and no check speaks for every Tier-0 account or object. A group this domain
        # does not hold has no accounts here and is not a gap (as for the group objects in section 3).
        $aclListUnread = @($script:tier0GroupsUnread | Where-Object { $script:tier0GroupsAbsent -notcontains $_ })
        if ($aclListUnread.Count -gt 0) {
            $aclErrors += "Tier-0 account list is incomplete: the members of $($aclListUnread -join ', ') could not be listed, so the permissions on their accounts were not read"
            $aclObjectsUnread += $aclListUnread.Count
        }

        # (1) domain root: replication rights to anyone outside DCs / Tier 0 = DCSync
        try {
            $rootRights = Get-RRNonDefaultRights -DistinguishedName $domain.DistinguishedName -IncludeInherited
            $dcsync = @($rootRights.entries | Where-Object { $_.rights -match 'DS-Replication-Get-Changes|ExtendedRight \(All\)|GenericAll' })
            $otherRoot = @($rootRights.entries | Where-Object { $dcsync -notcontains $_ -and $_.rights -match 'WriteDacl|WriteOwner|GenericWrite|WriteProperty \(all\)' })
            $aclRowsOut += [pscustomobject]@{ target_label = 'Domain root'; target_dn = $domain.DistinguishedName; owner = $rootRights.owner; non_default_entries = @($rootRights.entries | Select-Object -First 100) }
            # The Entra Connect connector account is expected to hold these rights (password hash sync needs
            # them). It becomes a high "expected" finding with Tier 0 protection steps; a connector account whose sync
            # server is gone or inactive stays critical, as the stale account to remove.
            $syncAccounts = @(Get-RREntraConnectAccounts)
            if ($script:nominatedSyncLookups.Count -gt 0) {
                $lookupRows = foreach ($name in @($script:nominatedSyncLookups.Keys | Sort-Object)) {
                    $status = $script:nominatedSyncLookups[$name]
                    if ($status -eq 'unread') { $aclErrors += "Nominated sync account ${name}: its directory entry could not be read." }
                    elseif ($status -eq 'absent') { $aclErrors += "Nominated sync account ${name}: no matching directory entry was found." }
                    [pscustomobject]@{ account = $name; status = $status }
                }
                $aclItems += [pscustomobject]@{ category = 'nominated_sync_accounts'; data = @($lookupRows) }
            }
            $unclassifiedDcsync = 0
            $unexpectedDcsync = 0
            foreach ($e in $dcsync) {
                $isExchange = ($e.principal -match $exchangePattern)
                $sam = ($e.principal -replace '^.*\\', '')
                if ($script:nominatedSyncLookups[$sam] -eq 'unread') { $unclassifiedDcsync++; continue }
                $sync = $syncAccounts | Where-Object { $_.sam -and $_.sam.ToLowerInvariant() -eq $sam.ToLowerInvariant() } | Select-Object -First 1
                if ($sync -and $sync.expected) {
                    $server = $(if ($sync.sync_server) { $sync.sync_server } else { 'the Entra Connect server' })
                    if ($script:aclFindingCount -ge $aclMax) { continue }
                    $script:aclFindingCount++
                    $script:aclFindingsRef += Get-RRFinding -Id ('ONPREM-ACL-DCSYNC-SYNC-' + (Get-RRSlug $e.principal)) -Severity 'high' `
                        -Title "Entra Connect sync account holds replication rights (expected): $($e.principal)" `
                        -Description "$($e.principal) is the Microsoft Entra Connect connector account running on $server. It holds $($e.rights) on the domain naming context because password hash sync reads every password hash through replication. The rights are required; what matters is that the account and the sync server are protected as Tier 0 assets, because control of either is control of every password in the domain." `
                        -Observed "$($e.principal): $($e.rights) on $($domain.DistinguishedName)$(if ($e.inherited) { ' (inherited)' }); connector account for $server" `
                        -Expected 'The Entra Connect connector account holds replication rights and is protected as Tier 0: the sync server is administered like a domain controller, the account cannot log on interactively, its password is rotated through the Entra Connect wizard, and replication by this account from any other host raises an alert.' `
                        -Remediation ("1) Treat $server as a Tier 0 asset: only Tier 0 administrators sign in, it is patched and backed up with the domain controllers, and it sits in a Tier 0 OU with the domain controller security policy applied.`n2) Deny interactive, Remote Desktop and batch logon for $($e.principal) everywhere through Group Policy (User Rights Assignment: Deny log on locally, Deny log on through Remote Desktop Services, Deny log on as a batch job), and mark the account as sensitive and cannot be delegated.`n3) Rotate the account's password only through the Entra Connect wizard (Synchronization Service Manager > Connectors > the forest connector > Properties > Connect to Active Directory Forest), never in Active Directory Users and Computers, so the stored connector credential stays valid.`n4) Alert on event 4662 with the replication GUIDs 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 and 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 where the subject is $($e.principal) and the source is any host other than $server, and on any interactive logon by the account.") `
                        -Verify "Run the collector again: $($e.principal) still holds the replication rights (expected), and the finding closes once the sync server is in a Tier 0 OU and the logon denials for the account are in effect; the event 4662 alert fires in a test replication from a workstation." `
                        -Evidence ([pscustomobject]@{ principal = $e.principal; target = 'Domain root'; rights = $e.rights; inherited = $e.inherited; expected_holder = 'entra-connect'; sync_server = $sync.sync_server; sync_server_active = $sync.server_active; declared = $sync.explicit }) `
                        -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.7') `
                        -Rollback 'None: nothing is removed. The replication rights stay in place; the protection steps are each reversible on their own and do not affect synchronization.' `
                        -AdversaryPlay (Get-RRAdversaryPlay -Id 'ONPREM-ACL-DCSYNC-SYNC-')
                    continue
                }
                $unexpectedDcsync++
                $staleSync = ($sync -and -not $sync.expected)
                $staleNote = $(if ($staleSync) { " $($e.principal) is an Entra Connect connector account whose sync server$(if ($sync.sync_server) { " ($($sync.sync_server))" }) $(if ($sync.server_exists) { 'has not signed in within the inactive window' } else { 'no longer exists in the directory' }); it is a stale account, and the one to remove." } else { '' })
                & $addAclFinding ('ONPREM-ACL-DCSYNC-' + (Get-RRSlug $e.principal)) $(if ($isExchange) { 'high' } else { 'critical' }) "Replication rights (DCSync) on the domain root: $($e.principal)" `
                    "$($e.principal) holds $($e.rights) on the domain naming context. Replication rights let the holder request every account's password hash, including krbtgt, from any domain controller.$(if ($isExchange) { ' This is a known-broad grant from an Exchange installation; it is still a directory-wide credential-theft path.' })$staleNote" `
                    "$($e.principal): $($e.rights) on $($domain.DistinguishedName)$(if ($e.inherited) { ' (inherited)' })" `
                    'Only domain controllers, Enterprise Domain Controllers, Domain Admins, Enterprise Admins, Administrators and the Entra Connect connector account hold replication rights on the domain root.' `
                    "$(if ($staleSync) { "Disable $($e.principal) and remove its replication extended rights on the domain root; the Entra Connect server it belonged to is gone. Keep the account disabled for one rotation period before deleting it." } else { "Remove the replication extended rights granted to $($e.principal) on the domain root after confirming the principal is not the account Entra Connect is configured with (Synchronization Service Manager > Connectors > the forest connector > Properties > Connect to Active Directory Forest) and that no other sync product depends on it." })" `
                    "Run the collector again and confirm $($e.principal) no longer holds replication rights on the domain root." `
                    ([pscustomobject]@{ principal = $e.principal; target = 'Domain root'; rights = $e.rights; inherited = $e.inherited; exchange_group = $isExchange; stale_sync_account = $staleSync; sync_server = $(if ($sync) { $sync.sync_server } else { '' }) })
            }
            foreach ($e in $otherRoot) {
                & $addAclFinding ('ONPREM-ACL-ROOT-' + (Get-RRSlug $e.principal)) 'critical' "Write access on the domain root: $($e.principal)" `
                    "$($e.principal) holds $($e.rights) on the domain naming context; with WriteDacl or WriteOwner the principal can grant itself replication rights at any time." `
                    "$($e.principal): $($e.rights) on $($domain.DistinguishedName)" 'Only the default administrative principals hold write, DACL or owner rights on the domain root.' `
                    "Remove $($e.rights) for $($e.principal) on the domain root after confirming the business owner." `
                    "Run the collector again and confirm $($e.principal) holds no write rights on the domain root." `
                    ([pscustomobject]@{ principal = $e.principal; target = 'Domain root'; rights = $e.rights })
            }
            if ($unexpectedDcsync -eq 0 -and $unclassifiedDcsync -eq 0 -and $otherRoot.Count -eq 0) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-DCSYNC' -Title 'No principal outside the default set and the Entra Connect connector account holds replication or write rights on the domain root' -Evidence ([pscustomobject]@{ target = 'Domain root'; entra_connect_accounts = @($syncAccounts | Where-Object { $_.expected } | ForEach-Object { $_.principal }) }) }
            if ($rootRights.owner -and $rootRights.owner -notmatch $knownAdminPattern) { $ownershipRows += [pscustomobject]@{ target = 'Domain root'; owner = $rootRights.owner } }
        } catch { $aclErrors += "domain root ACL read failed: $($_.Exception.Message)"; $aclObjectsUnread++ }

        # (2) each domain controller computer object (inherited entries count: the DC OU is the usual source)
        $dcAclHits = 0; $dcAclUnread = 0
        foreach ($dcInfo in @(Get-RRDomainControllers)) {
            try {
                $r = Get-RRNonDefaultRights -DistinguishedName $dcInfo.computer_dn -IncludeInherited
                $bad = @($r.entries | Where-Object { $_.rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty \(all\)|msDS-AllowedToActOnBehalfOfOtherIdentity|msDS-KeyCredentialLink|ExtendedRight \(All\)|Reset Password' })
                $aclRowsOut += [pscustomobject]@{ target_label = "DC $($dcInfo.name)"; target_dn = $dcInfo.computer_dn; owner = $r.owner; non_default_entries = @($bad | Select-Object -First 50) }
                foreach ($e in $bad) {
                    $dcAclHits++
                    & $addAclFinding ('ONPREM-ACL-DC-' + (Get-RRSlug $e.principal) + '-' + (Get-RRSlug $dcInfo.name -Scope 'dc')) 'critical' "Control of domain controller object $($dcInfo.name): $($e.principal)" `
                        "$($e.principal) holds $($e.rights) on the computer object of domain controller $($dcInfo.name). Writing msDS-AllowedToActOnBehalfOfOtherIdentity or msDS-KeyCredentialLink on a DC is a direct path to impersonating any user on that DC." `
                        "$($e.principal): $($e.rights) on $($dcInfo.computer_dn)$(if ($e.inherited) { ' (inherited from a parent container)' })" `
                        'Only the default administrative principals hold write rights on domain controller computer objects.' `
                        "Remove $($e.rights) for $($e.principal) on $($dcInfo.name) (or on the Domain Controllers OU if the entry is inherited)." `
                        "Run the collector again and confirm $($e.principal) holds no write rights on $($dcInfo.name)." `
                        ([pscustomobject]@{ principal = $e.principal; target = "DC $($dcInfo.name)"; rights = $e.rights; inherited = $e.inherited })
                }
                if ($r.owner -and $r.owner -notmatch $knownAdminPattern) { $ownershipRows += [pscustomobject]@{ target = "DC $($dcInfo.name)"; owner = $r.owner } }
            } catch { $aclErrors += "DC object ACL read failed for $($dcInfo.name): $($_.Exception.Message)"; $dcAclUnread++; $aclObjectsUnread++ }
        }
        if ($dcAclHits -eq 0 -and $dcAclUnread -eq 0 -and @(Get-RRDomainControllers).Count -gt 0) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-DC' -Title 'No non-default principal can write to a domain controller computer object' -Evidence ([pscustomobject]@{ domain_controllers = @(Get-RRDomainControllers).Count }) }

        # (3) privileged groups (membership control) and their direct user members (account control)
        $groupHits = 0; $memberHits = 0; $membersChecked = 0; $groupsUnread = @(); $membersUnread = @()
        foreach ($gName in $tier0Groups) {
            $g = $null
            # a group this domain does not hold (a child domain has no Enterprise Admins) is not covered; any other failure is a
            # gap, and so is 'cannot find' for a group every domain holds (it is hidden from this account, not absent)
            try { $g = Get-ADGroup -Identity $gName } catch {
                $groupNotFound = ($_.Exception.Message -match '(?i)cannot find an object with identity' -or $_.Exception.GetType().Name -eq 'ADIdentityNotFoundException')
                if (-not ($groupNotFound -and ((@($script:tier0GroupsMayBeAbsent) + 'DnsAdmins') -contains $gName))) { $aclErrors += "group read failed for ${gName}: $($_.Exception.Message)"; $groupsUnread += $gName; $aclObjectsUnread++ }
                continue
            }
            if ($gName -eq 'Domain Admins') { continue } # reported by the attack-path module (ONPREM-ACL-001)
            try {
                $r = Get-RRNonDefaultRights -DistinguishedName $g.DistinguishedName
                $bad = @($r.entries | Where-Object { $_.rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty \(all\)|member|ExtendedRight \(All\)' })
                $aclRowsOut += [pscustomobject]@{ target_label = $gName; target_dn = $g.DistinguishedName; owner = $r.owner; non_default_entries = @($bad | Select-Object -First 50) }
                foreach ($e in $bad) {
                    $groupHits++
                    & $addAclFinding ('ONPREM-ACL-GROUP-' + (Get-RRSlug $e.principal) + '-' + (Get-RRSlug $gName -Scope 'group')) 'critical' "Membership control of ${gName}: $($e.principal)" `
                        "$($e.principal) holds $($e.rights) on the privileged group $gName and can add itself or anyone else to it." `
                        "$($e.principal): $($e.rights) on $($g.DistinguishedName)" "Only the default administrative principals hold write rights on $gName." `
                        "Remove $($e.rights) for $($e.principal) on $gName; the AdminSDHolder template normally resets this within an hour, so also check AdminSDHolder itself." `
                        "Run the collector again and confirm $($e.principal) holds no write rights on $gName." `
                        ([pscustomobject]@{ principal = $e.principal; target = $gName; rights = $e.rights })
                }
                if ($r.owner -and $r.owner -notmatch $knownAdminPattern) { $ownershipRows += [pscustomobject]@{ target = $gName; owner = $r.owner } }
            } catch { $aclErrors += "group ACL read failed for ${gName}: $($_.Exception.Message)"; $groupsUnread += $gName; $aclObjectsUnread++ }
        }
        $inheritanceOpen = @()
        # The account loop reads at most 100 Tier-0 accounts: the others are named, and no check that speaks for
        # every Tier-0 account (members, inheritance, ownership) is recorded.
        $tier0NotRead = @($tier0Members | Select-Object -Skip 100)
        if ($tier0NotRead.Count -gt 0) {
            $aclErrors += "Tier-0 account permissions not read on $($tier0NotRead.Count) of $($tier0Members.Count) Tier-0 accounts (the review reads the first 100): $($tier0NotRead -join ', ')"
            $aclObjectsUnread += $tier0NotRead.Count
        }
        foreach ($sam in @($tier0Members | Select-Object -First 100)) { Register-RRSlugName $sam -Scope 'tier0-account' }
        foreach ($sam in @($tier0Members | Select-Object -First 100)) {
            try {
                $u = Get-ADUser -Identity $sam
                $r = Get-RRNonDefaultRights -DistinguishedName $u.DistinguishedName
                $membersChecked++ # counted only once its security descriptor was read
                if ($r.inheritance_blocked -eq $false) { $inheritanceOpen += $sam }
                $bad = @($r.entries | Where-Object { $_.rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty|ExtendedRight' })
                foreach ($e in $bad) {
                    $memberHits++
                    $aclRowsOut += [pscustomobject]@{ target_label = "Tier-0 user $sam"; target_dn = $u.DistinguishedName; owner = $r.owner; non_default_entries = @($e) }
                    & $addAclFinding ('ONPREM-ACL-MEMBER-' + (Get-RRSlug $e.principal) + '-' + (Get-RRSlug $sam -Scope 'tier0-account')) 'high' "Control of Tier-0 account ${sam}: $($e.principal)" `
                        "$($e.principal) holds $($e.rights) on the Tier-0 account $sam (reset password, shadow credentials, SPN or logon script writes all lead to that account's privileges)." `
                        "$($e.principal): $($e.rights) on $($u.DistinguishedName)" 'Tier-0 accounts carry only the AdminSDHolder template permissions.' `
                        "Remove $($e.rights) for $($e.principal) on $sam and confirm adminCount/AdminSDHolder protection applies." `
                        "Run the collector again and confirm $($e.principal) holds no rights on $sam." `
                        ([pscustomobject]@{ principal = $e.principal; target = $sam; rights = $e.rights })
                }
                if ($r.owner -and $r.owner -notmatch $knownAdminPattern) { $ownershipRows += [pscustomobject]@{ target = "Tier-0 user $sam"; owner = $r.owner } }
            } catch { $aclErrors += "Tier-0 account ACL read failed for ${sam}: $($_.Exception.Message)"; $membersUnread += $sam; $aclObjectsUnread++ }
        }
        if ($groupHits -eq 0 -and $groupsUnread.Count -eq 0) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-GROUPS' -Title 'No non-default principal can change the membership of a privileged group' -Evidence ([pscustomobject]@{ groups = @($tier0Groups) }) }
        if ($memberHits -eq 0 -and $membersChecked -gt 0 -and $membersUnread.Count -eq 0 -and $aclListUnread.Count -eq 0 -and $tier0NotRead.Count -eq 0) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-MEMBERS' -Title "No non-default principal holds rights on any of the $membersChecked Tier-0 user accounts" -Evidence ([pscustomobject]@{ accounts_checked = $membersChecked }) }
        # AdminSDHolder protection applied: a Tier-0 account whose ACL still inherits from its OU is not protected
        # (SDProp has not run, the account was excluded, or the group is not covered), so OU delegations reach it.
        $aclItems += [pscustomobject]@{ category = 'tier0_inheritance_open'; data = @($inheritanceOpen | Select-Object -First 100 | ForEach-Object { [pscustomobject]@{ sam_account_name = $_ } }) }
        if ($inheritanceOpen.Count -gt 0) {
            & $addAclFinding 'ONPREM-ACL-INHERITANCE-001' 'medium' "$($inheritanceOpen.Count) Tier-0 account(s) still inherit permissions from their OU (AdminSDHolder protection not applied)" `
                'Protected accounts receive the AdminSDHolder template with inheritance blocked every 60 minutes. An account in a Tier-0 group whose ACL still inherits is not being protected: every delegation on its OU (help-desk password resets, group writes) applies to the administrator too.' `
                "Tier-0 accounts with inheritance enabled: $(@($inheritanceOpen | Select-Object -First 10) -join ', ')" 'Every Tier-0 user object has inheritance blocked and carries the AdminSDHolder template permissions.' `
                "1) Confirm SDProp runs on the PDC emulator (event 4780 on member removal; run from the directory service with fixupInheritance when needed).`n2) Check dSHeuristics dwAdminSDExMask has not excluded the group, and that the account is a direct or nested member (not only through primaryGroupID).`n3) Verify (read-only): (Get-Acl 'AD:\<account DN>').AreAccessRulesProtected should be True." `
                'Run the collector again and confirm every Tier-0 account has inheritance blocked.' `
                ([pscustomobject]@{ accounts = @($inheritanceOpen | Select-Object -First 50) })
        } elseif ($membersChecked -gt 0 -and $membersUnread.Count -eq 0 -and $aclListUnread.Count -eq 0 -and $tier0NotRead.Count -eq 0) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-INHERITANCE' -Title "AdminSDHolder protection (inheritance blocked) is applied on all $membersChecked Tier-0 user accounts checked" -Evidence ([pscustomobject]@{ accounts_checked = $membersChecked }) }

        # (4) krbtgt
        try {
            $krbObj = Get-ADUser -Identity 'krbtgt'
            $r = Get-RRNonDefaultRights -DistinguishedName $krbObj.DistinguishedName
            $bad = @($r.entries | Where-Object { $_.rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty|ExtendedRight' })
            $aclRowsOut += [pscustomobject]@{ target_label = 'krbtgt'; target_dn = $krbObj.DistinguishedName; owner = $r.owner; non_default_entries = @($bad) }
            foreach ($e in $bad) {
                & $addAclFinding ('ONPREM-ACL-KRBTGT-' + (Get-RRSlug $e.principal)) 'critical' "Control of the krbtgt account: $($e.principal)" `
                    "$($e.principal) holds $($e.rights) on krbtgt; a password reset or key write on krbtgt is a golden-ticket primitive." `
                    "$($e.principal): $($e.rights) on $($krbObj.DistinguishedName)" 'krbtgt carries only the AdminSDHolder template permissions.' `
                    "Remove $($e.rights) for $($e.principal) on krbtgt and rotate the krbtgt password twice." "Run the collector again and confirm $($e.principal) holds no rights on krbtgt." `
                    ([pscustomobject]@{ principal = $e.principal; target = 'krbtgt'; rights = $e.rights })
            }
            if ($bad.Count -eq 0) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-KRBTGT' -Title 'krbtgt carries only the default permissions' -Evidence ([pscustomobject]@{ target = 'krbtgt' }) }
            if ($r.owner -and $r.owner -notmatch $knownAdminPattern) { $ownershipRows += [pscustomobject]@{ target = 'krbtgt'; owner = $r.owner } }
        } catch { $aclErrors += "krbtgt ACL read failed: $($_.Exception.Message)"; $aclObjectsUnread++ }

        # (5) GPOs linked to the domain root and the Domain Controllers OU (any non-default writer; broad groups on any
        #     GPO are reported by the GroupPolicy module as ONPREM-GPO-PERMS-001 and are skipped here)
        try {
            $linkedGpoDns = @()
            foreach ($somDn in @($domain.DistinguishedName, $domain.DomainControllersContainer)) {
                $som = Get-ADObject -Identity $somDn -Properties gPLink
                foreach ($m in [regex]::Matches([string]$som.gPLink, '\[LDAP://([^;\]]+);(\d+)\]')) { $linkedGpoDns += [pscustomobject]@{ som = $somDn; gpo_dn = $m.Groups[1].Value; enforced = ([int]$m.Groups[2].Value -band 2) -ne 0 } }
            }
            $gpoHits = 0; $gpoUnread = 0
            foreach ($lg in $linkedGpoDns) {
                try {
                    $gpoObj = Get-ADObject -Identity $lg.gpo_dn -Properties displayName
                    $r = Get-RRNonDefaultRights -DistinguishedName $lg.gpo_dn -SkipPattern $broadPrincipalPattern
                    $bad = @($r.entries | Where-Object { $_.rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty' })
                    $label = "GPO '$($gpoObj.displayName)'"
                    $aclRowsOut += [pscustomobject]@{ target_label = $label; target_dn = $lg.gpo_dn; owner = $r.owner; non_default_entries = @($bad | Select-Object -First 50); linked_to = $lg.som; enforced = $lg.enforced }
                    foreach ($e in $bad) {
                        $gpoHits++
                        & $addAclFinding ('ONPREM-ACL-GPO-' + (Get-RRSlug $e.principal) + '-' + (Get-RRSlug $gpoObj.displayName -Scope 'gpo')) 'critical' "Edit rights on Tier-0 Group Policy '$($gpoObj.displayName)': $($e.principal)" `
                            "$($e.principal) holds $($e.rights) on a GPO linked to $(if ($lg.som -eq $domain.DistinguishedName) { 'the domain root' } else { 'the Domain Controllers OU' }); anything written into it runs on every domain controller (or every domain member)." `
                            "$($e.principal): $($e.rights) on $label (linked to $($lg.som))" 'Only Domain Admins, Enterprise Admins, SYSTEM and Group Policy Creator Owners can edit GPOs linked to the domain or the DC OU.' `
                            "Remove edit rights for $($e.principal) on '$($gpoObj.displayName)' (and audit its recent changes)." "Run the collector again and confirm $($e.principal) cannot edit '$($gpoObj.displayName)'." `
                            ([pscustomobject]@{ principal = $e.principal; target = $label; rights = $e.rights; linked_to = $lg.som })
                    }
                    if ($r.owner -and $r.owner -notmatch $knownAdminPattern) { $ownershipRows += [pscustomobject]@{ target = $label; owner = $r.owner } }
                } catch { $aclErrors += "GPO ACL read failed for $($lg.gpo_dn): $($_.Exception.Message)"; $gpoUnread++; $aclObjectsUnread++ }
            }
            if ($gpoHits -eq 0 -and $gpoUnread -eq 0 -and $linkedGpoDns.Count -gt 0) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-GPO' -Title "None of the $($linkedGpoDns.Count) GPOs linked to the domain or the DC OU has a non-default editor" -Evidence ([pscustomobject]@{ gpos = $linkedGpoDns.Count }) }
        } catch { $aclErrors += "linked GPO ACL review failed: $($_.Exception.Message)"; $aclObjectsUnread++ }

        # (6) OU rights for broad principals: create child objects, write gPLink, full/DACL control
        try {
            $ouHits = @()
            # At most 500 OUs are read; one more is asked for so a larger domain is named, not passed
            $ouList = @(Get-ADOrganizationalUnit -Filter * -ResultSetSize 501)
            $ouCapped = ($ouList.Count -gt 500)
            if ($ouCapped) { $aclErrors += 'OU permissions read on the first 500 organizational units only: the domain holds more, so the broad-group check does not speak for every organizational unit' }
            foreach ($ou in @($ouList | Select-Object -First 500)) {
                $acl = Get-Acl -Path ('AD:\' + $ou.DistinguishedName)
                foreach ($ace in $acl.Access) {
                    if ($ace.IsInherited -or (Get-RRSafeName $ace.AccessControlType) -ne 'Allow') { continue }
                    $principal = Resolve-RRPrincipal $ace.IdentityReference
                    if ($principal -notmatch $broadPrincipalPattern) { continue }
                    $tokens = @(([string]$ace.ActiveDirectoryRights) -split ',' | ForEach-Object { $_.Trim() })
                    $objType = ''; try { $objType = ([string]$ace.ObjectType).ToLowerInvariant() } catch { }
                    $what = @()
                    if ($tokens -contains 'GenericAll') { $what += 'GenericAll' }
                    if ($tokens -contains 'WriteDacl') { $what += 'WriteDacl' }
                    if ($tokens -contains 'WriteOwner') { $what += 'WriteOwner' }
                    if ($tokens -contains 'CreateChild' -and ($objType -eq $emptyGuid -or $objType -eq '' -or $objType -eq 'bf967a86-0de6-11d0-a285-00aa003049e2' -or $objType -eq 'bf967aba-0de6-11d0-a285-00aa003049e2' -or $objType -eq 'bf967a9c-0de6-11d0-a285-00aa003049e2' -or $objType -eq $ouClassGuid)) { $what += 'CreateChild' }
                    if (($tokens -contains 'WriteProperty' -or $tokens -contains 'GenericWrite') -and ($objType -eq $emptyGuid -or $objType -eq '' -or $objType -eq $gpoContainerClassGuid)) { $what += 'WriteProperty (gPLink)' }
                    if ($what.Count -gt 0) { $ouHits += [pscustomobject]@{ ou = $ou.DistinguishedName; principal = $principal; rights = ($what -join ', ') } }
                }
            }
            $aclItems += [pscustomobject]@{ category = 'ou_broad_rights'; data = @($ouHits | Select-Object -First 100) }
            $byPrincipalOu = @($ouHits | Group-Object principal)
            foreach ($grp in $byPrincipalOu) { Register-RRSlugName $grp.Name -Scope 'ou' }
            foreach ($grp in $byPrincipalOu) {
                $ous = @($grp.Group | ForEach-Object { $_.ou } | Sort-Object -Unique)
                & $addAclFinding ('ONPREM-ACL-OU-' + (Get-RRSlug $grp.Name -Scope 'ou')) 'high' "$($grp.Name) can create objects or link policies in $($ous.Count) organizational unit(s)" `
                    "A broad group holds create, write or control rights on organizational units; any member can add computers or users there, or link a Group Policy object to everything beneath." `
                    ((@($grp.Group | Select-Object -First 10 | ForEach-Object { "$($_.ou): $($_.rights)" })) -join '; ') 'Broad groups hold at most read rights on organizational units.' `
                    "Remove the listed rights for $($grp.Name) and delegate object creation and GPO linking to named administration groups." "Run the collector again and confirm $($grp.Name) holds no create, write or control rights on any OU." `
                    ([pscustomobject]@{ principal = $grp.Name; organizational_units = @($ous | Select-Object -First 25); rights = @($grp.Group | Select-Object -First 25) })
            }
            if ($ouHits.Count -eq 0 -and -not $ouCapped) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-OU' -Title 'No broad group can create objects or link policies in any organizational unit' -Evidence ([pscustomobject]@{ ous_checked = @($ouList | Select-Object -First 500).Count }) }
        } catch { $aclErrors += "OU ACL review failed: $($_.Exception.Message)" }

        # (7) ownership of Tier-0 objects
        $aclItems += [pscustomobject]@{ category = 'tier0_object_acls'; data = @($aclRowsOut | Select-Object -First 300) }
        $aclItems += [pscustomobject]@{ category = 'tier0_ownership'; data = @($ownershipRows | Select-Object -First 100) }
        if ($ownershipRows.Count -gt 0) {
            & $addAclFinding 'ONPREM-ACL-OWNER-001' 'high' "$($ownershipRows.Count) Tier-0 object(s) are owned by a non-Tier-0 principal" `
                'The owner of an object can always rewrite its permissions, regardless of the DACL; a Tier-0 object owned by a regular account or group is one step from full control.' `
                ((@($ownershipRows | Select-Object -First 10 | ForEach-Object { "$($_.target): owner $($_.owner)" })) -join '; ') 'Tier-0 objects are owned by Domain Admins, Enterprise Admins, Administrators or SYSTEM.' `
                'Change the owner of each listed object to Domain Admins under change control and review why it changed.' 'Run the collector again and confirm every Tier-0 object is owned by a default administrative principal.' `
                ([pscustomobject]@{ objects = @($ownershipRows | Select-Object -First 50) })
        } elseif ($aclObjectsUnread -eq 0) { $aclPositives += Get-RRPositive -Id 'ONPREM-POS-ACL-OWNER' -Title 'Every Tier-0 object is owned by a default administrative principal' -Evidence ([pscustomobject]@{ objects_checked = $aclRowsOut.Count }) }
        $aclFindings = @($script:aclFindingsRef)
        if ($script:aclFindingCount -ge $aclMax) { $aclErrors += "ACL findings capped at $aclMax; review the tier0_object_acls evidence for the full list" }
    } catch {
        $aclErrors += $_.Exception.Message
    }
    $moduleResults['ADAcl'] = Get-RRModuleResult -Items $aclItems -Findings $aclFindings -Errors $aclErrors -Positives $aclPositives
}

# ---- Event log review + audit policy (ADEvents) -------------------------
# Read-only Get-WinEvent over the last $EventWindowDays days on the first ten reachable domain controllers (capped per
# event class; the rest are named as not read, and a read at its cap states the window it covered).
# A finding is raised only when a threshold is met; otherwise the counts go into the module summary so the
# application can show that the logs were reviewed. The audit policy of this host is compared to the baseline when
# the host is a domain controller.
if (Test-RRModule 'ADEvents') {
    $evItems = @()
    $evFindings = @()
    $evPositives = @()
    $evErrors = @()
    $evSummary = [ordered]@{}
    # Every event-log read that failed, by check (the summary key the read feeds) and domain controller.
    # Security events are local to each domain controller, so a check whose read failed on any reviewed domain
    # controller records no 'nothing found' positive: one unread log leaves the answer unknown.
    $evReadFailed = @()
    # The claims match the sample. A reachable domain controller beyond the first ten is not read: it is
    # named in the module errors, in the summary (domain_controllers_not_reviewed) and in every event positive, whose
    # title says how many were read. A read that returned its cap is listed in the summary (reads_capped: check,
    # domain controller, cap, oldest event read); a check whose positive speaks for the whole window (failed logons,
    # privileged group additions) records none after such a read and states the window that was covered.
    $evNotReviewed = @()
    $evReachableCount = 0
    $script:rrEventReadsCapped = @()
    $evCapNote = {
        param([string]$IdKey)
        $capped = @($script:rrEventReadsCapped | Where-Object { $_.ids -eq $IdKey })
        if ($capped.Count -eq 0) { return '' }
        $coveredSince = ($capped | Sort-Object oldest_event -Descending | Select-Object -First 1).oldest_event
        return "the read returned its cap of $($capped[0].cap) events on $(@($capped | ForEach-Object { $_.domain_controller }) -join ', '); it covers events since $($coveredSince.ToString('o')) only, not the whole $($EventWindowDays)-day window"
    }
    # A well-formed XML record can still omit a field used by its assessment.
    # Count-by-ID reads remain usable when the accompanying fields are unavailable.
    $evRequiredFields = @{
        4728 = @('TargetUserName'); 4732 = @('TargetUserName'); 4756 = @('TargetUserName')
        4724 = @('TargetUserName'); 4740 = @('TargetUserName')
        4670 = @('ObjectName'); 5136 = @('ObjectDN')
        4625 = @('IpAddress'); 4769 = @('ServiceName', 'TicketEncryptionType', 'TargetUserName')
        4776 = @('Workstation'); 4648 = @('SubjectUserName', 'TargetUserName'); 4672 = @('SubjectUserName')
    }
    $evCheckByIds = @{ '4728/4732/4756' = 'privileged_group_member_added'; '4724/4740' = 'privileged_account_reset_or_lockout'; '4670/5136' = 'tier0_object_modified_or_permissions_changed'; '4625' = 'failed_logons'; '4769' = 'service_ticket_requests_sampled'; '4776' = 'ntlm_credential_validations_sampled'; '4648' = 'explicit_credential_logons_on_dcs'; '4672' = 'special_privilege_logons_sampled' }
    try {
        $since = [DateTime]::Now.AddDays(-1 * $EventWindowDays)
        $tier0Names = @(Get-RRTier0Users)
        # A Tier-0 group whose members could not be listed is named: resets and lockouts of its accounts are not
        # seen, and a special-privilege logon by an account outside the listed ones is not judged (it may be one of them).
        $evListUnread = @($script:tier0GroupsUnread | Where-Object { $script:tier0GroupsAbsent -notcontains $_ })
        if ($evListUnread.Count -gt 0) { $evErrors += "Tier-0 account list is incomplete: the members of $($evListUnread -join ', ') could not be listed, so resets and lockouts of their accounts are not reported and special-privilege logons are judged against the listed Tier-0 accounts only" }
        $tier0GroupNames = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners', 'Key Admins', 'Enterprise Key Admins')
        $dcList = @(Get-RRDomainControllers | ForEach-Object { $_.hostname })
        $reachable = @(); $unreachable = @()
        foreach ($dc in $dcList) { if ((Test-RRLocalHost $dc) -or (Test-RRPort $dc 135)) { $reachable += $dc } else { $unreachable += $dc } }
        $evReachableCount = $reachable.Count
        $evNotReviewed = @($reachable | Select-Object -Skip 10)
        $reachable = @($reachable | Select-Object -First 10)
        if ($unreachable.Count -gt 0) { $evErrors += "event logs not readable (RPC unreachable): $($unreachable -join ', ')" }
        if ($evNotReviewed.Count -gt 0) { $evErrors += "event logs not read on $($evNotReviewed.Count) of $evReachableCount reachable domain controllers (the review reads the first 10): $($evNotReviewed -join ', ')" }
        $evSummary['window_days'] = $EventWindowDays
        $evSummary['domain_controllers_reviewed'] = @($reachable)
        $evSummary['domain_controllers_unreachable'] = @($unreachable)
        $evSummary['domain_controllers_not_reviewed'] = @($evNotReviewed)

        # Security log, grouped by meaning. Each read is guarded; a log that cannot be read is an error, not silence.
        $classes = @(
            @{ key = 'audit_policy_changed'; ids = @(4719); max = 200; sev = 'medium'; threshold = 1; id = 'ONPREM-EVT-4719'; title = 'System audit policy was changed'; why = 'Audit policy changes outside a change window are how attackers blind detection before acting.'; fix = 'Confirm each change against change records; restore the audit baseline through the Default Domain Controllers Policy.' },
            @{ key = 'sid_history_added'; ids = @(4765, 4766); max = 100; sev = 'high'; threshold = 1; id = 'ONPREM-EVT-SIDHISTORY'; title = 'SID history was added (or attempted) on an account'; why = 'Adding SID history is a persistence technique that grants another identity''s privileges without group membership.'; fix = 'Identify the subject account, verify a migration is in progress; otherwise treat as compromise and remove the sIDHistory value.' },
            @{ key = 'audit_log_cleared'; ids = @(1102); max = 50; sev = 'high'; threshold = 1; id = 'ONPREM-EVT-1102'; title = 'The security audit log was cleared on a domain controller'; why = 'Clearing the security log on a DC destroys evidence; it is almost never a legitimate operation.'; fix = 'Identify who cleared the log (the 1102 subject), preserve forwarded copies, and treat the host as potentially compromised.' },
            @{ key = 'dsrm_password_set'; ids = @(4794); max = 50; sev = 'high'; threshold = 1; id = 'ONPREM-EVT-4794'; title = 'The Directory Services Restore Mode password was set'; why = 'A changed DSRM password is a known persistence method: it allows local logon to a DC with a password the domain does not control.'; fix = 'Confirm the change was performed by the directory team under change control; otherwise reset it and investigate the subject account.' },
            @{ key = 'kerberos_policy_changed'; ids = @(4713); max = 50; sev = 'medium'; threshold = 1; id = 'ONPREM-EVT-4713'; title = 'Kerberos policy was changed'; why = 'Kerberos policy changes (ticket lifetimes, clock skew) can extend forged-ticket validity.'; fix = 'Confirm the change against change records and restore the baseline if unexpected.' },
            @{ key = 'domain_policy_changed'; ids = @(4739); max = 50; sev = 'low'; threshold = 1; id = 'ONPREM-EVT-4739'; title = 'Domain policy was changed (password, lockout or trust settings)'; why = 'A weakened lockout or password policy is a quiet precursor to password spraying.'; fix = 'Compare the current domain policy with the approved baseline and revert unexpected changes.' },
            @{ key = 'system_log_cleared'; ids = @(104); log = 'System'; provider = 'Microsoft-Windows-Eventlog'; max = 50; sev = 'high'; threshold = 1; id = 'ONPREM-EVT-104'; title = 'An event log was cleared on a domain controller'; why = 'Cleared logs on a DC remove evidence of service installs and configuration changes.'; fix = 'Identify the subject, preserve forwarded copies, and investigate the host.' },
            @{ key = 'new_service_installed'; ids = @(7045); log = 'System'; provider = 'Service Control Manager'; max = 200; sev = 'high'; threshold = 1; id = 'ONPREM-EVT-7045'; title = 'A new service was installed on a domain controller'; why = 'New services on a DC are the classic persistence and lateral-movement footprint (remote execution tools install a service).'; fix = 'Review each service name and image path against the change record; remove anything unapproved and investigate how it was installed.' },
            @{ key = 'service_or_task_installed'; ids = @(4697, 4698); max = 200; sev = 'high'; threshold = 1; id = 'ONPREM-EVT-4697-4698'; title = 'A service or scheduled task was created on a domain controller'; why = 'Scheduled tasks and services created on a DC are persistence mechanisms unless they come from an approved deployment.'; fix = 'Confirm each task/service against the change record and remove unapproved ones.' }
        )
        foreach ($cls in $classes) {
            $evCheckByIds[($cls.ids -join '/')] = [string]$cls.key
            $all = @()
            foreach ($dc in $reachable) {
                try {
                    $logName = $(if ($cls.ContainsKey('log')) { $cls.log } else { 'Security' })
                    $prov = $(if ($cls.ContainsKey('provider')) { $cls.provider } else { '' })
                    $all += @(Get-RREvents -ComputerName $dc -LogName $logName -Ids $cls.ids -Start $since -MaxEvents $cls.max -ProviderName $prov -CountById)
                } catch { $evErrors += "$($cls.key) on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = [string]$cls.key; domain_controller = [string]$dc } }
            }
            $evSummary[[string]$cls.key] = $all.Count
            if ($all.Count -ge $cls.threshold) {
                $samples = @($all | Sort-Object time -Descending | Select-Object -First 15 | ForEach-Object {
                    $d = $_.data
                    [pscustomobject]@{ time = $_.time.ToString('o'); domain_controller = $_.computer; event_id = $_.id; subject = (Get-RRSafeName $d['SubjectUserName']); target = (Get-RRSafeName $(if ($d.ContainsKey('TargetUserName')) { $d['TargetUserName'] } elseif ($d.ContainsKey('ServiceName')) { $d['ServiceName'] } elseif ($d.ContainsKey('TaskName')) { $d['TaskName'] } else { '' })); detail = (Get-RRSafeName $(if ($d.ContainsKey('ImagePath')) { $d['ImagePath'] } elseif ($d.ContainsKey('CategoryId')) { $d['CategoryId'] } else { '' })) }
                })
                $evFindings += Get-RRFinding -Id $cls.id -Severity $cls.sev `
                    -Title "$($cls.title) ($($all.Count) event(s) in $EventWindowDays days)" `
                    -Description $cls.why `
                    -Observed "$($all.Count) event(s) with id $($cls.ids -join '/') on $(@($all | ForEach-Object { $_.computer } | Sort-Object -Unique) -join ', '); latest $(($all | Sort-Object time -Descending | Select-Object -First 1).time.ToString('o'))." `
                    -Expected "No $($cls.ids -join '/') events outside approved change windows." `
                    -Remediation $cls.fix -Verify 'Review the listed events; run the collector again after the window and confirm no unexplained events remain.' `
                    -Evidence ([pscustomobject]@{ count = $all.Count; events = @($samples) }) -Controls @('AU.L2-3.3.1', 'AU.L2-3.3.5')
            } elseif ($reachable.Count -gt 0 -and @($evReadFailed | Where-Object { $_.check -eq [string]$cls.key }).Count -eq 0) { $evPositives += Get-RRPositive -Id ('ONPREM-POS-' + $cls.id.Replace('ONPREM-', '')) -Title "No event: $($cls.title.ToLowerInvariant()) ($EventWindowDays days, $($reachable.Count) DC(s))" -Evidence ([pscustomobject]@{ event_ids = @($cls.ids); count = 0 }) }
        }

        # Privileged group changes (4728/4732/4756) filtered to Tier-0 groups
        try {
            $grpEv = @(); foreach ($dc in $reachable) { try { $grpEv += @(Get-RREvents -ComputerName $dc -LogName 'Security' -Ids @(4728, 4732, 4756) -Start $since -MaxEvents 500) } catch { $evErrors += "group membership events on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = 'privileged_group_member_added'; domain_controller = [string]$dc } } }
            $grpCap = [string](& $evCapNote '4728/4732/4756')
            if ($grpCap) { $evErrors += "group membership events: $grpCap" }
            $privAdds = @($grpEv | Where-Object { $tier0GroupNames -contains (Get-RRSafeName $_.data['TargetUserName']) })
            $evSummary['privileged_group_member_added'] = $privAdds.Count
            $evSummary['group_member_added_total'] = $grpEv.Count
            if ($privAdds.Count -gt 0) {
                $evFindings += Get-RRFinding -Id 'ONPREM-EVT-PRIVGROUP-ADD' -Severity 'high' `
                    -Title "$($privAdds.Count) member addition(s) to privileged groups in $EventWindowDays days" `
                    -Description 'Every addition to Domain Admins or an operator group is a Tier-0 grant; unexplained ones are the most common sign of an intrusion in progress.' `
                    -Observed ((@($privAdds | Sort-Object time -Descending | Select-Object -First 10 | ForEach-Object { "$($_.time.ToString('yyyy-MM-dd HH:mm')) $($_.data['SubjectUserName']) added $($_.data['MemberName']) to $($_.data['TargetUserName'])" })) -join '; ') `
                    -Expected 'Privileged group changes happen only through the approved access process and match a ticket.' `
                    -Remediation 'Match each addition to an approved request; remove unapproved members and investigate the subject account.' -Verify 'Run the collector again after the window and confirm every privileged group change is accounted for.' `
                    -Evidence ([pscustomobject]@{ count = $privAdds.Count; events = @($privAdds | Sort-Object time -Descending | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ time = $_.time.ToString('o'); domain_controller = $_.computer; subject = $_.data['SubjectUserName']; member = $_.data['MemberName']; group = $_.data['TargetUserName'] } }) }) -Controls @('AC.L2-3.1.5', 'AU.L2-3.3.1')
            } elseif ($reachable.Count -gt 0 -and -not $grpCap -and @($evReadFailed | Where-Object { $_.check -eq 'privileged_group_member_added' }).Count -eq 0) { $evPositives += Get-RRPositive -Id 'ONPREM-POS-EVT-PRIVGROUP-ADD' -Title "No member was added to a privileged group in $EventWindowDays days" -Evidence ([pscustomobject]@{ count = 0 }) }
        } catch { $evErrors += "privileged group change review failed: $($_.Exception.Message)" }

        # Resets and lockouts of privileged accounts (4724/4740)
        try {
            $acctEv = @(); foreach ($dc in $reachable) { try { $acctEv += @(Get-RREvents -ComputerName $dc -LogName 'Security' -Ids @(4724, 4740) -Start $since -MaxEvents 500) } catch { $evErrors += "privileged account reset and lockout events on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = 'privileged_account_reset_or_lockout'; domain_controller = [string]$dc } } }
            $privAcct = @($acctEv | Where-Object { $tier0Names -contains (Get-RRSafeName $_.data['TargetUserName']) })
            $evSummary['privileged_account_reset_or_lockout'] = $privAcct.Count
            if ($privAcct.Count -gt 0) {
                $evFindings += Get-RRFinding -Id 'ONPREM-EVT-PRIVACCOUNT' -Severity 'medium' `
                    -Title "$($privAcct.Count) password reset(s) or lockout(s) of Tier-0 accounts in $EventWindowDays days" `
                    -Description 'A reset of a privileged account by another account is a takeover primitive; lockouts of Tier-0 accounts indicate password guessing against them.' `
                    -Observed ((@($privAcct | Sort-Object time -Descending | Select-Object -First 10 | ForEach-Object { "$($_.time.ToString('yyyy-MM-dd HH:mm')) $($_.id) $($_.data['TargetUserName']) by $($_.data['SubjectUserName'])" })) -join '; ') `
                    -Expected 'Tier-0 password resets happen only through the approved process; no Tier-0 lockouts.' `
                    -Remediation 'Match each reset to a ticket; for lockouts, find the source (4771/4776 on the PDC) and block it.' -Verify 'Run the collector again after the window and confirm no unexplained Tier-0 resets or lockouts.' `
                    -Evidence ([pscustomobject]@{ count = $privAcct.Count; events = @($privAcct | Sort-Object time -Descending | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ time = $_.time.ToString('o'); event_id = $_.id; target = $_.data['TargetUserName']; subject = $_.data['SubjectUserName'] } }) }) -Controls @('AC.L2-3.1.5', 'AU.L2-3.3.1')
            }
        } catch { $evErrors += "privileged account event review failed: $($_.Exception.Message)" }

        # Permission changes (4670) and directory object modifications (5136) on AdminSDHolder / DC OU
        try {
            $permEv = @(); foreach ($dc in $reachable) { try { $permEv += @(Get-RREvents -ComputerName $dc -LogName 'Security' -Ids @(4670, 5136) -Start $since -MaxEvents 1000) } catch { $evErrors += "Tier-0 object change events on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = 'tier0_object_modified_or_permissions_changed'; domain_controller = [string]$dc } } }
            $tier0Obj = @($permEv | Where-Object { $n = (Get-RRSafeName $(if ($_.data.ContainsKey('ObjectDN')) { $_.data['ObjectDN'] } else { $_.data['ObjectName'] })); $n -match '(?i)CN=AdminSDHolder|OU=Domain Controllers|CN=Domain Admins|CN=Enterprise Admins|CN=Administrators,CN=Builtin' })
            $evSummary['tier0_object_modified_or_permissions_changed'] = $tier0Obj.Count
            $evSummary['object_modified_or_permissions_changed_total'] = $permEv.Count
            if ($tier0Obj.Count -gt 0) {
                $evFindings += Get-RRFinding -Id 'ONPREM-EVT-TIER0-OBJECT' -Severity 'medium' `
                    -Title "$($tier0Obj.Count) modification(s) of Tier-0 objects (AdminSDHolder, DC OU, admin groups) in $EventWindowDays days" `
                    -Description 'Permission or attribute changes on AdminSDHolder or the DC OU are how an attacker makes a delegation permanent; the change propagates to every protected object.' `
                    -Observed ((@($tier0Obj | Sort-Object time -Descending | Select-Object -First 10 | ForEach-Object { "$($_.time.ToString('yyyy-MM-dd HH:mm')) $($_.id) $($_.data['SubjectUserName']) on $(if ($_.data.ContainsKey('ObjectDN')) { $_.data['ObjectDN'] } else { $_.data['ObjectName'] })" })) -join '; ') `
                    -Expected 'No change to AdminSDHolder, the DC OU or the administrative groups outside an approved change.' `
                    -Remediation 'Compare each change to the change record; revert unapproved ACL or attribute changes and investigate the subject.' -Verify 'Run the collector again after the window and confirm every Tier-0 object change is accounted for.' `
                    -Evidence ([pscustomobject]@{ count = $tier0Obj.Count; events = @($tier0Obj | Sort-Object time -Descending | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ time = $_.time.ToString('o'); event_id = $_.id; subject = $_.data['SubjectUserName']; object = $(if ($_.data.ContainsKey('ObjectDN')) { $_.data['ObjectDN'] } else { $_.data['ObjectName'] }) } }) }) -Controls @('AC.L2-3.1.5', 'AU.L2-3.3.1')
            }
        } catch { $evErrors += "Tier-0 object change review failed: $($_.Exception.Message)" }

        # Failed logons (4625): burst by source address (> 100 per hour)
        try {
            $failEv = @(); foreach ($dc in $reachable) { try { $failEv += @(Get-RREvents -ComputerName $dc -LogName 'Security' -Ids @(4625) -Start $since -MaxEvents 2000) } catch { $evErrors += "failed logon events on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = 'failed_logons'; domain_controller = [string]$dc } } }
            $evSummary['failed_logons'] = $failEv.Count
            $failCap = [string](& $evCapNote '4625')
            if ($failCap) { $evErrors += "failed logon events: $failCap" }
            $bursts = @()
            foreach ($g in @($failEv | Group-Object { "$(Get-RRSafeName $_.data['IpAddress'])|$($_.time.ToString('yyyyMMddHH'))" })) {
                if ($g.Count -gt 100) { $parts = $g.Name -split '\|'; $bursts += [pscustomobject]@{ source = $parts[0]; hour = $parts[1]; count = $g.Count; accounts = @($g.Group | ForEach-Object { $_.data['TargetUserName'] } | Sort-Object -Unique | Select-Object -First 10) } }
            }
            if ($bursts.Count -gt 0) {
                $evFindings += Get-RRFinding -Id 'ONPREM-EVT-4625-BURST' -Severity 'medium' `
                    -Title "Failed-logon burst: $($bursts.Count) source/hour pair(s) with more than 100 failures" `
                    -Description 'More than 100 failed logons from one source in an hour is password spraying or brute force against the domain controller.' `
                    -Observed ((@($bursts | Sort-Object count -Descending | Select-Object -First 10 | ForEach-Object { "$($_.source) at $($_.hour): $($_.count) failures ($(@($_.accounts).Count)+ accounts)" })) -join '; ') `
                    -Expected 'No source generates more than 100 failed logons per hour.' `
                    -Remediation 'Identify and contain the source address; confirm lockout policy and smart lockout coverage; review the targeted accounts for compromise.' -Verify 'Run the collector again after the window and confirm no failed-logon bursts.' `
                    -Evidence ([pscustomobject]@{ bursts = @($bursts | Sort-Object count -Descending | Select-Object -First 25) }) -Controls @('AC.L2-3.1.8', 'AU.L2-3.3.1')
            } elseif ($reachable.Count -gt 0 -and -not $failCap -and @($evReadFailed | Where-Object { $_.check -eq 'failed_logons' }).Count -eq 0) { $evPositives += Get-RRPositive -Id 'ONPREM-POS-EVT-4625' -Title "No failed-logon burst (over 100 per source per hour) in $EventWindowDays days" -Evidence ([pscustomobject]@{ failed_logons = $failEv.Count }) }
        } catch { $evErrors += "failed logon review failed: $($_.Exception.Message)" }

        # Kerberos service tickets (4769): RC4 tickets for service accounts and TGS bursts by one requester
        try {
            $tgsEv = @(); foreach ($dc in $reachable) { try { $tgsEv += @(Get-RREvents -ComputerName $dc -LogName 'Security' -Ids @(4769) -Start $since -MaxEvents 3000) } catch { $evErrors += "service ticket events on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = 'service_ticket_requests_sampled'; domain_controller = [string]$dc } } }
            $evSummary['service_ticket_requests_sampled'] = $tgsEv.Count
            $rc4Svc = @($tgsEv | Where-Object { (Get-RRSafeName $_.data['TicketEncryptionType']) -eq '0x17' -and (Get-RRSafeName $_.data['ServiceName']) -notmatch '\$$' -and (Get-RRSafeName $_.data['ServiceName']) -ne 'krbtgt' })
            $evSummary['rc4_service_tickets_for_user_accounts'] = $rc4Svc.Count
            if ($rc4Svc.Count -gt 0) {
                $byReq = @($rc4Svc | Group-Object { Get-RRSafeName $_.data['TargetUserName'] } | Sort-Object Count -Descending)
                $evFindings += Get-RRFinding -Id 'ONPREM-EVT-4769-RC4' -Severity 'medium' `
                    -Title "$($rc4Svc.Count) RC4-encrypted service ticket(s) issued for user service accounts (Kerberoast indicator)" `
                    -Description 'Service tickets requested with RC4 (0x17) for a user account with an SPN are exactly what offline cracking tools ask for; AES-only accounts do not produce them.' `
                    -Observed ((@($byReq | Select-Object -First 10 | ForEach-Object { "$($_.Name): $($_.Count) RC4 ticket(s) for $(@($_.Group | ForEach-Object { $_.data['ServiceName'] } | Sort-Object -Unique | Select-Object -First 5) -join ', ')" })) -join '; ') `
                    -Expected 'Service tickets for user service accounts use AES (0x12/0x11).' `
                    -Remediation 'Set AES-only on the service accounts (see the Kerberos AES finding) and investigate requesters that asked for RC4 tickets to many services.' -Verify 'Run the collector again after the window and confirm no RC4 service tickets for user accounts.' `
                    -Evidence ([pscustomobject]@{ count = $rc4Svc.Count; requesters = @($byReq | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ requester = $_.Name; tickets = $_.Count; services = @($_.Group | ForEach-Object { $_.data['ServiceName'] } | Sort-Object -Unique | Select-Object -First 10) } }); related_finding = 'ONPREM-KERB-AES-001' }) -Controls @('SC.L2-3.13.11', 'AU.L2-3.3.1')
            }
            $tgsBursts = @()
            foreach ($g in @($tgsEv | Group-Object { "$(Get-RRSafeName $_.data['TargetUserName'])|$($_.time.ToString('yyyyMMddHH'))" })) {
                $distinct = @($g.Group | ForEach-Object { Get-RRSafeName $_.data['ServiceName'] } | Sort-Object -Unique)
                if ($distinct.Count -gt 50) { $parts = $g.Name -split '\|'; $tgsBursts += [pscustomobject]@{ requester = $parts[0]; hour = $parts[1]; distinct_services = $distinct.Count; sample = @($distinct | Select-Object -First 10) } }
            }
            if ($tgsBursts.Count -gt 0) {
                $evFindings += Get-RRFinding -Id 'ONPREM-EVT-4769-BURST' -Severity 'high' `
                    -Title "Service-ticket burst: $($tgsBursts.Count) requester/hour pair(s) asked for more than 50 distinct services" `
                    -Description 'One account requesting tickets for dozens of distinct services within an hour is the signature of bulk SPN harvesting for offline cracking.' `
                    -Observed ((@($tgsBursts | Sort-Object distinct_services -Descending | Select-Object -First 10 | ForEach-Object { "$($_.requester) at $($_.hour): $($_.distinct_services) services" })) -join '; ') `
                    -Expected 'No account requests tickets for more than 50 distinct services in an hour.' `
                    -Remediation 'Investigate the requesting account and its host; reset its password if the activity is not an approved scan, and move SPN accounts to gMSAs/AES.' -Verify 'Run the collector again after the window and confirm no service-ticket bursts.' `
                    -Evidence ([pscustomobject]@{ bursts = @($tgsBursts | Sort-Object distinct_services -Descending | Select-Object -First 25) }) -Controls @('AU.L2-3.3.1', 'IA.L2-3.5.7')
            } elseif ($reachable.Count -gt 0 -and $tgsEv.Count -gt 0 -and @($evReadFailed | Where-Object { $_.check -eq 'service_ticket_requests_sampled' }).Count -eq 0) { $evPositives += Get-RRPositive -Id 'ONPREM-POS-EVT-4769-BURST' -Title "No service-ticket burst (over 50 distinct services per account per hour) in the $($tgsEv.Count) sampled requests" -Evidence ([pscustomobject]@{ sampled = $tgsEv.Count }) }
        } catch { $evErrors += "service ticket review failed: $($_.Exception.Message)" }

        # NTLM volume (4776), explicit-credential logons (4648) and special privileges (4672) by non-admin accounts
        try {
            $ntlmEv = @(); foreach ($dc in $reachable) { try { $ntlmEv += @(Get-RREvents -ComputerName $dc -LogName 'Security' -Ids @(4776) -Start $since -MaxEvents 2000) } catch { $evErrors += "NTLM credential validation events on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = 'ntlm_credential_validations_sampled'; domain_controller = [string]$dc } } }
            $evSummary['ntlm_credential_validations_sampled'] = $ntlmEv.Count
            $evSummary['ntlm_top_workstations'] = @($ntlmEv | Group-Object { Get-RRSafeName $_.data['Workstation'] } | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Name)=$($_.Count)" })
            $explicitEv = @(); foreach ($dc in $reachable) { try { $explicitEv += @(Get-RREvents -ComputerName $dc -LogName 'Security' -Ids @(4648) -Start $since -MaxEvents 1000) } catch { $evErrors += "explicit credential logon events on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = 'explicit_credential_logons_on_dcs'; domain_controller = [string]$dc } } }
            $evSummary['explicit_credential_logons_on_dcs'] = $explicitEv.Count
            $explicitNonSys = @($explicitEv | Where-Object { (Get-RRSafeName $_.data['SubjectUserName']) -notmatch '\$$' -and (Get-RRSafeName $_.data['TargetUserName']) -notmatch '\$$' })
            if ($explicitNonSys.Count -gt 200) {
                $evFindings += Get-RRFinding -Id 'ONPREM-EVT-4648' -Severity 'low' `
                    -Title "$($explicitNonSys.Count) explicit-credential logons on domain controllers in $EventWindowDays days" `
                    -Description 'Logons with explicit credentials (runas, scheduled tasks with stored passwords, lateral-movement tools) on domain controllers should be rare; a high volume usually means stored passwords on Tier 0.' `
                    -Observed ((@($explicitNonSys | Group-Object { "$($_.data['SubjectUserName'])->$($_.data['TargetUserName'])" } | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Name): $($_.Count)" })) -join '; ') `
                    -Expected 'Few explicit-credential logons on DCs, all attributable to approved jobs.' `
                    -Remediation 'Review the subject/target pairs; replace stored credentials with gMSAs and remove tooling that runs with alternate credentials on DCs.' -Verify 'Run the collector again after the window and confirm the volume dropped to attributable jobs.' `
                    -Evidence ([pscustomobject]@{ count = $explicitNonSys.Count; pairs = @($explicitNonSys | Group-Object { "$($_.data['SubjectUserName'])->$($_.data['TargetUserName'])" } | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ pair = $_.Name; count = $_.Count } }) }) -Controls @('AU.L2-3.3.1', 'AC.L2-3.1.5')
            }
            $specialEv = @(); foreach ($dc in $reachable) { try { $specialEv += @(Get-RREvents -ComputerName $dc -LogName 'Security' -Ids @(4672) -Start $since -MaxEvents 2000) } catch { $evErrors += "special privilege logon events on ${dc}: $($_.Exception.Message)"; $evReadFailed += [pscustomobject]@{ check = 'special_privilege_logons_sampled'; domain_controller = [string]$dc } } }
            $evSummary['special_privilege_logons_sampled'] = $specialEv.Count
            $nonAdminSpecial = @($specialEv | Where-Object { $s = (Get-RRSafeName $_.data['SubjectUserName']); $s -and $s -notmatch '\$$' -and $s -notmatch '(?i)^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-\d+|UMFD-\d+|ANONYMOUS LOGON)$' -and ($tier0Names -notcontains $s) } | Group-Object { Get-RRSafeName $_.data['SubjectUserName'] } | Sort-Object Count -Descending)
            $evSummary['special_privilege_logons_by_non_tier0'] = @()
            if ($evListUnread.Count -eq 0) { $evSummary['special_privilege_logons_by_non_tier0'] = @($nonAdminSpecial | Select-Object -First 25 | ForEach-Object { "$($_.Name)=$($_.Count)" }) }
            if ($evListUnread.Count -gt 0) {
                # not a finding and not a pass: an account here may be a member of a group that was not listed
                if ($nonAdminSpecial.Count -gt 0) { $evErrors += "special-privilege logons not judged: $($nonAdminSpecial.Count) account(s) outside the listed Tier-0 accounts logged on to domain controllers with special privileges, and the members of $($evListUnread -join ', ') could not be listed: $(@($nonAdminSpecial | Select-Object -First 10 | ForEach-Object { "$($_.Name): $($_.Count) logon(s)" }) -join '; ')" }
            } elseif ($nonAdminSpecial.Count -gt 0) {
                $evFindings += Get-RRFinding -Id 'ONPREM-EVT-4672' -Severity 'medium' `
                    -Title "$($nonAdminSpecial.Count) non-Tier-0 account(s) logged on to domain controllers with special privileges" `
                    -Description 'Special-privilege logons (SeDebug, SeBackup, SeRestore, SeTcb) on a DC are Tier-0 access; accounts outside the privileged groups that have them hold hidden privilege through user rights assignments or nested groups.' `
                    -Observed ((@($nonAdminSpecial | Select-Object -First 10 | ForEach-Object { "$($_.Name): $($_.Count) logon(s)" })) -join '; ') `
                    -Expected 'Only Tier-0 accounts (and system identities) log on to domain controllers with special privileges.' `
                    -Remediation 'Identify how each account obtains the privilege (user rights assignment in the DC GPO, nested group) and remove it.' -Verify 'Run the collector again after the window and confirm only Tier-0 accounts receive special privileges on DCs.' `
                    -Evidence ([pscustomobject]@{ accounts = @($nonAdminSpecial | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ account = $_.Name; logons = $_.Count; privileges = (Get-RRSafeName ($_.Group[0].data['PrivilegeList'])).Substring(0, [Math]::Min(300, (Get-RRSafeName ($_.Group[0].data['PrivilegeList'])).Length)) } }) }) -Controls @('AC.L2-3.1.5', 'AC.L2-3.1.7')
            } elseif ($specialEv.Count -gt 0 -and @($evReadFailed | Where-Object { $_.check -eq 'special_privilege_logons_sampled' }).Count -eq 0) {
                # The positive speaks for its sample: it names how many logons were read and, after a read at its
                # cap (the usual case on a busy domain controller), since when the sample is complete.
                $specialCapped = @($script:rrEventReadsCapped | Where-Object { $_.ids -eq '4672' })
                $specialTitle = "Only Tier-0 and system accounts logged on to domain controllers with special privileges in the $($specialEv.Count) sampled logons"
                $specialEvidence = [ordered]@{ sampled = $specialEv.Count }
                if ($specialCapped.Count -gt 0) {
                    $specialSince = ($specialCapped | Sort-Object oldest_event -Descending | Select-Object -First 1).oldest_event
                    $specialTitle += " (newest $($specialCapped[0].cap) on $(@($specialCapped | ForEach-Object { $_.domain_controller }) -join ', '), since $($specialSince.ToString('o')); not the whole $($EventWindowDays)-day window)"
                    $specialEvidence['capped_on'] = @($specialCapped | ForEach-Object { [string]$_.domain_controller })
                    $specialEvidence['complete_since'] = $specialSince.ToString('o')
                }
                $evPositives += Get-RRPositive -Id 'ONPREM-POS-EVT-4672' -Title $specialTitle -Evidence ([pscustomobject]$specialEvidence)
            }
        } catch { $evErrors += "NTLM / explicit credential / special privilege review failed: $($_.Exception.Message)" }

        # Audit policy of this host (auditpol can only read the local policy)
        try {
            $auditpol = Get-Command auditpol.exe -ErrorAction SilentlyContinue
            $baseline = @(
                @{ category = 'Account Logon'; subcategories = @('Credential Validation', 'Kerberos Authentication Service', 'Kerberos Service Ticket Operations') },
                @{ category = 'Account Management'; subcategories = @('Computer Account Management', 'Security Group Management', 'User Account Management') },
                @{ category = 'DS Access'; subcategories = @('Directory Service Access', 'Directory Service Changes') },
                @{ category = 'Logon/Logoff'; subcategories = @('Logon', 'Logoff', 'Account Lockout', 'Special Logon') },
                @{ category = 'Policy Change'; subcategories = @('Audit Policy Change', 'Authentication Policy Change') },
                @{ category = 'Privilege Use'; subcategories = @('Sensitive Privilege Use') },
                @{ category = 'System'; subcategories = @('Security State Change', 'Security System Extension', 'System Integrity') }
            )
            if ($auditpol -and $script:hostIsDc) {
                $csv = @(& $auditpol.Source /get /category:* /r 2>&1 | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() -ne '' })
                $rows = @($csv | ConvertFrom-Csv)
                $settings = @{}
                foreach ($r in $rows) { if ($r.Subcategory) { $settings[[string]$r.Subcategory] = [string]$r.'Inclusion Setting' } }
                $auditRows = @(); $gaps = @()
                foreach ($b in $baseline) {
                    $missing = @()
                    foreach ($sc in $b.subcategories) {
                        $v = $(if ($settings.ContainsKey($sc)) { $settings[$sc] } else { 'not reported' })
                        $ok = ($v -match '(?i)Success and Failure')
                        if ($sc -eq 'Logoff' -and $v -match '(?i)Success') { $ok = $true }
                        $auditRows += [pscustomobject]@{ category = $b.category; subcategory = $sc; setting = $v; meets_baseline = $ok }
                        if (-not $ok) { $missing += "$sc = $v" }
                    }
                    if ($missing.Count -gt 0) { $gaps += [pscustomobject]@{ category = $b.category; missing = @($missing) } }
                }
                # The complete auditpol listing (every subcategory and its setting), so the application's
                # Coverage -> ATT&CK map can say which Windows events this domain controller can write at all.
                $allSubcategories = [ordered]@{}
                foreach ($k in ($settings.Keys | Sort-Object)) { $allSubcategories[$k] = $settings[$k] }
                $evItems += [pscustomobject]@{ category = 'audit_policy'; data = @([pscustomobject]@{ host = $env:COMPUTERNAME; host_is_domain_controller = $true; assessable = $true; subcategories = @($auditRows); all_subcategories = [pscustomobject]$allSubcategories }) }
                foreach ($gap in $gaps) {
                    $evFindings += Get-RRFinding -Id ('ONPREM-AUDITPOL-' + (Get-RRSlug $gap.category -Scope 'auditpol').ToUpperInvariant()) -Severity 'medium' `
                        -Title "Audit policy gap on $($env:COMPUTERNAME): $($gap.category) ($($gap.missing.Count) subcategory(ies) below baseline)" `
                        -Description "Without $($gap.category) auditing at Success and Failure, the events this assessment and any SIEM rely on (logons, group changes, policy changes, Kerberos activity) are never written." `
                        -Observed ($gap.missing -join '; ') -Expected "$($gap.category): $($gap.missing.Count) subcategory(ies) at Success and Failure." `
                        -Remediation 'Set the advanced audit policy subcategories in the Default Domain Controllers Policy to Success and Failure and enable "force audit policy subcategory settings".' `
                        -Verify "Run the collector on a domain controller again and confirm the $($gap.category) subcategories meet the baseline." `
                        -Evidence ([pscustomobject]@{ category = $gap.category; missing = @($gap.missing) }) -Controls @('AU.L2-3.3.1', 'AU.L2-3.3.2')
                }
                if ($gaps.Count -eq 0) { $evPositives += Get-RRPositive -Id 'ONPREM-POS-AUDITPOL' -Title "Advanced audit policy on $($env:COMPUTERNAME) meets the baseline in all 7 categories" -Evidence ([pscustomobject]@{ subcategories = $auditRows.Count }) }
            } else {
                $auditNote = if ($hostRoleGap) { "Audit policy not assessable. $hostRoleGap" } elseif (-not $script:hostIsDc) { 'audit policy not assessable: the collector is not running on a domain controller (auditpol reads only the local policy)' } else { 'auditpol.exe not available' }
                $evItems += [pscustomobject]@{ category = 'audit_policy'; data = @([pscustomobject]@{ host = $env:COMPUTERNAME; host_is_domain_controller = $script:hostIsDc; assessable = $false; note = $auditNote }) }
                $evErrors += $auditNote
            }
        } catch { $evErrors += "audit policy review failed: $($_.Exception.Message)" }

        # Additive: the failed reads, so the application can show 'not read' beside a count of 0
        $evSummary['reads_failed'] = @($evReadFailed)
        $evItems += [pscustomobject]@{ category = 'event_summary'; data = @([pscustomobject]$evSummary) }
    } catch {
        $evErrors += $_.Exception.Message
    }
    if (-not $evSummary.Contains('reads_failed')) { $evSummary['reads_failed'] = @($evReadFailed) }
    if (-not $evSummary.Contains('domain_controllers_not_reviewed')) { $evSummary['domain_controllers_not_reviewed'] = @($evNotReviewed) }
    $evSummary['reads_capped'] = @($script:rrEventReadsCapped | ForEach-Object { [pscustomobject]@{ check = $(if ($evCheckByIds.ContainsKey([string]$_.ids)) { [string]$evCheckByIds[[string]$_.ids] } else { "events $($_.ids)" }); domain_controller = [string]$_.domain_controller; cap = [int]$_.cap; oldest_event = $_.oldest_event.ToString('o') } })
    if ($evNotReviewed.Count -gt 0) {
        foreach ($evPos in @($evPositives | Where-Object { $_.positive_id -match '^ONPREM-POS-EVT-' })) {
            $evPos.title = "$($evPos.title) ($($evReachableCount - $evNotReviewed.Count) of $evReachableCount reachable domain controllers read)"
            if ($null -ne $evPos.evidence -and $null -eq $evPos.evidence.PSObject.Properties['domain_controllers_not_reviewed']) { $evPos.evidence.PSObject.Properties.Add((New-Object System.Management.Automation.PSNoteProperty -ArgumentList 'domain_controllers_not_reviewed', @($evNotReviewed))) }
        }
    }
    $moduleResults['ADEvents'] = Get-RRModuleResult -Items $evItems -Findings $evFindings -Errors $evErrors -Positives $evPositives -Summary ([pscustomobject]$evSummary)
}

$finishedAt = [DateTime]::UtcNow
$manifest = [ordered]@{
    modules_available = @($allModules)
    modules_requested = @($script:selectedModules)
    modules_collected = @($moduleResults.Keys)
    positives = [int](@($moduleResults.Keys | ForEach-Object { @($moduleResults[[string]$_].positives).Count } | Measure-Object -Sum).Sum)
    parameters = [ordered]@{ mode = $Mode.ToLowerInvariant(); inactive_days = $InactiveDays; event_window_days = $EventWindowDays; domain_controller = $DomainController }
    host_is_domain_controller = $script:hostIsDc
}
$envelope = [ordered]@{
    schema_version = '3'
    collector_version = $collectorVersion
    mode = $Mode.ToLowerInvariant()
    host = $env:COMPUTERNAME
    domain = $domain.DNSRoot
    forest = $forest.Name
    started_at = $startedAt.ToString('o')
    finished_at = $finishedAt.ToString('o')
    read_only = $true
    manifest = $manifest
    modules = $moduleResults
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path (Get-Location) ('rrsecure-scan-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '.json')
}
$absoluteOutput = [IO.Path]::GetFullPath($OutputPath)
$parent = [IO.Path]::GetDirectoryName($absoluteOutput)
if (-not [string]::IsNullOrWhiteSpace($parent)) {
    [void][IO.Directory]::CreateDirectory($parent)
}
$json = $envelope | ConvertTo-Json -Depth 15
[IO.File]::WriteAllText($absoluteOutput, $json, [Text.UTF8Encoding]::new($false))

[pscustomobject]@{
    ok = $true
    output = $absoluteOutput
    bytes = ([IO.FileInfo]$absoluteOutput).Length
    modules = $moduleResults.Count
    findings = [int](@($moduleResults.Keys | ForEach-Object { @($moduleResults[[string]$_].findings).Count } | Measure-Object -Sum).Sum)
    positives = $manifest.positives
    started_at = $startedAt.ToString('o')
    finished_at = $finishedAt.ToString('o')
    upload = 'manual_to_customer_owned_application'
} | ConvertTo-Json -Depth 5
