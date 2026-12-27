# Scenario

Reconstructed a five-stage OAuth consent-phishing kill chain in a live Azure tenant through forensic analysis of two linked app registrations.

`Transparency note:` I wrote most of this myself, using the Entra ID and cyber defenders cloud threat detection module as references. I used AI to edit my draft, challenge my reasoning, explain some of the techniques (persistence/loot sections), and help craft the KQL queries. Although many queries appear to be complex, simply reading a related log event while following the extraction lines in the query makes it easier to follow along with the operations that are taking place. Understanding the logic of the queries and what behavior you're trying to uncover is the most important concept to grasp in the detection sections.

There was no available log telemetry for the attack chain that is referenced in this document. All queries used were run against log data from a different environment to demonstrate detection logic that can be utilized to uncover the techniques performed in the scenario. All queries would need to be tuned to the environment that they are being run against and should be anchored to a time window to prevent significant noise.

| Stage | What happens | Jump to |
|---|---|---|
| [Entry](#entry) | Carl's session is stolen through a fake login portal | [Mitigation](#preventionmitigation) · [Detection](#detection) · [MITRE](#mitre-attck) |
| [Escalate](#escalate) | A long-lived client secret is added to the legacy app | [Mitigation](#preventionmitigation-1) · [Detection](#detection-1) · [MITRE](#mitre-attck-1) |
| [Pivot](#pivot) | A rogue app is registered and made an owner of the legacy app | [Mitigation](#preventionmitigation-2) · [Detection](#detection-2) · [MITRE](#mitre-attck-2) |
| [Persistence](#persistence) | An API scope is exposed on the legacy app | [Mitigation](#preventionmitigation-3) · [Detection](#detection-3) · [MITRE](#mitre-attck-3) |
| [The Loot](#the-loot) | Users are phished into consenting to the rogue app | [Mitigation](#preventionmitigation-4) · [Detection](#detection-4) · [MITRE](#mitre-attck-4) |

 
**Wrap-up:** [Findings](#findings) · [Recommendations](#recommendations) · [Lessons Learned](#lessons-learned)

<details open>
<summary><h1>Investigation</h1></summary>

## `Entry`

Carl, a standard user in the tenant, opened an email that appeared to be from Microsoft informing him that his account needed action. He proceeded to use the link in the email, which navigated him to a legitimate looking logon page where he logged in to his account. It turns out that this page was masquerading as the Microsoft login portal and sitting in between Carl and the real one. When he completed the login, he effectively handed the adversary his session token into the tenant.

### Prevention/Mitigation

1. Phishing-resistant MFA would've stopped this technique in its tracks. Even if the user entered their password in the fake login portal, satisfying MFA would not have taken place, as passkeys are bound to the legitimate site and therefore would not have worked in the spoofed login portal.
2. Conditional access policies can assist in mitigating this technique, as they can block logins that are coming from anonymized addresses, unmanaged devices, strange locations, etc. This is easier said than done and will differ organization to organization, but developing a baseline of normal day-to-day operations and using that to identify potential policies that can harden perimeter defenses can be beneficial. Out of these options, requiring a managed or compliant device is the most effective against this technique, as the adversary's fake login portal cannot prove that it is a compliant device. Location and IP address based policies are weaker, as the adversary can use an address that is close to the user.
3. Routine security awareness training and simulated phishing campaigns can help prevent staff from falling victim to these types of techniques. Simply instructing the end-user to not click on links in an email, and instead navigate to the actual page in a browser, would've prevented the adversary from accessing the tenant this way.

### Detection

Due to the fact that the adversary got in through a legitimate login, there was no brute force/password spray made to gain access to the tenant. Therefore, this may not raise any alarms, as it blends in with typical logon activity. However, hunting for this activity in the Defender XDR portal can uncover the suspicious login, depending upon the variables that are surrounding the login attempt (never before seen location, adversary infrastructure used, time of the login).

It is important to note that a lazy/noisy attacker (anonymized IP, location in a different country, odd user agent) can be detected, but the sophisticated threat actor will very likely go unnoticed. Depending on the size of the organization, the security controls in place, how they manage their assets, what infrastructure the adversary used and where that login appears from, this can be very difficult, if not impossible to uncover in the log data unless further actions sound the alarm. Best case scenario would be an alert firing due to an impossible travel detection so that defenders would be able to track the events following the login and remediate the incident swiftly. Otherwise, hunting for events outside of the sign-in logs would be the best bet to identify suspicious user behavior in this specific scenario.

#### Step One: Generate A Baseline For Users

This shows where each user normally logs in from. The most recent day is left out so that the suspicious login does not become part of the baseline.

```kql
// Baseline of successful logins per user, IP address and location
SigninLogs
| where TimeGenerated between (ago(14d) .. ago(1d))
| where ResultType == "0"
| extend DeviceName = tostring(DeviceDetail.displayName)
| summarize Total_Logins = count() by UserPrincipalName, IPAddress, Location, DeviceName, RiskState
| sort by UserPrincipalName asc, Total_Logins desc
```

#### Step Two: Investigate Anomalies

Now look at the most recent day and compare it to the baseline. If the majority of accounts are all signing in from a specific location and then all of a sudden there is a login from another country, that is a signal. Location is only one signal though, as an adversary can use an address in the same region as the user to blend in. An unknown device (`DeviceName`), a network (`AutonomousSystemNumber`), or `UserAgent` that the user has never logged in with is also worth a closer look. A blank `DeviceName` means that the device is not registered with Entra, which is what a login through the adversary's fake portal would look like.

```kql
// Successful logins from the last day to compare against the baseline
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "0"
| extend DeviceName = tostring(DeviceDetail.displayName)
| summarize Total_Logins = count() by UserPrincipalName, IPAddress, Location, DeviceName, RiskState
| sort by UserPrincipalName asc, Total_Logins desc
```

![](Attachments/Pasted%20image%2020261222090706.png)

Any anomaly being uncovered is a starting point, not a verdict. Further corroboration would be needed after the discovery. `OfficeActivity` and `AuditLogs` would be good data to pivot on.

### MITRE ATT&CK

| Tactic                            | Technique                                                           | How it applies                                            |
| --------------------------------- | ------------------------------------------------------------------- | --------------------------------------------------------- |
| Initial Access                    | T1566.002 Phishing: Spearphishing Link                              | Email that sent Carl to the fake login portal             |
| Credential Access, Collection     | T1557 Adversary-in-the-Middle                                       | Fake portal relaying the login between Carl and Microsoft |
| Credential Access                 | T1539 Steal Web Session Cookie                                      | Capturing Carl's session token after MFA                  |
| Defense Evasion, Lateral Movement | T1550.004 Use Alternate Authentication Material: Web Session Cookie | Replaying the session to get in without a password or MFA |
| Initial Access, Persistence       | T1078.004 Valid Accounts: Cloud Accounts                            | Operating in the tenant as Carl                           |

## `Escalate`

The adversary has gained access into the tenant, and the common next steps are enumerating the environment that they are in and identifying what permissions their current account holds to see what assets they can touch. Carl's account didn't explicitly have privileged permissions. However, due to an oversight in access control, the account had owner rights over a legacy application, `Mad-Hat-Legacy-Sync-Service`. Upon discovering this, the adversary created a client secret on it with a several decades long expiration date. The Entra admin center caps client secrets at 24 months, so a secret like this has to be created outside of the portal, such as through Microsoft Graph or PowerShell.

With that client secret, the adversary can sign in as the legacy application itself and use whatever permissions it holds. Even if Carl's credentials are rotated and his sessions are revoked, the adversary now has a backdoor into the tenant that lasts until the client secret is removed or expires. An important discovery is that this application carries the `Directory.Read.All` and `User.Read.All` application permissions. Carl could already read much of the directory as a standard user, but the application can do it without a user, without MFA, and long after Carl's access is revoked. This allows for a map of the tenant identifying who the admins are and which applications to go to next. This effectively provides the adversary a list of high-value targets that they can attempt to break into or perform a targeted phishing campaign on in the future.


![](Attachments/Pasted%20image%2020261221224637.png)


![](Attachments/Pasted%20image%2020261221224656.png)


### Prevention/Mitigation

1. Utilizing the principle of least privilege and routine audits of application ownership and permissions would've limited the adversary's scope. Without owner rights over the legacy application, they would've been left with a fragile foothold based off of a stolen session token on a standard user account. Instead, there is now persistent access into the tenant until the client secret is revoked.
2. App management policies in Entra can block new client secrets or enforce a maximum lifetime on them. This would've stopped a secret with a several decades long expiration date from being created.

### Detection

Adding a client secret is recorded in the Entra audit logs. Most organizations are not adding secrets or registering applications in significant numbers every day, and when they are, there should be some type of change ticket to go along with it. If there is no ticket and the owner of the application can't explain the secret, it needs to be investigated. Also, identifying a standard user, such as Carl from accounting, adding a secret to an application should raise a red flag. It would still need further corroboration, but it provides the analyst a signal to follow.

```kql
// Client secrets or certificates changed on an application
AuditLogs
| where TimeGenerated between (datetime(2026-10-26) .. now())
| where OperationName has "Certificates and secrets management"
// Cut everything below this line to view all the fields for this type of event. Add | take 10 to get an overview of the nested fields that were extracted.
| mv-apply Prop = TargetResources[0].modifiedProperties on (
    where Prop.displayName == "KeyDescription"
    | extend OldKeys = todynamic(tostring(Prop.oldValue)),
             NewKeys = todynamic(tostring(Prop.newValue))
  )
| project TimeGenerated,
          OperationName,
          Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
          ActorIP = tostring(InitiatedBy.user.ipAddress),
          ActorName = tostring(InitiatedBy.user.displayName),
          UserAgent = extract(@'"User-Agent","value":"([^"]+)"', 1, tostring(AdditionalDetails)),
          Application = tostring(TargetResources[0].displayName),
          ClientAppId = extract(@'"AppId","value":"([^"]+)"', 1, tostring(AdditionalDetails)),
          KeysAdded = set_difference(NewKeys, OldKeys),
          KeysRemoved = set_difference(OldKeys, NewKeys),
          Result
| sort by TimeGenerated desc
```

![](Attachments/Pasted%20image%2020261222112148.png)

`ClientAppId` is the application that was used to make the change, not the application that was changed. This is useful as a secret added through Microsoft Graph PowerShell will stand out from one added through the Entra admin center, which is exactly what a secret with a several decades long expiration date would require.

### MITRE ATT&CK

|Tactic|Technique|How it applies|
|---|---|---|
|Discovery|T1087.004 Account Discovery: Cloud Account|Enumerating users and the admins in the tenant|
|Discovery|T1069.003 Permission Groups Discovery: Cloud Groups|Identifying what Carl's account could touch|
|Persistence, Privilege Escalation|T1098.001 Account Manipulation: Additional Cloud Credentials|Adding the client secret to `Mad-Hat-Legacy-Sync-Service`|

## `Pivot`

A single client secret on an application is still fragile access, as removing/rotating the secret will end the adversary's foothold (after resetting the user's password and revoking their sessions). Therefore, they created a new app registration, `Mad-Hat-Labs-App`, and added its service principal to the owners list of the `Mad-Hat-Legacy-Sync-Service` app. The adversary now has a second identity in the tenant that is tied to the legacy app. As long as they hold a credential for the rogue app, that identity survives even if the client secret for the legacy app is revoked.

It is important to note how this works. By default in Entra, standard user accounts are able to register new applications and automatically become owners of them. Being an owner of the legacy application also allowed the adversary to add other owners to it, including the service principal of the newly created application. This does not mean that the rogue app inherits the legacy app's permissions. Ownership is about control over the application object, not the permissions that the application holds.

### Prevention/Mitigation

1. Block the default behavior of Entra that allows all standard users to register new applications by setting `Users can register applications` to `No`. There is really not a good reason for this to be on by default, and it allows for an adversary to strengthen their foothold in a tenant. Staff who do need to register applications can be given the Application Developer role instead.
2. Routinely review the owners of each application. A service principal that shows up as an owner of another application should have a documented reason for being there.

### Detection

When identifying new applications being added and owners being assigned to them, it is important to ask whether or not that user should be adding applications/owners in the first place. For example, a developer adding an application/owner may be normal, whereas Carl from accounting may warrant an immediate investigation. This is going to be highly dependent upon the organization and what is considered strange behavior versus benign in the environment. If an event appears suspicious, then anchoring on the time of the event and filtering for that user's activities may quickly indicate normal everyday user behavior or anomalous events that require further action.

Both of these actions are recorded in the audit logs. A standard user registering an application and then adding a new owner to an existing one shortly after is the pattern to look for. The same question applies here: where is the change ticket? Expand the `TargetResources` field to see which application and owner were involved.

```kql
// New app registrations and new application owners
AuditLogs
| where TimeGenerated between (datetime(2026-10-26) .. datetime(2026-11-14))
| where OperationName in ("Add application", "Add owner to application")
// Cut everything below this line to view all the fields for this type of event. Add | take 10 to get an overview of the nested fields that were extracted.
| mv-apply Prop = TargetResources[0].modifiedProperties on (
    summarize Props = make_bag(bag_pack(tostring(Prop.displayName), trim(@'[\[\]"]+', tostring(Prop.newValue))))
  )
| project TimeGenerated,
          OperationName,
          Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
          ActorIP = tostring(InitiatedBy.user.ipAddress),
          App = coalesce(tostring(Props["DisplayName"]), tostring(Props["Application.DisplayName"])),
          AppId = coalesce(tostring(Props["AppId"]), tostring(Props["Application.AppId"])),
          NewOwner = iff(OperationName == "Add owner to application", coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName)), ""),
          SignInAudience = tostring(Props["SignInAudience"]),
          Result,
          CorrelationId
| sort by TimeGenerated desc
```


![](Attachments/Pasted%20image%2020261222112054.png)

### MITRE ATT&CK

|Tactic|Technique|How it applies|
|---|---|---|
|Persistence, Privilege Escalation|T1098 Account Manipulation|Adding the `Mad-Hat-Labs-App` service principal as an owner of the legacy app|

MITRE does not have a technique specifically for registering a new application, so the owner addition is the closest mapping for this stage.

## `Persistence`

The adversary now has a backup identity in the tenant if Carl's session and the legacy application's client secret are revoked. However, the rogue app has minimal privileges in the environment, so if the client secret is revoked then the adversary becomes very limited in what they are able to do.

It is important to note that unlike a user, a service principal signing in as itself is not able to add a new client secret to the legacy application just by simply having owner rights. It must also hold a Microsoft Graph application permission such as `Application.ReadWrite.OwnedBy`, which requires admin consent. The rogue app does not have this, which is one of the reasons why another persistence mechanism was needed.

Therefore, a new scope, `Legacy.Sync`, was created via the `Expose an API` blade on the `Mad-Hat-Legacy-Sync-Service` app. The `Expose an API` configuration tells Entra ID that your application can act as a secured backend resource that other applications can call. Since the legacy application has permissions that the rogue app does not, it is the resource worth reaching. The scope does not hand those permissions over to the rogue app, but it does allow the rogue app to ask users for access to the legacy app on their behalf. This allows the adversary to launch a separate phishing campaign using their rogue app and the exposed API.

If Carl's sessions are revoked, his password is reset, and the client secret is removed from the legacy app, the rogue app is still an owner of the legacy app. Although, it can't log in as the legacy app or create a new secret, the exposed scope is not affected. As long as the scope and the rogue app are still there and users are able to consent, the adversary maintains a foothold.

The legacy application also has an app role, `Legacy.Sync.AllTenants`, that is enabled and can be assigned to users, groups, and applications. This is arguably more concerning than the exposed scope. The scope still relies on a user consenting, whereas an app role that is assigned to an application allows that application to call the legacy API as itself. If `Mad-Hat-Labs-App` was assigned this role, the adversary wouldn't need to phish anyone at all. They could simply sign in as the rogue app and call the legacy backend directly. The name of the role suggests that it reaches beyond this tenant, but the name alone does not prove anything, as the role is only able to do what the backend code allows it to do. From the configuration alone, it is not clear whether the adversary created this role, if it was already there, or if it has been assigned to anything.

![](Attachments/Pasted%20image%2020261221224814.png)

![](Attachments/Pasted%20image%2020261222093603.png)

### Prevention/Mitigation

1. Remove everything that the adversary added, not just the client secret. This includes the rogue service principal on the owners list, the exposed scope, and the rogue app registration itself. Leaving any one of these behind leaves part of the foothold in place.
2. Treat `Application.ReadWrite.OwnedBy` and `Application.ReadWrite.All` as privileged permissions and review any application that holds them. If the rogue app had been granted either one, it would have been able to create its own client secrets on the legacy app.
3. Review who and what is assigned the `Legacy.Sync.AllTenants` app role, and remove any assignment that does not have a documented reason. An application holding this role does not need a user to consent to anything.

### Detection

Exposing an API is recorded as a general `Update application` event, so narrowing the search to the application in question keeps the noise down. Expand `TargetResources` and review the modified properties to see what was changed.

```kql
// Configuration changes made to the legacy application
AuditLogs
| where TimeGenerated between (datetime(2026-10-26) .. datetime(2026-11-14))
| where OperationName == "Update application"
| where tostring(TargetResources) has "Mad-Hat-Legacy-Sync-Service"
| project TimeGenerated, OperationName, Actor = tostring(InitiatedBy.user.userPrincipalName), TargetResources, Result
| sort by TimeGenerated desc
```

Creating the `Legacy.Sync.AllTenants` app role shows up in the same `Update application` events. Assigning it to an application is a separate event, and it is the one that matters most here.

```kql
// App roles assigned to applications
AuditLogs
| where TimeGenerated between (datetime(2026-10-26) .. datetime(2026-11-14))
| where OperationName == "Add app role assignment to service principal"
// Cut everything below this line to view all the fields for this type of event. Add | take 10 to get an overview of the nested fields that were extracted.
| mv-apply Prop = TargetResources[0].modifiedProperties on (
    summarize Props = make_bag(bag_pack(tostring(Prop.displayName), trim(@'[\[\]"]+', tostring(Prop.newValue))))
  )
| project TimeGenerated,
          Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
          ActorIP = tostring(InitiatedBy.user.ipAddress),
          App = tostring(Props["ServicePrincipal.DisplayName"]),
          AppId = tostring(Props["ServicePrincipal.AppId"]),
          Permission = tostring(Props["AppRole.Value"]),
          API = tostring(TargetResources[0].displayName),
          Result,
          CorrelationId
| sort by TimeGenerated desc
```

![](Attachments/Pasted%20image%2020261222111947.png)

### MITRE ATT&CK

|Tactic|Technique|How it applies|
|---|---|---|
|Persistence, Privilege Escalation|T1098 Account Manipulation|Adding the `Legacy.Sync` scope to the legacy app so it can be targeted by consent phishing|
|Persistence, Privilege Escalation|T1098.001 Account Manipulation: Additional Cloud Credentials|Not observed. Would apply if the rogue app were granted `Application.ReadWrite.OwnedBy` and added its own secret|

## `The Loot`

Now that the `Expose an API` scope is in place, the adversary can create a phishing URL for harvesting authorization codes that would follow the format:

```
https://login.microsoftonline.com/{tenant-id}/oauth2/v2.0/authorize?
client_id={ROGUE-APP-CLIENT-ID}
&response_type=code
&redirect_uri={ATTACKER-TRAP-URL}
&scope=api://{LEGACY-APP-CLIENT-ID}/Legacy.Sync
```

The `redirect_uri` has to be registered on the rogue app, which is not a problem as the adversary owns it. The adversary has to get the link in front of unsuspecting users, which is typically done through a phishing email. Carl's account is a good starting point for this. By default, a standard user can list every user in the tenant, so even without the legacy application's permissions, the adversary can still gather email addresses for the campaign while they still have the session. If they are also able to send the link from his mailbox, it will also appear to come from a trusted coworker.

Revoking Carl's access does not stop the campaign either. Nothing in the URL depends on his account, so the adversary can simply send it from a different email address to the list that they already gathered. What makes this harder to spot than the phishing email in the Entry section is that the link is not fake. It goes to the legitimate `login.microsoftonline.com` page, so checking the URL before clicking will not raise any suspicion. The only real warning sign is the consent prompt itself, which shows the name of the rogue app and what it is asking for.

When a user consents to `api://{LEGACY-APP-CLIENT-ID}/Legacy.Sync`, the rogue app will get a delegated token that is scoped to that exposed API, acting as that user. This does not give the adversary the legacy app's permissions, but this can lead to a `confused deputy`, which is a legitimate application being tricked into using its own permissions for someone who shouldn't have them. The deputy here is the backend of the legacy app. If the backend only checks that the token is valid, and not which application is calling it, then it will accept the request from the rogue app and run the sync using its own elevated permissions.

What the adversary gets out of this is going to depend on what the backend was built to do. They are only able to call the operations that the API offers and will only see what is sent back to them. If it returns the data that was synced, then they can read that data. If it writes to the directory, then they may be able to make changes. In this case, the legacy application only holds the read-only `Directory.Read.All` and `User.Read.All` permissions, so the worst case is the backend reading directory data for the adversary. It is still important to know the potential ramifications that could've unfolded if the application had more sensitive permissions attached.

#### Question: Why does an adversary even bother when they can just phish users the same way that they did to Carl?

This is OAuth phishing, which sidesteps the controls that are focused on protecting the login itself. The user is most likely already logged in and has already satisfied MFA. When they click accept on the consent prompt, Entra ID sends an authorization code to the redirect URI, and the rogue app's backend swaps the code for the access token. The adversary never needs the user's password or MFA prompt. They just take the token and hand it to the API. This also means that phishing-resistant MFA, which would've stopped the technique used against Carl, does nothing here, as the user is signing in to the real Microsoft login page. Conditional access is still evaluated when the token is requested, but a user on their normal device and network would likely pass.

By consenting to the rogue app, an `OAuth2PermissionGrant` is created in Entra ID. The access token itself is short lived, but the grant stays in place until it is removed, and resetting the user's password does not remove it. A stolen session like Carl's ends when it is revoked, but the grant does not.

### Prevention/Mitigation

1. Restrict user consent and require admin approval for new requests through the admin consent workflow. Be aware that the option to allow consent for apps from verified publishers also covers apps that are registered in your own tenant, for permissions classified as low impact. The rogue app was registered inside of the tenant, so turning user consent off is the stronger choice here.
2. If a user has already consented, remove the permission grant, disable the rogue app, and revoke the user's sessions. A password reset alone does not fix this.
3. The backend of the legacy app should validate which application is calling it, and not only that the token is valid. This would stop the rogue app from using the API even if a user consented.

### Detection

When the legacy app's backend uses its own permissions, that activity is going to show up under the legacy app and not the adversary, so it can easily blend in with normal operations. As a defender, it is much easier to catch what had to take place beforehand: the app registration, the new owner, the exposed scope, and the consent.

The consent is where the adversary starts to get access to other users. Several users consenting to the same newly registered application in a short period of time is a strong sign of a phishing campaign.

```kql
// Users granting consent to applications
AuditLogs
| where TimeGenerated between (datetime(2026-10-26) .. datetime(2026-11-14))
| where OperationName in ("Consent to application", "Add delegated permission grant")
| where Result =~ "success"
// Cut everything below this line to view all the fields for this type of event. Add | take 10 to get an overview of the nested fields that were extracted.
| extend Source = tolower(tostring(InitiatedBy.user.userPrincipalName)),
         SourceIP = tostring(InitiatedBy.user.ipAddress),
         Target = tostring(TargetResources[0].displayName),
         Scope = extract(@"Scope: ([^,\]]+)", 1, tostring(TargetResources))
| summarize First_Seen = min(ActivityDateTime),
            App = take_anyif(Target, OperationName == "Consent to application"),
            API = take_anyif(Target, OperationName == "Add delegated permission grant"),
            Scopes = take_anyif(Scope, OperationName == "Consent to application")
            by CorrelationId, Source, SourceIP
| sort by First_Seen asc
```


![](Attachments/Pasted%20image%2020261221190843.png)

Observing the output can assist with uncovering a user consenting to rogue applications. Adding a `where` clause after the `summarize` block to exclude approved applications can help reduce noise. However, this must be used cautiously, as even if the app is legitimate, the question still needs to be asked whether or not a specific user should be accessing the application in the first place.

### MITRE ATT&CK

|Tactic|Technique|How it applies|
|---|---|---|
|Initial Access|T1566.002 Phishing: Spearphishing Link|Sending the consent URL to users|
|Lateral Movement|T1534 Internal Spearphishing|Sending the link from Carl's mailbox, if it is used|
|Credential Access|T1528 Steal Application Access Token|Users consenting to the rogue app, which hands it a delegated token|
|Defense Evasion, Lateral Movement|T1550.001 Use Alternate Authentication Material: Application Access Token|Using the token to call the legacy app's API|

</details>

<details open>
<summary><h1>Findings and Recommendations</h1></summary>

## Findings

Carl fell prey to a website that was masquerading as the legitimate Microsoft login portal, where he entered his credentials and satisfied MFA. Upon gaining access to the tenant, the adversary discovered that Carl's account had owner rights over an application with elevated permissions. They then proceeded to create persistence mechanisms to allow them to maintain access in the environment, even if the compromised account's sessions are revoked and its password is reset:

- A client secret was added to `Mad-Hat-Legacy-Sync-Service` with an expiration date several decades out.
- A rogue application, `Mad-Hat-Labs-App`, was created and then added as an owner to the legacy application.
- An `Expose an API` scope, `Legacy.Sync`, was created on the legacy application.

The legacy application also has an enabled app role, `Legacy.Sync.AllTenants`, that can be assigned to applications. It could not be determined who created it or whether it is assigned to anything.

Due to the lack of telemetry, there are no indicators that show any further actions that the adversary may have taken. Although it cannot be proven, it should be assumed that the adversary still has an active foothold within the environment and may have pivoted to other accounts/applications with higher privileges. At the very least, they have a map of the tenant identifying who the admins are and can attempt to phish more users in the future.

## Recommendations

My recommendations are based on this specific scenario. In a real-world incident, I would follow the organization's dedicated playbook, which would most certainly require escalating this incident. My reasoning for not containing Carl's account right away is that the adversary may have established a foothold on multiple accounts in the tenant. Revoking Carl's access before determining the blast radius can alert the adversary that the security team has detected them. This can speed up their timeline, where the threat actor starts a large exfiltration of data or deploys ransomware to encrypt data for impact.

As a Tier 1 analyst, this decision isn't to be taken lightly, but my thought would be to get more senior security eyes on the incident so that they can assess the situation and conduct a coordinated containment if necessary. This will be highly dependent upon the organization, as some will want to contain the account immediately upon discovering that it has been compromised. If there are signs of active harm, such as data being exfiltrated, containment should not wait. I would follow the procedures that are in place, but here are my recommendations for next steps:

1. As a starting point, use `AuditLogs`, `AzureActivity`, and `OfficeActivity` to view all actions that the adversary took after gaining access to the tenant, to identify potential exfiltration, lateral movement, and malware that may have been sent to users.
    - Users that received the same phishing email, or users that Carl sent emails to after the initial compromise. Look for attachments and links, and detonate any documents in a sandbox (potential malware/ransomware risk).
    - New inbox rules (`New-InboxRule`, `Set-InboxRule`) and mailbox forwarding, which can send mail to the adversary's mailbox.
    - Files that were downloaded (`FileDownloaded` in `OfficeActivity`).
    - Resources that were accessed, created, or deleted (key vaults, virtual machines, storage accounts).
    - Sign-ins by the legacy application and `Mad-Hat-Labs-App` in `AADServicePrincipalSignInLogs`, which would show whether the client secret has already been used.
2. Reset Carl's password and revoke all active sessions for the account. Remove Carl as an owner of the legacy application.
3. Investigate if any users have already consented to `Mad-Hat-Labs-App`, and document the permission grants before removing anything. If they have, remove the grants and revoke those users' sessions. A password reset alone does not fix this.
4. Remove the client secret added to the legacy application, remove `Mad-Hat-Labs-App` from the legacy application's owners list, delete the `Legacy.Sync` scope, and then delete the rogue application. Check the `Legacy.Sync.AllTenants` app role for any assignments, especially to `Mad-Hat-Labs-App`, and remove them. If the role was created by the adversary, delete it as well.
5. If sign-in logs are available, identify the IP address that the adversary used to sign in to Carl's account and block it. Be on the lookout for an ongoing campaign that is targeting employees.
6. Remove the default permission that allows standard users to register applications. Restrict user consent and require admin approval for new requests through the admin consent workflow.
7. Audit user rights and application ownership, and follow the principle of least privilege to limit the impact of a compromised account. This includes reviewing whether the legacy application actually needs `Directory.Read.All` and `User.Read.All`.
8. Quarterly security awareness training and ongoing simulated phishing campaigns to have a knowledgeable, security aware workforce that can spot the more obvious phishing techniques that may be used.

</details>

<details open>
<summary><h1>Lessons Learned</h1></summary>

The lessons learned by going through the full attack chain were pretty eye opening on how fragile MFA can be depending on the method used. Without phishing-resistant MFA, a threat actor can simply trick a user into entering their password into a spoofed login portal and satisfying MFA through attacker-controlled infrastructure. Now the attacker has access to the tenant and depending on how privileged the account is, the ramifications of this compromise could be disastrous to the organization. Even a standard user with limited privileges that has a forgotten application ownership with elevated permissions can do real damage. Just imagine if the application had write permissions, access to all users' mailboxes, or worse, the ability to assign admin roles. Even with the limited permissions that they had, they would still be able to conduct full tenant reconnaissance and potentially find another misconfiguration, like the one that started this attack, to pivot to more privileged areas within the tenant.

Another aspect of this investigation that surprised me was the fact that standard users are able to create applications by default, thus allowing the adversary to create a secondary persistence mechanism even if their user session was revoked and the application's client secret was removed. The fact that this non-privileged application can then be used as an intermediary between a created API scope on the legacy application and a compromised user to trick the backend of the application into performing unauthorized operations was quite intriguing. All in all, this investigation taught me the importance of validating all actions taken from a compromised account to ensure that any persistence mechanisms created are fully removed, as simply resetting the password and revoking the users sessions is not enough.

Finally, learning about the OAuth permission grant and why it is used will be quite beneficial in future cloud investigations as it introduces a new persistence technique to look out for and something else to think about when containing a compromised account: `What else could the threat actor have done to retain their foothold in the tenant that outlasts session revocation and a password reset?` As someone who is more familiar with persistence techniques used in Windows and Linux environments, it was fascinating learning about how it can be done in an Azure tenant.

</details>
