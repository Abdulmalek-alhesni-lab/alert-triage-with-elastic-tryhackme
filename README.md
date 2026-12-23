
# Alert Triage With Elastic | TryHackMe | Walkthrough

**DATE : 09/02/2026**

---

## SCENERIO

My team is responsible for managing several small businesses’ servers, applications, and network infrastructure. Suspicious activity in your client, SomeCorp’s infrastructure, has triggered multiple alerts. As the on-call SOC analyst, use the provided logs, dashboards, and tools to investigate the activity, determine if it is malicious, and reconstruct the attack sequence.

<img width="1100" height="274" alt="image" src="https://github.com/user-attachments/assets/2d6e2730-878b-4557-8450-8888930358d6" />

me log in to the SOC dashboard provided above and see many alerts to triage.

---

## TASK 3 :

### TRIAGE ALERT 1

<img width="909" height="387" alt="image" src="https://github.com/user-attachments/assets/cc7273df-5000-432d-92fe-6cbfc0b3578c" />

Now that we have set up the Kibana interface, we can begin to investigate the alerts. Let’s take a moment to consider the information we have. The alert above shows the IP address 203.0.113.55 made POST requests to the page proxyLogon.ecp. Even if you don't know how the page can be exploited, your first goal is to visualize all web requests from the IP address.

Let’s build out a table using the information below and answer the first two questions about the requests.

Append your current query to include the IP address and highlight POST requests

```kql
_index:weblogs and client.ip:203.0.113.55 and http.request.method:POST
```

Start building your table by hitting the + next to any field on the left side to add it as a column

- Add client.ip, user.agent, http.request.method, url.path, and http.response.status_code

Highlighting the above fields will help you view the log data in a more structured and legible manner, making it easier to identify indicators. You can use the query and table to answer the first two questions.

<img width="1100" height="558" alt="image" src="https://github.com/user-attachments/assets/cf051f01-34f1-4719-8537-38ec66a037fb" />

Its show see that the requests are automated and related to the ProxyLogon vulnerability. This is already a red flag, but let’s quickly glance at another high-severity alert:

<img width="868" height="358" alt="image" src="https://github.com/user-attachments/assets/8dd51540-d242-43f8-9a74-2bc4f1563486" />

The alert concerns the same client IP address and comes just seven minutes after the first one. We will use the alert details to investigate whether this is indeed a True Positive. Look at the Trigger field; the cmd= parameter is a hallmark of web shell activity, as attackers can append commands directly to it. For example, cmd=id where id is the command being executed. Let's see whether we can confirm a web shell:

Alter your query to search for GET requests and the file name errorEE.aspx

```kql
_index:weblogs and client.ip:203.0.113.55 and http.request.method:GET and errorEE.aspx
```

Sort Old-New to see the requests that came in first at the top

Great, now you are getting somewhere. In the screenshot below, and in your Elastic instance, you can see some of the commands that were run using the web shell in the url.path field of the table. The results indicate a breach! we need to escalate both alerts to your senior as True Positives. Using the query, begin answering the last questions in this task.

<img width="1100" height="591" alt="image" src="https://github.com/user-attachments/assets/51675184-6e28-4e18-a3fd-cbde5481631d" />

its seem attacker doing command injection into web server

### Q1 : How many POST requests did the IP address 203.0.113.55 make to proxyLogon.ecp?

TO calculating number of post request by 203.0.113.55 events

ONly 3 event are exist in log

**ANS : 3**

<img width="1100" height="390" alt="image" src="https://github.com/user-attachments/assets/e5984251-96f0-4aa9-903f-bea1dfc50586" />

### Q2 : Which user.agent paired with the IP address 203.0.113.55 made the POST requests?

We can see user agent in post request in previous screeshot its show useragent is

**ANS : python-requests/2.25.1**

### Q3 : How many logs contain the cmd= query parameter in the url.path field?

TO calculating number of command injection happen in cmd= parameter

I use this KSQ

```kql
_index:weblogs and client.ip : “203.0.113.55” and http.request.method : “GET” and url.path : *cmd=*
```
<img width="1100" height="561" alt="image" src="https://github.com/user-attachments/assets/2c6a09b3-fe1b-44f2-82e2-65ae36df88d5" />

screenshot show there are 20 events exist in log

**ANS: 20**

### Q4 : Which command was run utilizing errorEE.aspx on Jul 20, 2025 @ 04:45:50.000?

<img width="1100" height="559" alt="image" src="https://github.com/user-attachments/assets/2ec76b84-2772-4f35-a317-3663abda70dd" />


Lets filter out using time stamp in KQL to get easily what eact command are run inn specific time stamps

Attacker try to discovery the hostname by using command

**ANS : hostname**

---

## TASK 4 :

<img width="757" height="325" alt="image" src="https://github.com/user-attachments/assets/81787434-3693-4caa-8fad-38de56e1c3fe" />


Lets triage this alert

Your web log investigation raised red flags, but suspicious network traffic is only part of the story. You need to pivot to host-based evidence to determine if the attacker has moved further. The alert shows that the Administrator account accessed the server outside of business hours. Your first step is to confirm the logon. When, how, and from where did it occur? Investigate Windows Security Event ID 4624 (Logon) to gather the context.

Let’s begin by focusing on events that occurred on or after the specified time in the alert. We will focus on Security Event ID 4624 (Logon), our client's hostname, and the Administrator user.

```kql
@timestamp >= "2025-07-20T05:11:22" and winlog.event_id:4624 and host.name:winserv2019.some.corp and winlog.event_data.TargetUserName:Administrator
```

Again, we will add fields as columns to construct a table, allowing relevant information to be easily highlighted.

- winlog.event_id: Windows Event ID
- host.name: Target hostname on which the logon occurred
- winlog.event_data.TargetUserName: User account that logged in
- winlog.logon.type: How the user accessed the system (e.g., remotely via RDP)
- winlog.event_data.IpAddress: The source IP address of the client, a very important field

Based on the event in the screenshot and your Elastic instance, you can confirm that the Administrator logged on at the specified time and from the same IP 203.0.113.55 as in the previous alerts. Expand the log and answer the first question.

<img width="1100" height="561" alt="image" src="https://github.com/user-attachments/assets/dd969f2b-35a4-4dc3-842f-80a5c8e6d05b" />

Alongside Windows Security logs, you also have Sysmon logs available for investigation. These can be correlated to validate the Administrator authentication and to investigate what happened afterward. To begin, take the timestamp from the previous 4624 logon event and adjust your query to look for Sysmon Event ID 1 (Process Creation) and the Administrator username.

```kql
@timestamp >= "2025-07-20T05:11:22" and winlog.event_id:1 and user.name:Administrator
```

These fields have been added to a table in the screenshot below. You can do the same in your VM.

- user.name: User account that launched the process
- process.parent.name: Executable name of the parent process
- process.command_line: The actual process with its full command line

In the screenshot, we can verify the Administrator logon and gain further insight into the process chain. In this case, the Administrator logon initiated a process chain that aligns with Windows session initialization. Try using the above query to answer the second question.

<img width="1100" height="563" alt="image" src="https://github.com/user-attachments/assets/aad529f3-4aea-40e4-80de-31fba494e656" />


Great, so those two queries helped you confirm the logon occurred, but the evidence you have so far is not enough to validate whether this behavior is malicious. Perhaps the Administrator of SomeCorp started work early today. Let’s investigate the next alert to determine what the Administrator account was up to.

<img width="778" height="324" alt="image" src="https://github.com/user-attachments/assets/fe257197-84e3-4cd9-971f-edee417a0456" />


To begin investigating this alert, we can use similar queries that we have already employed. Here is a query to begin your investigation.

```kql
@timestamp >= "2025-07-20T05:13:10.000" and winlog.channel:Security and winlog.task:User Account Management
```

Join at 30% off

In the above query, we are focusing on Windows Security logs and the winlog.task field. This field gives a human-readable context about what type of activity the event represents. Try creating a table with these three fields

- winlog.event_id
- winlog.task
- message

### Q1 : What is the winlog.record_id of the Administrator 4624 logon event?

```kql
@timestamp >= “2025–07–20T05:11:22” and winlog.event_id:4624 and host.name:winserv2019.some.corp and winlog.event_data.TargetUserName:Administrator
```

i used this KQL to filter out kogn activity and i make table like in screenshot

<img width="1100" height="557" alt="image" src="https://github.com/user-attachments/assets/aecaf553-e7f5-4e2d-b603-c4f124fdf1c6" />


**ANS : 17166**

### Q2 : What is the process.pid of the Sysmon 1 event that occurred on Jul 20, 2025 @ 05:11:27.996?

Using time stamp filter the log to see process pid

```kql
event.code: 1 AND @timestamp: “2025–07–20T05:11:27.996"
```

<img width="1100" height="565" alt="image" src="https://github.com/user-attachments/assets/a5641020-cff6-41f1-8bf4-d7f3037c070b" />


Its seem Process.pid is 964

**ANS : 964**

### Q3 : What is the winlog.event_id for the new user account being created?

Event id of new user creation in window is 4720

**ANS : 4720**

### Q4 : What is the name of the new user account?

Now we use event ID 4720 filter what are the backdoor account are created by ccompromised administrator account

<img width="1100" height="564" alt="image" src="https://github.com/user-attachments/assets/a36788fb-bbe1-47d0-9666-cf065cd3dce5" />


Only one user creation exist now we table to seewhat user account are created

<img width="1100" height="562" alt="image" src="https://github.com/user-attachments/assets/6ede64b3-5a3a-4f78-b793-9544a97daa2f" />


Attaker created backdoor accoutn name called “svc_backup” using legitement name to make it trust

**AND : svc_backup**

---

## TASK 5 :

<img width="776" height="324" alt="image" src="https://github.com/user-attachments/assets/8a1fd7e2-65de-4b59-a1bc-9809b6c8d1c4" />


This next alert flags suspicious command-line usage from the same Administrator account. Could the attacker be escalating their actions? Let’s investigate.

Crafting a query to highlight Sysmon events that occurred on or after the stated time and include the parent process cmd.exe will help you clearly see what commands were executed.

```kql
@timestamp >= "2025-07-20T05:13:15" and process.parent.name:cmd.exe and user.name:Administrator
```

Let’s make a simple table to investigate the commands executed by adding process.command_line, process.name,process.CommandLine and process.parent.name as columns.

<img width="1100" height="563" alt="image" src="https://github.com/user-attachments/assets/c4770022-c7a9-489d-bbf2-3e6acbbac522" />


### Q1 : What command does the attacker use to add the new account to the “Remote Desktop Users” group?

we can see attacker add backdoor account to remote desktop users local group

using

**ANS:net localgroup “Remote Desktop Users” svc_backup /add**

### Correlate with Security Event ID 4732

From your previous search, we know the new account was added to three groups. You can now correlate that finding with Windows Security Event ID 4732 (Security Group Management).

Use the next query to expand your search for Sysmon events and Security events, and answer the second question of the task.

```kql
@timestamp >= "2025-07-20T05:13:15" and (winlog.event_id:4732 or process.parent.name:cmd.exe)
```

In the screenshot, a table has been constructed that highlights various fields from each event type, both Sysmon and Security.

<img width="1100" height="561" alt="image" src="https://github.com/user-attachments/assets/a60b5aaa-e632-4663-b3e6-55902ad60ed9" />


### Q2 : What is the winlog.record_id of the 4732 Security event when the attacker adds the user to the Administrator group?

<img width="1100" height="557" alt="image" src="https://github.com/user-attachments/assets/a1e74125-81da-458d-a56c-604e2ce9ba5c" />


we can see record id is 17254

**ANS: 17254**

### PowerShell Usage

We have verified that the Administrator used CMD to create a user and modify security groups. But did the attack end there, or continue from the newly created user? To answer this, you can use the same Sysmon approach, but let's also examine PowerShell logs:

Query

```kql
@timestamp >= "2025-07-20T05:13:15" and event.module:powershell and event.code:4104
```

- Add the field powershell.file.script_block_text as a column to show commands run in plaintext
- Sort by Old-New

The first commands visible in your search results are whoami and whoami /priv. These are classic discovery commands, often used by attackers to learn which account they are running under and what privileges are available.

<img width="1100" height="557" alt="image" src="https://github.com/user-attachments/assets/5fa5a2a3-fd38-4ae3-89ea-0401c895ef7c" />


At this point in our investigation, We’ve built a timeline: ProxyLogon exploitation of the web app, RDP login as Administrator, backdoor user setup via CMD, and now further evidence through PowerShell. This layered approach is a great way to piece together attacker activity!

In our investigation, we might have noticed the compression tool Rar.exe being utilized by the newly created account. No alert was created because this is legitimate software used by our client. Investigate the usage of the executable using Sysmon logs

```kql
process.name: "Rar.exe"
```

### Q3 : What PowerShell command did the attacker run on Jul 20, 2025 @ 05:16:14.628?

<img width="1100" height="61" alt="image" src="https://github.com/user-attachments/assets/9316acbc-793d-4c7d-be68-a04e4c502051" />

**ANS : net group “Domain Admins” /domain**

### Q4 : What is the name of the archive that the attacker creates using the Rar.exe executable?

to see command i use filter by parent process “cmd.exe”

```kql
process.parent.name : “cmd.exe”
```

make table with Process.CommandLine

<img width="1100" height="561" alt="image" src="https://github.com/user-attachments/assets/95674ede-ca3d-4dcb-a848-a6dc2e415333" />

so attacker create archive name called finance_it_archive.rar in collection phase

**ANS : finance_it_archive.rar**

---

THats solve ! we need escalate this incident to senior with proper document other incident response can handle by L2

Thank You !

## Original Source

https://medium.com/@abbasmurshidm/tryhackme-alert-triage-with-elastic-6777141f16eb

## Attribution

A huge credit to  Abbas Murshid for creating the
original documentation featured in this repository!

I have completed this learning path myself and am
sharing these materials here as evidence of my course
completion and to track my personal learning journey.

Thanks for reading.
