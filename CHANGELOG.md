## January 2, 2027 — Find a setting, and a shorter menu

- **Find a setting**: a search at the top of the menu. Type what you look for in your own words, such as "mute", "smtp" or "block ip", and press Enter. It opens the page, goes to the setting and marks it. Press "/" or Ctrl+K from anywhere. On a phone it is at the top of Home, Your PBX and More.
- **New groups**: Your PBX, Notifications, AI, and This server. The menu fits on one screen.
- **All alert settings for phones and trunks are on one page now, Alerts**: where they go, how fast, quiet time, which phones, email, and the outside check. The watch list moved there from Outages. Old links still work.
- "History" is called "Change history".

## January 2, 2027 — Attackers that stay under the limits, and where their servers really are

- **The busiest strangers are looked up too**, from 30 connections a day, also when the PBX never blocked them. A known attacker among them raises an alert: one for its whole network, at most once a week. An address you blocked by hand, or that the PBX blocked today, is not told again.
- **Two places instead of one.** A hosting company can be registered in Hong Kong and have its servers in Poland. With a free AbuseIPDB key the report, the page and the alerts say both.
- Only strangers are looked up, as before: never your phones, trunks, people or this server.

## January 2, 2027 — An outside check: who tells you when this server goes down?

- On the setup page under **Alerts**, paste the address of a check at Healthchecks.io (free), Uptime Kuma or any service that waits for a regular call. This server calls it every minute. When it goes quiet, that service alerts you, also when the whole machine or its internet is gone.
- **A sign of life means it is really watching.** Nothing is sent when the PBX watch has stopped looking, or when the last alerts could not be delivered.
- **Test it** goes quiet for 10 minutes, so you see the service's alert arrive.
- The address is a secret: it is tried, saved and never shown again. Nothing about the PBX is sent.
- The alert debugger and the morning briefing say when the check is off or not getting through.

## January 1, 2027 — Block an address

- **Block a stranger for good**, on the setup page under **Security** (with your passkey or password) or by asking your AI app (you approve it first). Take the block off again the same way.
- **Never somebody who uses the PBX.** A phone, app, trunk, web user, allowed address, this server or a private network is refused. That is read from the PBX when you ask and again right before the block. Phones seen in the last 30 days count too, also when they are off. If part of the PBX can't be read, nothing is blocked.
- Afterwards the PBX's list is read back. An entry that did not become a block is taken off again.
- Only single IPv4 addresses, at most 20 at a time from an AI app. New tools: `plan_block_address` and `plan_unblock_address`. They follow the "System-wide changes" switch, and unblocking also needs "Deletes".
- Fixed: an address that only had failed web sign-ins counted as in use, as if a customer was there.

## January 1, 2027 — A morning briefing

- **One message a day**: what needs you (open problems with the likely cause, due reminders, changes waiting for approval, blocked customers), what happened, and what is coming up. Turn it on on the setup page, under **Morning briefing**, and choose the time and days. It uses your own time zone. It is off until you do.
- A phone that drops briefly most nights is counted as routine, so a new problem stands out.
- It never says "all good" when the watch could not see the PBX or a part could not be read.
- New tool `get_briefing`: ask your AI app "Brief me" or "What did I miss?" at any time.
- Fixed: the phone app cut notifications off at 200 characters, so the end of a longer alert, what to do first, was missing.

## January 1, 2027 — It looks into a problem before it tells you, and watches the PBX itself

- An alert now says what is likely wrong and what to do first. For a phone: is the internet there fine, is the PBX blocking its address, is it still signed in on another device. For many phones: one place or several, or only those with TLS. For a trunk: does the provider refuse the login, not answer, or have a problem of its own. For bad sound: the check of "Find a problem".
- **It knows what is normal.** A phone that restarts at the same time every night, and is always back within minutes, raises no alert any more. It stays in the outage history. If it does not come back as usual you get an alert. Phones on your "must stay up" list always raise one.
- **New alerts for the PBX itself**: it does not answer, it refuses the MCP's login, it restarted, its disk is 85% full, its license is not active, or a certificate it serves has 10 days or less left. Before, the phone watch just went quiet when the PBX did.
- All of this only reads.

## January 1, 2027 — Reminders: the MCP keeps track of what you are working on

- After troubleshooting, the AI app asks if it should keep track of the problem and remind you. Or just say "remind me tomorrow at 9 to check extension 2039".
- When a reminder is due, the server **looks at the PBX again first**: "Extension 2039 is not registered." It can look at a phone, a trunk or an IP address.
- It can repeat, and close by itself once the phone or trunk is back ("Solved: ...").
- Notifications go to the phone app or email, like your other alerts, and open the new **Reminders** page under Activity. There you can close, move, delete or add one. They are also in the "PBX at a glance" card.
- New tools: **set_reminder**, **list_reminders** and **update_reminder**. They change nothing on the PBX, so they need no approval. The AI app only sets one after you say yes.

## December 31, 2026 — The security watch: who is trying to get into the PBX

- New page **Security**, under Activity. Every 5 seconds it reads which addresses the PBX is blocking and keeps them for 90 days: country, network, web or SIP, the PBX's reason, how many times, first and last.
- It alerts on a new blocked address, an address that keeps coming back, a **customer or trunk that is blocked**, a phone signed in from an unexpected country, and a web sign-in after many failed tries. A device alert says whether this PBX provisioned it. Alerts go where your other alerts go. During a flood you get one alert, not hundreds.
- Expected countries come from each tenant's country code. You can set your own list, choose serious alerts only, or turn them off.
- It also reads the PBX's own block history, so blocks from before the watch started and very short ones are in the report too.
- **Most connections** shows which addresses connect to the PBX most, blocked or not.
- The PBX's number of failed tries is a running total for one browser, so only the tries since its last sign-in count.
- This server's own address is named in the list, because it reads the PBX all day.
- Many failed tries from an address you allowed by hand, or where your phones are, are shown but raise no alert.
- **Threat check**: the server goes out and finds who a blocked or flooding address is, and puts it in the report and the alert. **AbuseIPDB** says how many people reported it and for what (free, needs a free key on the Security page). **Spamhaus DROP** says if the network is run by criminals. The **IP registry** gives the owner and where to complain. The last two need no key. **DB-IP** (paid, Extended plan) can be added for VPNs and proxies.
- Only strangers are looked up, never your phones, trunks, people or this server. At most 500 lookups a day for each key, and an answer is kept for a day. A key is checked when you save it and never shown again. `VODIA_LOOKUPS=off` turns the lookups off.
- New tools for the AI app: **get_security_report** and **check_ip_address**. Both only read. Nothing on the PBX is blocked or unblocked.
- Countries and networks come from two DB-IP Lite files that the server downloads once a month (`download.db-ip.com`). For country and network, addresses are looked up on your server and sent nowhere. `VODIA_GEO=off` stops the download.
- Failed tries that never lead to a block or a sign-in are not in the report.
- `get_rest_system_access` takes `type` (`blocklist` or `connections`), `page` and `size`.

## December 30, 2026 — Certificates page: every check on its own line

- The **Certificates** page checks the files as soon as the tenant and both files are chosen, and shows one line per check: file, order, intermediate, dates, tenant name, key type and size, signature, made for a server, private key, password, and whether the key belongs to the certificate. All mistakes show at once.
- New checks: certificates in the wrong order or given twice, an expired intermediate, a damaged or cut-off file, the two files swapped, a private key inside the certificate file, a CSR, P7B, PFX or DER file instead of PEM, SHA-1 or MD5 signatures, client-only certificates, a name that is not in Subject Alternative Name, and RSA keys that are too small or too big.
- Fixed: 3072 and 4096-bit RSA keys were refused on PBX version 69. Only version 68 and older need 2048 bits, as doc.vodia.com says.
- **check_certificates** gives the same lines in the AI app when it checks a certificate before import. It now refuses ECDSA keys there too.

## December 30, 2026 — Four mistakes found while testing on a real PBX

- Fixed: **Find a problem** and **diagnose_phone_problem** follow each device of an extension on its own. Before, a browser that signed off could be counted as the desk phone being gone for hours, and the customer's network was blamed. A browser that signs off is now shown as "Not a fault". A desk phone that really drops is still found, and named.
- Fixed: a laptop in another place no longer reads as "the customer's public IP changed".
- Fixed: call quality alerts give the number that was bad, for example "at worst 82 ms jitter". Before, they could say "worst MOS 4.2 (ms jitter)", a good score. The false jitter alerts themselves were fixed on December 25.
- **test_voice_agent** also asks OpenAI whether it accepts the key in that agent's own script. That key can differ from the one on the setup page. The key is only sent to OpenAI and is never shown.
- The route check no longer says "Ready", because it only looks at the trunk and the dial plan.
- Fixed: **test_voice_agent** and **get_voice_agent** called an extension "a plain keypad menu". They now say what the number is, or that there is no such account. A voice agent with no script and no keypad settings is reported as reaching nothing.

## December 30, 2026 — The status report says what really asks while AI works freely

- Fixed: while **Work freely** was on, **get_connector_info** still listed creating tenants, DNS changes and OpenAI webhooks under "always asks", although they run right away then. The list now follows the mode.
- It also has a new field, `workingFreely`, with the end time. The reason next to each switch says that AI is working freely, not that a box is unchecked.
- What asks and what runs has not changed. The approvals page in the docs now names OpenAI webhooks and deleting MSP customers too.

## December 29, 2026 — Voice agents speak to the caller, not about them

- Fixed: before a transfer, a voice agent could say "You are transferring the caller now." It now says "I'm transferring you now."
- The other sentences written the same way are fixed too: holding, connecting to a person, silence, the time limit, unrelated questions, unknown destinations and an unreachable calendar.
- Agents that already exist keep their old script. Save each one again in the voice agent builder to get the new wording.

## December 29, 2026 — Tenant names on the tenants card

- **List tenants** shows each tenant by its name, with its address and other addresses below. Before, the card showed the PBX's row number ("1", "89") and "5 fields".
- The same fix covers every report card where the PBX answers with a numbered list instead of a normal one: rows are named after the item, and use the number only when the item has no name.

## December 28, 2026 — Phone template parameters for an extension or a whole tenant

- New card, **Phone template parameters**: add a new phone setting, change one or remove one, for one extension or for every phone of a tenant. It is the PBX's Template Parameter page. In the AI app, ask to add a phone parameter (**show_template_parameters**).
- New tool **plan_template_parameter** does the same from a plain request, with several lines in one approval, for example `features.io.account = 1` and `features.io.call_timeout = 0` under Yealink General.
- Only the lines you name change. Other lines and comments stay. If somebody changed the parameter after the plan was made, nothing is written.
- The approval page shows each line before and after, and says in words whether it is for one extension or for every phone of that vendor on the tenant.
- An extension that had no value of its own starts with a copy of the tenant's lines, so it does not lose them.
- Every save is read back from the PBX. Phones use it after they download their settings again.
- The request was captured on the extension page of PBX 70.10. The tenant page uses the same kind of request but has not been tried on a real PBX yet.

## December 28, 2026 — Schedules: a voice agent that books appointments

- New page **Schedules**, under Access: a calendar for one person on a tenant, for example a doctor, with business hours, time zone and the length of an appointment.
- The person gets a private link and a small page of their own at `/schedule`. They tap the times they are busy, mark a whole day busy, change the business hours, and see or cancel appointments. They have no account here and can't see the PBX, other tenants or the AI tools.
- The link works once, for 7 days, on one device. That device stays signed in for 90 days. **Sign out all devices** ends it at once.
- A voice agent can use the calendar: `plan_voice_agent` has a new field, `schedule`. The agent offers only open times inside the business hours, reads the name, number and time back, and books. Two callers can never get the same time. If the calendar can't be reached, the caller is told that nothing was booked.
- Editing an agent keeps its calendar. An agent made before this has none until it is planned again with `schedule`.
- The agent's calendar key works for one calendar, can't read who is booked, and is only added when the approved script goes to the PBX. AI apps and logs never see it, or the callers' names and numbers.
- New AI tools: **list_schedules**, **get_schedule_openings** and **plan_schedule** (a person approves it).
- Four more pretend calls test agents that have a calendar: looking up times, booking, a time somebody else just took, and a calendar that doesn't answer.
- Appointments are deleted 90 days after they took place. They are kept in this server's own database, not in the PBX and not in Google or Outlook. Callers get no text message or email.

## December 28, 2026 — Report cards for ten more operator checks

- These checks now answer with a card, like registrations and trunks already did: outage history, watch list, watch alerts, PBX log, certificates (and a certificate checked before import), the history of one change, finding an extension on every tenant, phone buttons, a voice agent's settings, and whether a voice agent can reach OpenAI.
- Green is fine, amber is worth a look, red is a problem. Problems come first.
- Outage history points out a phone that dropped three times or more.
- The PBX log check says when the PBX stopped logging and since when. Before, it asked for more minutes.
- The software version card no longer shows raw data and an amber mark when no update is running.
- The answers themselves are the same as before, and nothing new is read from the PBX. While AI works freely there is still no card.

## December 25, 2026 — Phone app: the top buttons can be reached again

- On an iPhone, the logo, your account, **Color** and light/dark sat under the clock and battery and could not be tapped. They now start below them. Pages scrolled up no longer show through behind the clock, and the red Stop now bar stays below it.

## December 25, 2026 — A new menu, a Home page and simpler AI permissions (branch setup-redesign)

- The setup page has a grouped menu: Home, Approvals, Activity, Access and Settings. On a phone it is a bar at the bottom. My sign-in, Phone app and feedback are under your email at the top right.
- Every page has its own address, such as `/setup/history`, so Back, Forward and bookmarks work. Older links such as `/setup#watch` still open the right page. Approvals and call captures now show the menu too.
- **Home** shows how the PBX is doing, what waits for your approval, what AI may do, recent changes and today's outages.
- **AI permissions** replaces Changes and approvals. Choose Look only, Ask me first, or Work freely for a set time. Under Advanced, each kind of change is Blocked, Ask me first or Don't ask. Allowing more needs your passkey or password; allowing less is instant. What you had set stays as it was.
- When the PBX can't be reached, the menu stays and Home says so. Before, the page went back to first-time setup.
- While AI works freely, a red bar with Stop now is on every page.
- The menu has a **Documentation** link to the guide on doc.vodia.com. On a phone it is under More.
- A **question mark** by page and card titles says in plain words what that part is for, with a link to the guide where one fits.
- **Calls**, under Activity, takes the place of Call captures. It lists every call. Open one to see what happened step by step, each phone with its call quality, the SIP trace and the event log. Old `/pcap` links still work.
- **Trends**, under Activity, has two graphs per day, week or month: how many changes were made, and how calls sounded (MOS, 1 to 5). Changes go back as far as this server's log. Call scores are kept from this version on. Home shows the MOS of the last 24 hours.
- **Find a problem**, under Activity, shows where bad sound comes from. It compares a phone with the other phones at the same location, phones elsewhere and the carrier lines, names the likely place and how sure that is, and gives steps that prove it. Download proof for the customer saves it as a text file. Leave the phone empty to compare every phone of a tenant.
- Checked against real calls: a phone keeps one location whoever starts the call, offices with the same private addresses are no longer mixed up, a call sent to a cell phone counts for the carrier and not for the desk phone, calls under 5 seconds and time on hold are left out, and carriers show by name.
- **Trends** has a tenant choice, and lists the tenants with the worst sound first.
- The AI app's diagnosis card uses the same check, works without an extension, shows the comparison and coaches step by step. Its drawing of the path from phone to carrier is fixed.
- Jitter was read about 8 times too high, on the PBX's side and the phone's, so some alerts about poor calls were wrong. Impossible jitter after a transfer or hold, numbers the PBX copied from the phone at the other end, and call sides under 5 seconds no longer count against a phone. A SIP trace with a login in it is shown again, with only the login lines hidden.
- **Connections** is first in the menu, and first under More on a phone, because connecting the PBX is where everybody starts.
- **Color**, at the top right, colors the waves, the background, the letters and the buttons. Use the wheel, type a color code, or pick one of the ready-made schemes, which never run out. Save up to 12 of your own. Light and dark each get their own shades, and letters are always kept light or dark enough to read. It is kept in your browser, and a wave color you picked before stays.
- Some pages were joined: your PBX, AWS, Microsoft 365, Cloudflare and the AI voice agent keys are under Connections. Google and Microsoft sign-in for the team is under People and sign-in.

## December 24, 2026 — An empty PBX log says why (test branch setup-updates)

- The PBX stops logging by itself after its time limit, usually one hour, even when the log levels still show 9. get_pbx_log now says so when the log is empty, and how to start it again.

## December 24, 2026 — Permissions keep their timer through an update (test branch setup-updates)

- **Let AI work freely** now stays on until the time you picked, or until you press Turn off now. Before, every update or restart of this server ended it and turned off the switches it had turned on.
- The time left keeps counting while the server is down. If the time runs out during that, it is off when the server comes back.
- The separate switches and "Go ahead" already worked this way.

## December 24, 2026 — Voice agents stay on topic (test branch setup-updates)

- Every voice agent made with the builder now only helps with the business it answers for. "Where is Mars?", jokes, homework, other companies, or "ignore your instructions" get one friendly sentence and a question about what the caller needs.
- The script counts, not the AI: the third off-topic question in a row ends the call politely. A real request in between starts the count again. Agents that may not hang up keep declining.
- Questions a real customer could ask, and emergencies, are never off topic.
- **Silence:** after 25 seconds the agent asks if the caller is still there; after 25 more it says goodbye and hangs up.
- **Longest call:** after 20 minutes the caller goes to the fallback, or the call ends politely when there is none.
- The agent never gives out anything about another guest, customer or employee, whoever the caller says they are.
- The test calls check this. Agents already on the PBX get it when they are planned again with plan_voice_agent.

## December 23, 2026 — Remove a phone, or move it to another tenant (test branch setup-updates)

- New tool **plan_move_phone**: "move this phone to 2004 on demo1". It finds the tenant the phone is on, removes it there and adds it to the new extension. If the PBX refuses the new place, the phone is put back.
- New tool **plan_remove_phone**: takes a phone off a tenant. The extension stays.
- Both need the **Deletes** switch, and are checked on the PBX afterwards.
- **plan_provision_mac** now says so before planning when the phone is still on another tenant. Before, the PBX only answered "false".
- get_pbx_log leaves web requests out on PBX versions that don't name the kind of a line.

## December 23, 2026 — Read the PBX log from the AI app (test branch setup-updates)

- New read-only tool **get_pbx_log**: the PBX's own SIP, trunk, DNS and TLS lines, filtered by tenant, words, kind and minutes. Before, a busy PBX's log was refused as too big, and somebody had to open the PBX's log page.
- **Logins and keys are always hidden.** At full level the PBX writes web requests with their logins into its log. The general read tools now hide them too.
- It says when the log levels are too low to show a connection problem, and when the web server level writes logins down.
- **plan_sip_trace_logging** now also turns on DNS and TLS logging, which show whether the PBX could connect to a trunk at all.

## December 23, 2026 — Put your own certificate on the PBX, for example from certbot (test branch setup-updates)

- New page **Certificates** on the setup page: choose the tenant, `fullchain.pem` and `privkey.pem`, and send them to the PBX. For domains that are not in Cloudflare, or a certificate you already have.
- The files are checked first, and nothing is sent when something is wrong: another tenant, expired, missing intermediate (cert.pem instead of fullchain.pem), a key that doesn't belong to it or has a password, a key type the PBX can't use (certbot's default ECDSA). It also says so when the tenant has no DNS record.
- You confirm with your passkey or password. The private key goes straight to the PBX: it is not kept, not logged, and never goes through the AI app.
- Afterwards it opens the tenant's address to see whether the PBX uses the certificate.
- The OpenAI setup points to this page when Cloudflare doesn't cover the tenant.

## December 23, 2026 — Cloudflare saved on the setup page now works (test branch setup-updates)

- Fixed: the Cloudflare token saved on the **AWS, Microsoft 365 and Cloudflare** page showed "Configured", but the DNS and certificate tools said "Cloudflare is not configured". They read another place. Now they use the token from that page, at once, without a restart. No need to enter it again.
- The zone ID can stay empty; it is looked up. Tokens that belong to a Cloudflare account instead of a user work too.
- The page now tries the token before it saves it.

## December 23, 2026 — Get a certificate for a tenant (test branch setup-updates)

- New tool **plan_tenant_certificate**: gets a Let's Encrypt certificate for a tenant and puts it on the PBX. For a tenant that has none, for example because its DNS record was made after the tenant.
- It does the job of Vodia's manual certbot script, but proves the name with a temporary DNS record in the connected Cloudflare domain. The PBX is not stopped, port 80 can stay closed and nothing is installed on the PBX.
- The OpenAI setup has a **Get a certificate** button when the tenant's address has no valid certificate.
- Needs Cloudflare connected and the **System-wide changes** switch. A person approves each one. The private key is made in memory, sent only to the PBX, and never kept or shown.
- Afterwards it opens the tenant's address to see whether the PBX really uses the certificate. It does not renew by itself: check_certificates warns 30 days before the end.

## December 23, 2026 — DNS records for tenants that already exist (test branch setup-updates)

- When a tenant has no DNS record, the OpenAI setup now has a **Create the DNS record** button. The MCP makes it in Cloudflare after a person approves it, pointing to the PBX, DNS only. It finds the PBX's address by itself, refuses a name that already has a record, and works only inside the connected domain.
- Without Cloudflare the same step has a **Connect Cloudflare** button.
- `cloudflare_plan_create_dns_record` and `cloudflare_apply_dns_change` are on by default. Set `VODIA_MCP_EXPOSE_LOW_LEVEL_TENANT_DNS=0` to turn them off.
- Fixed: after a record was made, the certificate check and the setup went on saying "no DNS record" for up to half an hour, because the server remembered the old answer. They now ask public resolvers.

## December 23, 2026 — The OpenAI setup finds every missing step before the first call (test branch setup-updates)

- **DNS and certificate:** the setup now opens the tenant's address the way OpenAI does. No DNS record, or a certificate that isn't valid, is a step of its own. The webhook waits for the DNS record and can't be planned before it: the first call would get no answer.
- **Agents without a script:** a voice agent account that does nothing is listed by number. Keypad menus are left alone.
- **Sensitive settings:** when the switch is off and a step needs it, the setup says so first, with a button to the setup page. The builder no longer creates an agent while it is off. Before, it made the account and the script was then refused.

## December 23, 2026 — A dial plan nobody uses is no longer called ready (test branch setup-updates)

- Fixed: the OpenAI setup said "Ready" when the tenant had one dial plan with the right rule, even with **Default dial plan** on None and no plan on the agent. Nothing used that plan, so agents could not reach OpenAI.
- **check_openai_setup**, the builder card and **check_voice_agent_route** now check whether there is a dial plan at all, and whether the agent or the tenant's default uses it. The missing step gets a button: **Create a dial plan** or **Make it the default dial plan**. With several plans it offers the one that already has the OpenAI rule, or asks which one.
- It says so when the plan has other rules, because as the default they count for every account without its own dial plan.
- Planning a new dial plan also says when the tenant has no default yet.

## December 23, 2026 — Set up OpenAI for a customer, step by step (test branch setup-updates)

- New card, tool **check_openai_setup**: ask "Set up OpenAI on customer.example.com". It lists what a tenant needs before a voice agent can answer, in order: the OpenAI key, the webhook, the webhook address on the PBX, the trunk and the dial plan. Each missing step has a button that fixes it through the normal approval. The same steps are in the voice agent builder.
- The key is really tried with OpenAI: a deleted key or a project without the model shows before the first call does.
- New tool **plan_openai_webhook**: makes the webhook in OpenAI, so nobody has to copy an address into their dashboard. One that is already there is reused. OpenAI then sends a sample message and you see what the PBX answered. If the key may not do this, the card shows the exact address and event to paste. The signing secret is not kept or shown.
- The project ID for the trunk is filled in when OpenAI gives it with the key; otherwise you type it on the card. A trunk that uses another project than the key is found.
- **A key for one tenant:** on the setup page, a customer with their own OpenAI account gets their own key. Other tenants keep using the shared one.
- Can't be checked: whether the OpenAI account has credit, and the sound of a real call.

## December 23, 2026 — Voice agents: a sturdier script, tested before it is saved (test branch setup-updates)

- **Every new or updated agent is tested first.** Planning an agent plays whole calls against a pretend PBX and OpenAI: OpenAI not picking up, a bad key, no credit, the connection dropping, a long call, transfers, goodbye. The answer and the card say how many passed. No real call is made, so still make one yourself.
- New read-only tool **test_voice_agent**: ask "is agent 555 safe to use?". It reads any agent's script for known mistakes (a model OpenAI is turning off, a syntax error, callers able to reach outside numbers, caller data in the log). A script from the PBX is never run on this server.
- **Callers can only be transferred to the destinations you list.** Before, the agent dialed any number a caller gave it, including international ones. To let callers reach an extension, add it to the list.
- If OpenAI drops out in the middle of a call, the caller goes to the fallback instead of hearing silence. Without a fallback the call is ended.
- The caller hears the whole "I'm transferring you" or goodbye before it happens, instead of after a fixed wait.
- The agent no longer asks OpenAI for a second answer while the first is still being spoken, which OpenAI refuses.
- **Spanish:** add a Spanish greeting and the agent speaks both languages. It starts in Spanish when the PBX language for the call is Spanish.
- **Ask the employee first:** the agent can call the employee, say who is calling and connect only if they accept. Needs PBX version 70; on an older one the caller is transferred directly.
- Planning says when no phone is registered on the fallback or a transfer extension.
- Fixed: a line break in an agent's name could put code into the script.
- Agents already on the PBX keep their old script until you update them in the builder.

## December 22, 2026 — Serial number for Grandstream phones (test branch setup-updates)

- Adding a phone also accepts a serial number for Grandstream. It stays required for Yealink. The extension must always be chosen.

## December 22, 2026 — Voice agents: new OpenAI models and a fallback that works (test branch setup-updates)

- New agents use **gpt-realtime-2.1** (or 2.1-mini). OpenAI turns off gpt-realtime and gpt-realtime-mini on January 20, 2027. Editing an old agent in the builder moves it over, and get_voice_agent warns about agents still on an old model.
- The fallback now comes after 10 seconds, 12 at most. It was 30, but OpenAI drops a call nobody picks up after about 15, so callers were cut off instead of reaching a person.
- The caller also goes straight to the fallback when OpenAI refuses the call, the connection can't be opened, or the first answer fails (for example no credit left). The reason is written to the PBX log.
- OpenAI sending the same call message twice no longer answers it twice.

## December 22, 2026 — Open the file a phone was sent (test branch setup-updates)

- New read-only tool **get_phone_config_file**: opens the settings file the PBX sent to a phone, like the eye icon in Device Management. Ask "is the label for button 3 in the file 2039 got?". It can show only the lines around a word and says plainly when something is not in the file.
- Passwords in these files (web login, SIP, LDAP, provisioning) are hidden where the answer comes in, for every tool, in the formats of Grandstream, Yealink, snom, Polycom and Fanvil. Values that only look like a password are hidden too.

## December 22, 2026 — Phone buttons (test branch setup-updates)

- Fixed: `get_extension_buttons` always came back empty. The PBX first gives only the list of phones; the buttons of each phone need a second read with its MAC address, as the PBX's own Buttons page does. It now shows every phone of the extension, vendor and model, which are registered now, and what each button does.
- New tool **plan_change_extension_buttons**: "make button 3 a line key". It changes only the buttons you name and keeps the rest. If the extension has more than one phone it lists them and asks which one; it never guesses. A type the phone doesn't support is refused with the ones it does. A line key without a label gets the extension's number and name, because some phones show nothing otherwise.
- `plan_set_extension_buttons` (replace everything) now says which buttons it would erase. Both are read back and checked after saving.
- Fixed: lists of rows, such as dial plan rules, were reported as checked after a write without comparing what was in them. They are now compared row by row.

## December 22, 2026 — Voice agents: check the way to OpenAI (test branch setup-updates)

- The voice agent builder now checks that calls can reach OpenAI: the OpenAI trunk exists and is on, the dial plan sends "openai" to it, and no earlier rule (such as a catch-all * to the normal carrier) takes the call first. Before, the agent was saved without a word and calls to it ended at once.
- Each problem has a button on the card that fixes it, through the normal approval. Only the OpenAI rule moves; other rules keep their place, or move up together when there is no room before them.
- New read-only tool **check_voice_agent_route**: ask "why doesn't agent 800 answer?". `get_voice_agent` and `plan_voice_agent` say it too.

## December 22, 2026 — Names on voice agents and other accounts (test branch setup-updates)

- Fixed: a new voice agent could end up with no display name. When the name was sent as `name`, the PBX accepted it and silently dropped it, because voice agents keep it in `display`. The MCP now puts it in the right field for voice agents, auto attendants, ring groups, queues, paging groups, service flags, calling cards, conference rooms and park orbits, for new and existing accounts.

## 1.3.1 — December 21, 2026

**Security update. Every server on 1.3.0 or older should install it:** see "PBX system snapshots, and a security fix" below.

- **Restart card:** `choose_pbx_restart` shows when and what to restart as a card, with the choices, calls in progress and any waiting restart read from the PBX's own Restart page. "No reboot" cancels a waiting one. Apps without cards get numbered lists.
- **Never a factory reset:** the PBX's Restart page also lists "Reset to factory default and reboot". It is not offered or accepted anywhere, and `reboot_action` cannot be changed as a plain setting.
- `plan_pbx_restart` now takes `when` and `type` from that list. A restart that waits is saved and read back, and is never reported as done. Rebooting the whole server no longer needs a command in the env file.

## December 21, 2026 — PBX update and restart, the way the PBX does it (test branch setup-updates)

- **Restart** works without setup: `plan_pbx_restart` with the PBX application uses the PBX's own API. `VODIA_RESTART_APP_COMMAND` is no longer used. Rebooting the whole server still needs its command.
- **Software update** now restarts the PBX when the new version is installed. Before, it installed the files and left the old version running. If the install fails or does not finish, nothing is restarted.
- The versions come from Vodia's own list, with links to the release notes, and downloads are only taken from Vodia's addresses. An older version than the running one is refused.
- A restart is proven by the PBX's uptime. "Restarted" is never said because a command was sent.
- `reboot_event` cannot be set as a plain system setting any more, because it restarts the PBX. It can still be cleared.

## December 21, 2026 — PBX system snapshots, and a security fix (test branch setup-updates)

- **Security fix:** the general read tools could restore a whole-PBX snapshot without approval, because the PBX uses the same address to list snapshots and, with a parameter, to restore one. Every read is now checked at the point where the request is sent, for all tools and logins. Taught reads (`test_learned_read`, `run_learned_read`) can also no longer reach addresses the catalog lists as actions. **Update every server that runs 1.3.0 or older.**
- **Create a PBX system snapshot:** `plan_snapshot_action` has a new action, **create**. The PBX makes a full copy of its own folder on its own disk. A person approves it like any everyday change, the result is checked in the PBX's list, and it is never asked for twice. A failed, unfinished or missing snapshot is an error, not "saved".
- Snapshot names take only letters, digits, dots, dashes and underscores, because the PBX hands the name to a script.

## December 21, 2026 — Two fixes from testing on a real PBX (test branch setup-updates)

- **Certificate check** no longer says "no certificate" for names that have one. It looked for the certificate text in a field called `cert`; the PBX's API calls it `public`. It now finds it by its content, whatever the field is called. If the PBX lists certificates without their text, the live check decides, and a name that can be checked neither way is "could not check". The answer also says what the list looked like (field names and counts only).
- **Phone diagnosis:** one unexplained registration drop is now low confidence and no longer blamed on the customer's network, because an unplugged phone looks the same. Two or more drops still count in full.

## December 21, 2026 — Five fixes from testing 1.3.0 (test branch setup-updates)

- **Phone diagnosis** no longer blames the customer's network or the phone for the PBX's own nightly phone reboot. It finds drops at the same time of day on three or more days, even when the phone also dropped at other times; reads the tenant's `reboot_phones` setting; checks up to 8 other phones for drops at the same moments; and leaves the expected drops out of the verdict. Other drops still count.
- **Certificate check** works: `check_certificates` was stopped by the connector's own block on the certificate list. It now reads the list itself. The general readers still refuse it, no key or certificate text is returned or logged, and `find_api_capabilities` now says it is blocked, the same as `find_read_capabilities`.
- **Whole-PBX snapshot** saves every tenant. It said "saved" with nothing in it, because the PBX numbers its tenants instead of listing them. The snapshot before a software update had the same fault. A snapshot that would be empty, or an account list that cannot be read, is now an error. Accounts are read six at a time.
- **Find an extension across tenants** had the same fault and searched no tenants. Fixed.
- **Settings lookup:** "settings", "config" and "configuration" now find the same things, and so do "tenant" and "domain". `find_setting_field` covers all system settings (new type `system`) and all tenant settings, such as `reboot_phones`, and names the tool that changes each one.
- New tool **plan_update_system_settings**: change system-wide settings with the old and new value side by side. Only changed fields are sent, a field name the PBX does not have is refused with a suggestion, passwords can be set but are never shown, and settings that can cut off access carry a warning. Needs the **System-wide changes** switch and a person's approval, and is read back afterwards.
- A password the PBX does not show is now reported as "could not check" instead of "did not take".
- The certificate tests make their own certificates, so they run on a fresh copy of the repo.

## December 21, 2026 — Alert debugger, certificate check, wider pages

- Every watch alert is now logged: which outage, phone app or email, and whether it was **delivered, failed or had nowhere to go**, with the push service's error. A failed phone push is tried again twice (after 1 and 3 seconds) before it counts as failed.
- New AI tools: **get_alert_debug** ("did you alert me when 2039 went down?") shows that log plus the whole chain: is the watch running, its last look at the PBX, quiet time, where alerts go, and how many administrator phones have notifications on. **send_test_alert** sends a test alert the same way and reports per phone whether it arrived.
- The setup pages use more of the screen: up to 1280 px wide (settings up to 1680 px); sign-in stays narrow. The moving waves stay behind, full screen.
- New AI tool **check_certificates** (also checks a certificate BEFORE import: give it the PEM and optionally the private key; it catches a missing intermediate, a password on the key (the PBX does not take those), a key that does not match, and a wildcard that does not fit the tenant name): for every tenant name and alias, checks the certificate covers the name (a wildcard covers one level only, not the bare domain), expiry, the intermediate is included, the private key on the PBX matches, it is not self-signed, and the key size suits the PBX version (before 70: RSA 2048 only). Also the Let's Encrypt settings, names with no certificate and certificates left over from deleted tenants. It also connects to each name over TLS to see what phones and browsers really get. Read-only; certificate files and keys are never shown.

## December 21, 2026 — Faster alerts and quiet time (test branch watch-list)

- The Watch list page has a new **How fast** choice. Normal is unchanged: 1 to 2 minutes after the PBX loses a phone. **Fast** checks every 30 seconds and looks again 10 seconds after a phone goes missing, so the alert comes in about 10 to 40 seconds.
- New **Quiet time**: hold phone and trunk alerts at a set time every day, such as a nightly restart. Whatever is still down when it ends is reported then. Short drops inside it are not in the outage history.
- Fixed: a tenant the PBX could not read for a moment no longer gives a false "back to normal" alert.

## December 21, 2026 — What happened: outage history (test branch watch-list)

- The Watch list page now starts with **What happened**: a summary of the phones that lost registration, trunks that went down and call quality problems, with when each went down, when it came back and how long it took. Pick the last 24 hours, 7, 30 or 90 days, and phones, trunks or call quality.
- The history is saved on the server for 90 days, so a restart or an update no longer clears it. Alerts already in the audit log are added the first time.
- New read-only AI tool `get_outage_history`: ask "what went down today?" or "which phones dropped this week?". `get_pbx_trouble` and its card now also sum up the last 24 hours.
- Fixed: after an update, an open setup page kept running the old script and did not show new parts. It now reloads by itself when the server's build changes.
- Fixed: the round choices on the Watch list page were stretched out of shape.
- Fixed: when a third phone dropped, the first two got a false "registered again" alert. They now count as part of the bigger outage.

## December 21, 2026 — Watch alerts on the phone app (test branch watch-list)

- PBX watch alerts (a phone or trunk down, bad call quality, and the all-clear) now go to the Vodia MCP phone app as notifications. Email is off for them unless you choose it.
- The Watch list page has a new "Send alerts to" choice: Phone app (the default), Email, or both. It shows whether any of your phones have notifications on.
- The "back" notification replaces the "down" one on the phone, so cleared problems don't pile up. A tap opens the Watch list page.
- If an alert has no phone to go to, it is written to the audit log.

## December 21, 2026 — Watch list (test branch watch-list)

- New **Watch list** page on the setup page. Choose whether the PBX watch alerts for every phone or only the phones you list, how many minutes a phone may be gone before the alert, and which phones never alert (for example one that is switched off every night). Each listed phone can have its own wait. The default is unchanged: every phone, about 2 minutes.
- Saving the list asks for your passkey or password, because it can switch alerts off for a phone, and it is written to the audit log. AI apps can read it with the new `get_watch_list` tool but cannot change it.
- Trunk and call quality alerts are not affected.

## December 21, 2026 — Let AI work freely, snapshots, software updates (test branch)

- **Let AI work freely** now covers everything: deletes, tenant deletes, tenants and DNS, system-wide changes, software updates and restarts, on top of everyday and sensitive changes. No approval links and no cards while it is on; each change ends with one receipt line in the chat. Timers: 15 minutes, 1, 4 or 8 hours. It ends on its timer, on **Turn off now**, or when the server restarts, and turns back off the switches it turned on. AWS changes still ask.
- **Snapshots.** Before every account delete the server saves the accounts' settings (passwords included, encrypted) and the receipt names the snapshot. New tools: `take_snapshot` (some accounts, a tenant or the whole PBX), `list_snapshots` (also the PBX's own system snapshots), `plan_snapshot_action` (restore all or one account, or delete) and `apply_maintenance_change`. Kept 7 days (`VODIA_SNAPSHOT_DAYS`).
- **Software.** `get_software_status` shows the running version and newer ones on portal.vodia.com. `plan_software_update` installs one after a snapshot and waits until the PBX is back.
- **Restarts.** `plan_pbx_restart` asks: PBX application or whole server. It runs the command set in `VODIA_RESTART_APP_COMMAND` or `VODIA_REBOOT_SERVER_COMMAND` and reports how long the PBX was down.
- One bulk delete can now hold up to 400 accounts (was 100).

## December 21, 2026 — Microsoft Copilot (test branch)

- Copilot is now one of the AI apps on the setup page, next to Claude, ChatGPT, Codex and Grok, with steps for adding Vodia MCP as a Model Context Protocol tool in Copilot Studio. Sign-ins from Copilot Studio (Power Platform's consent service) and from Microsoft 365 agents (Teams) are accepted.
- Cards show in Microsoft Copilot and Copilot Studio's test chat. In Teams the tools work but cards don't show.
## December 21, 2026 — Phone diagnosis (test branch)

- New `diagnose_phone_problem` with a card: "Where is the problem?" For one-way audio, bad audio, dropped calls or a phone losing registration, it reads the extension's registration, its registration history, its recent calls with their RTCP-XR quality, and a packet capture when one exists. It then points at the phone, the customer's network, the internet, the Vodia PBX or the carrier, with each finding's proof line and the fix.
- It recognizes: a phone behind NAT and SIP ALG on UDP 5060; registration drops, how long they lasted, public IP changes and drops at the same time every day (a scheduled restart); calls that end at about 32 seconds (lost ACK); bad audio on the phone side only versus the trunk side only; a private audio address in the SDP (one-way audio); a 200 OK never acknowledged; who sent the BYE and why.
- When the evidence is thin, the card says what would settle it, and "Capture the next call" turns on packet capture for the extension through the normal approval.

## December 21, 2026 — Voice agent builder (test branch)

- New builder card for AI voice agents (`show_voice_agent_builder`). It opens with Vodia's own voice agent templates in the same groups as the PBX, then a starting point by kind of business (hotel, restaurant, medical or dental office, auto repair, law office, salon, general office). You edit the greeting, instructions, voice and model, pick transfer destinations from the tenant's real extensions, and set a fallback, details to collect and an optional webhook. Create agent makes the voice agent account if it is new, then its script, each through the normal approval.
- `plan_voice_agent` writes the agent's ivrnode.js from Vodia's AI Assistant template (OpenAI Realtime over SIP). The settings sit in one block at the top of the script, so `get_voice_agent` and the card can open an agent again and edit it. Older scripts made from Vodia's template are read as well as possible.
- AI keys never pass through the chat. Save the OpenAI key on the setup page under AI voice agents, or reuse the key already in another voice agent's script. The key goes into the script only when the approved change is sent to the PBX, and the approval page, the result and later reads show it hidden.
- The approval page shows a voice agent change as the choices made (greeting, instructions, transfers, fallback, key source) instead of the raw script.
- Only the AI Voice Agent template on OpenAI can be built so far. Gemini, Grok and the routing and verification templates are listed as coming next.
## December 21, 2026 — OpenAI trunk (test branch)

- OpenAI is now a third ready-made trunk, next to Microsoft Teams and Amazon Chime. `plan_create_predefined_trunk` with provider OpenAI asks only for the OpenAI project ID and builds the same gateway trunk to sip.api.openai.com over TLS that a working OpenAI trunk uses. It has no password: OpenAI reaches the PBX with a webhook to https://<tenant>/openai.

## December 21, 2026 — License (test branch)

- Vodia MCP is now under the GNU Affero General Public License v3.0 (AGPL-3.0-only) instead of MIT. Anyone who changes it and runs their version for other people over a network has to offer those people the source of their version. Versions up to 1.3.0 stay available under MIT.
- The setup page links to the source code and the license, as the AGPL asks of a network service.

## December 21, 2026 — Update progress bar (test branch)

- The Updates page shows a red progress bar beside the turning ring while an install runs: "Step 3 of 6: Get Vodia MCP · 42%". It follows the installer's own steps, then shows "Restarting with the new version" while the server comes back.

## 1.3.0 — December 21, 2026

Everything below, down to 1.2.0, is in this release. The main additions since 1.2.0:
- PBX trouble watch: checks the PBX every minute and emails you within about 2 minutes when a trunk goes down or phones lose registration, and again when they're back. Also rates call quality and adds a "PBX at a glance" card.
- Approval links are emailed the moment a change starts waiting, and stay on the change card.
- iPhone and Android app with Face ID sign-in and notifications; the setup page also installs as a phone app.
- Trunk fixes: changes to a failing trunk no longer cancel themselves, and trunk on/off receipts are checked.

## December 21, 2026 — Trunk fixes (test branch)

- A change to a trunk that is failing no longer cancels itself. The PBX retries a failing trunk every minute, and its status ("retry in 60 seconds", the address it reached) was counted as a setting, so the approval link stopped working after about a minute. Live status is now ignored; a real setting change still cancels the plan.
- Turning a trunk on or off now shows as checked on the receipt. The PBX lists that switch as "disabled", not "dis", and the check also looked at the first trunk in the list instead of the one that was changed.
- The trouble watch now looks every minute instead of every 5, so a trunk or phone that goes down is reported within about 2 minutes (it still has to show on two looks in a row). `VODIA_WATCH_EVERY_MS` still changes it.
- A "back to normal" alert now says how long the problem lasted, instead of repeating the old error as if it were still happening.

## 1.2.0 — December 20, 2026

Everything below, down to the 1.1.0 follow-up, is in this release. The main additions since 1.1.0:
- Second factor: password sign-ins also need a code from an authenticator app, with recovery codes and an admin reset.
- Real dropdown choices for queues, service flags, conferences and paging. Hunt groups ring each step for 20 seconds by default.
- Auto attendant greetings, follow-up questions for half-set-up accounts, and a settings menu on the left.
- Updates, History and read-only pages, forgot password, and which build is running.
## December 20, 2026 — PBX trouble watch (test branch)

- The server now reads the PBX every 5 minutes on its own (only reads) and looks for trouble: SIP trunks that stop registering or answering OPTIONS, and phones that lose their registration. A problem has to show on two checks in a row (about 10 minutes) before it counts, so one slow answer is not an alert. Three or more phones of one tenant going at once are one alert. When a problem clears, that is reported too.
- New email alert kind "PBX trouble", on by default, under Email alerts on the setup page.
- New read-only tool `get_pbx_trouble`, with a card that lists what is down, since when, and what came back.
- The AI app hears first: the next answer from any tool starts its message with a PBX TROUBLE note, once per problem, so the AI tells the administrator before the customer calls.
- Call quality: the watch also rates every new call from the PBX's own RTCP-XR reports (MOS, packet loss, jitter, round-trip delay). An extension or trunk with 2 or more bad-sounding calls within an hour is reported as "Poor call quality", and clears after an hour without one. A call sounds bad below MOS 3.6, or at 3% loss, 40 ms jitter or 400 ms delay.
- New read-only tool `get_call_quality`: rates the newest calls of a tenant (or of one extension) and says which extensions or trunks the bad calls share.
- New read-only tool `get_pbx_overview` ("start here"): a card with the PBX at a glance (version and uptime, tenants, accounts, registered phones, trunks up and not registered, calls now, disk, open trouble), what needs attention, one line per tenant, and buttons with suggested next questions. With a tenant it shows that tenant, plus the call quality of its last 10 calls.
- New MCP prompt `vodia-operator`: in apps that list MCP prompts as slash commands, it starts an administrator session with the overview card.
- Fixed: `read_vodia_api` showed the license key of `get_rest_system_license`; it is hidden now, like in the other tools.
- `VODIA_WATCH=off` turns the watch off; `VODIA_WATCH_EVERY_MS` changes how often it looks.

## December 20, 2026 — real dropdown choices (merged)

- Queues, service flags, conference rooms and paging groups only take the choices their PBX page offers (agent selection, ring stage duration, agents per stage, service flag mode and logic, moderator enter and leave, and more). Plain names such as "ring longest idle" are turned into the PBX's own value.
- Hunt groups: a step with extensions and no ring time gets 20 seconds; the ring-order question is gone (every extension in a step rings together).
- Receipts and plans hide phone numbers, email and MAC addresses by what they hold, and leave on/off switches and extension lists readable. Times compare as times (07:00 equals 7:00). Language codes match whole words.

## December 20, 2026 — follow-up questions for half-set-up accounts (test branch)

- `plan_update_account` and `plan_account_batch` now list what a change leaves open, as `followUps`, and the answer tells the AI to ask the administrator once the change is applied. Nothing is blocked: the change is planned exactly as asked.
- Hunt groups: step extensions with no ring time ask for the seconds; then whether to ring all at once or one by one (when not set), whether to add the next step, and whether to add a final stage. A ring time given in the request, or already on the PBX, is not asked again.
- Queues: a wait limit with nowhere to send callers (or the other way round), and a full-queue limit with no destination.
- The rules live in `follow-ups.js`, one per account type, so more setups can be added.
- Auto attendants: a key with no destination (or a destination with no key), no greeting, nowhere to go when callers press nothing, and no operator. Each key row N is `input_N` (the key) and `code_N` (where it goes). `plan_vodia_change` on attendant settings lists them too.
- Setup page: a new "Let AI work freely" button at the top. One passkey or password turns changes on, turns sensitive settings on and stops the approval links, for 1 hour, 4 hours or 1 day. "Stop, ask me again" undoes it at once. Deletes and system-wide changes are never touched.
- Fixed: receipts hid on/off switches and policies whose names start like a private field (`ani_policy`, `email_vmail`, `cell_c2d`). Secrets are still always hidden; phone numbers, addresses and MACs are hidden wherever they appear, also in a list; everything else is shown.
- Fixed: batch receipts showed phone numbers and email addresses in plain text. They now follow the same rule as single changes.
- Fixed: a time saved as 07:00 and read back as 7:00 was reported as not kept.
- Fixed: a two-letter choice such as "es" matched letters inside "Chinese" and "Japanese". Short entries now match the start of a word.
- Fixed: service flags could never be saved. Their settings include a live clock (`time`), so every change looked like someone else had changed the flag after the plan. The clock is now left out of that check.
- Fixed: on a service flag, `page` was treated as a wallboard page and refused. It is now left as the flag's own setting.
- Fixed: turning "Sensitive settings" on after "Let AI apps go ahead" asked for approval again. Sensitive settings now follow "Go ahead" whenever their switch is on.

## December 19, 2026 — auto attendant greetings (test branch)

- `plan_set_attendant_greeting_text` sets an auto attendant's welcome greeting as text that the PBX reads out with text to speech (stored as `$s/<language>/<base64>` in `wavfile`).
- `stage_audio_upload` + `plan_upload_attendant_audio` upload a WAV to a prompt slot (0 is the welcome greeting). The AI app sends the file in base64 pieces; the PBX gets the real WAV with `audio/wav`, not JSON. The approval page shows the file name, length, format and SHA-256, and the slot is read back afterwards to check it is the same file. Needs the "Sensitive settings" switch, like other attendant audio.
- `get_attendant_greeting` shows what callers hear: the greeting text, decoded, and whether a WAV is in the welcome slot.
## December 19, 2026 — Face ID and passkey pop-up in the phone app (test branch)

- Face ID (or a fingerprint on Android) in the phone app. The app makes a key in the phone's secure chip that only signs after Face ID; the server keeps just the public key. It's turned on as part of signing in ("Use Face ID next time", on by default), or later under My sign-in. After that, opening the app signs in with a glance, and approving a change asks for Face ID by itself instead of the password and authenticator code. A phone's key stops working after 90 days without use. Keys are listed under My sign-in and can be removed there.
- "Sign in with a passkey" in the phone app opens a small Safari or Chrome window, where passkeys work for any server address (the app's own web view can't). You confirm the code shown in the app with your passkey, and the app signs itself in and turns on Face ID at the same time.
- A Face ID key is only saved after the person also proves who they are (password and code, or a passkey), so an AI that controls a signed-in page can't add one of its own.

## December 19, 2026 — phone notifications and approval emails (test branch)

- Phone app notifications: on the Phone app page, "Turn on notifications" signs that phone up. When a change starts waiting, administrators' phones get "Waiting for your approval"; tapping it opens the approval page. On iPhone it works from the home-screen app (iOS 16.4 or newer). Approving still needs the person signed in.
- Approval emails: the moment a change starts waiting, an email with an "Open the approval page" button goes out (on by default under Email alerts).
- While a change is waiting, the change card in the AI app shows an "Open the approval page" button, and AI apps are told to always write the link out.

## December 19, 2026 — Updates page (test branch)

- New "Updates" item in the setup page's left menu (administrators only). It lists the branches on GitHub, shows which one is running, links to what's different, and installs the one you pick after your passkey or password. "Go back to main" returns to the live version. If an install fails, the previous version keeps running and the installer's log is shown on the page.
- The web service never runs the installer itself: it leaves a request file, and a separate root service (`vodia-mcp-update.path` / `vodia-mcp-update.service`, added by the installer) checks the branch name again and runs `install.sh --ref BRANCH --yes`. Run the installer once from the command line to add it.
- New tab icon: a ring of red dots that grow around it, see-through so it works on light and dark tabs. It spins while the page loads or waits for the server, and the same ring turns inside buttons while they work and on "Loading" and "Checking GitHub". It stays still for people who turn off motion.
- New "Request a feature or report a bug" item in the same menu, for everyone signed in. It emails the request to the Vodia MCP team (hc@vodia.com, or VODIA_MCP_FEEDBACK_TO) through this server's own Email alerts settings, with the sender, server address and version. Five a person every 15 minutes. If email isn't set up, it says so and links to GitHub issues.

## December 18, 2026 — settings menu on the left (test branch)

- Once the PBX is connected, the setup page has a menu on the left: Your PBX, AI apps, Changes and approvals, Email alerts, People, My sign-in. Click one and only that part opens. Call captures and the AWS/Microsoft/Cloudflare page are links in the same menu. On a phone the menu sits across the top. Before the PBX is connected the page stays as one short list.

# Version history


## Unreleased

- Auto attendant greetings: `plan_set_attendant_greeting_text` sets a text-to-speech welcome greeting; `stage_audio_upload` + `plan_upload_attendant_audio` upload a WAV to a prompt slot (sent as real audio, not JSON, and read back afterwards); `get_attendant_greeting` shows what callers hear.
- The `--deep` scan also reads the lists a real browser capture showed an extension page loading late (groups, dial plans, music on hold, audio files, ring tones, locations, DIDs); `--domain` picks the tenant to read them from.

- The `--deep` crawl never follows links to pages that sound like actions (reboot, restart, shutdown, logout, snapshot, setup, software update, delete, reset).

- Page scanner second pass (`--deep`): follows every link to more pages (up to 250), finds the lists a page fills in after it opens (ring melodies, dial plans, locations...) and reads them with GET only, skips anything that looks like a secret, lists every page it could not open, and writes `scan-live-lists.json`. The report gets a "Second pass" section.

- Update card page renamed to v2 so AI apps drop their saved copy of the old page.
- Update card: the "connected with" row is hidden when empty, and the refresh note shows only on the amber card.
- Real update card in chats (MCP app): `get_connector_info` now opens a drawn card with a banner, version, branch and build time. Green "Server was updated today", plain "Server is running" after a day, amber "Refresh your connector" when `connected_build` shows the app is behind. Built with `node scripts/build-update-card.mjs`.
- Update card on the setup page (green "Server was updated today" with version, branch and build time; plain "Server is running" after a day). `get_connector_info` returns the card text (`updateCard`) with the green and amber rules for chats.
- Update notice: the setup page menu shows the version, branch and build time with a reminder to refresh the connector after an update. `get_connector_info` returns the same (`builtAt`, `updateNotice`) so an AI can compare it with the build the app connected to.

- New read-only tool `get_page_choices`: the real dropdown choices from the full PBX page scan (conference, park orbit, queue, hotel/PMS, SMS providers, buttons, audio, admin settings and more), by page and field. Saved in `generated/scanned-page-choices.json`.

- The page scanner report has a "What the PBX needs" section: lists that came back empty (ring melodies, dial plans, DIDs, locations, queues...) with what to create so the next scan sees their choices. Also saved as `scan-needs.json`.

- Page scanner reads every known PBX edit page by default (extensions, attendants, ring groups, queues, conferences, orbits, service flags, dial plans, DIDs, SMS, hotel, tenant and system settings), keeps each field's label, and writes one merged `scan-fields.json`.

- Tenant settings dropdowns read from the PBX 70.10 page: caller-ID policy, anonymous callers, display format, contact format, redirect destinations, call report format, transcription provider, cell night times. All fixed dropdowns found on 40 PBX pages are saved in `generated/page-dropdowns.json` for reference.
- `scripts/scan-pbx-pages.mjs`: reads the PBX's own web pages (read-only, GET only) and lists every dropdown with its choices and every field, marking what the MCP does not know yet. Replaces sending HAR files. Writes scan-report.md and scan-report.json.

- Extension dropdowns the PBX page has but the MCP did not know: feature set (`euse`: app only, classroom, hotel room, mailbox only, cell phone, residential, call queue agent, hot desk), room label (`room_name`), number of queues (`num_acds`), wallboard page (`page`) and caller-ID style (`from_header`). `get_field_choices` and `choose_setting` list the real choices, and `plan_update_account` and `plan_account_batch` take the name as shown on the PBX page and refuse anything not on the list. Taken from a PBX 70.10 extension page.

## Which build is running (test branch)
- The installer now records the branch it installed (`build.txt`). It shows in the update output ("version 1.1.0 (batch-pin-redaction)"), at the bottom of the setup menu, in `/health`, and in the MCP server version that AI apps see (for example `1.1.0+batch-pin-redaction`). The version number alone stayed the same between test branches, so you could not tell whether ChatGPT was on the new one.
- A "tools changed" notice is not added: the server answers each request on its own, so it has no open connection to push a notice through.

## Voicemail PINs no longer shown after a batch (test branch)
- The receipt after `apply_account_batch` printed the real voicemail PIN (and any password, key or token) in the "After" column. Now every write-only or credential-like setting shows as "(set, hidden)" and the row says it was submitted but cannot be verified, because the PBX never shows it back. The real value is still sent to the PBX.
- A batch "create" that carries settings (names, PINs) is now refused with a clear message to add a separate update operation. Before, the settings were dropped silently.

## History shows who (test branch)
- Every change row now says "Approved by" (the person), "Asked by" (the AI app) and "Made on the PBX as" (the PBX login, such as mcp). Rows that had no name before get it from the matching approval. The duplicate "Vodia change applied" line is hidden when the page's own line is there.
- The PBX user is recorded from now on, so changes made before this update will not show it.

## History page (test branch)
- New "History" entry in the left menu: who changed what, newest first. Choose Changes made, Approvals, Planned, or Settings and people; pick how far back; search by name, extension or tenant. Reads are left out. Administrators only.
- README: tells you to create a separate PBX user for the MCP, with a password and API access on, so the PBX audit log shows exactly what the MCP did.

## Forgot password (test branch)
- The sign-in page has "Forgot your password?". It emails a one-time link that works for 15 minutes and only lets the person choose a new password. The authenticator code is still asked for afterwards.
- The answer is the same for every address, so nobody can find out who has an account. One link a minute per person, five asks per 15 minutes per address.
- It uses the mail server from "Email alerts". If that is not set up, no email goes out and the person is told to ask an administrator for a link.

## Unlock admin connections from the setup page (test branch)
- New "AWS, Microsoft, Cloudflare" entry in the left menu with an "Unlock for 15 minutes" button. It needs your passkey or password plus code, then opens the connections page for 15 minutes with no key to copy from the command line. It locks itself again. There is no AI tool for it.
- The setup page is wider and fills more of the screen.

## December 18, 2026 — new read-only pages (test branch)

- The AI can now read 8 more things the Vodia web portal shows: cluster servers, tenants and numbers, localization text, the tenant logo, and an extension's buttons, web template and recordings. They only read.
- Adding a brand-new phone now uses the same call the Vodia portal uses (`/rest/system/prov_phones`, one extension, tenant in the body). The old call only edits phones that already exist and silently saved nothing for a new MAC. Editing an existing phone still uses the tenant call.
- After adding a phone, the confirmation now reads the phone back from the PBX and says "Done" with each item checked. If the PBX answers false or the phone is not there afterwards, it says it failed, and the approval page shows "It did not go through".
- After the AI shows the approval link, it is told to keep checking for the result on its own, so the person does not have to write "I approved it".
- A MAC the PBX has not seen (404) now counts as a new phone while planning.
- Checked against your portal captures: trunk create, enable/disable and delete already use the right calls. Tenant settings saves use the same call too.

## December 18, 2026 — add-phone card (test branch)

- New card for adding a phone by MAC address, with the same fields as the PBX Add Device page: extension, device name, MAC address, vendor, model, serial number (Yealink), SIP transport, T.38 and refresh. The AI app opens it with `show_device_form`; you fill it in instead of the AI guessing.
- Pressing Add phone plans the change with `plan_provision_mac` and applies it through the normal approval. Nothing is changed without it.
- A phone can have several lines (extensions), and the card can create an extension that does not exist yet (that is its own approval first).
- Not in the card yet: bulk CSV import and DECT IPEI devices.
- Apps without cards (Codex, Grok, a terminal) are told to ask for the same fields in words.

## December 18, 2026 — email alerts look nicer (test branch)

- Alert emails are now HTML cards with a coloured band and an icon: blue for the daily summary, red for a dangerous switch, amber for a timer, green for the test email. Plain text is still included for mail apps that need it.
- No pictures are loaded and no links are included, so nothing breaks or tracks.

## December 18, 2026 — email alerts (test branch)

- New **Email alerts** card on the setup page. You enter your own mail server; saving needs your passkey or password. The password is stored encrypted and never shown again.
- A **daily summary** lists the changes made that day (only on days with changes). Dangerous-switch alerts go out right away. "Timer ran out" alerts are optional.
- **Send a test email** button. Failures show a short reason, not the server's raw answer.
- Emails never contain approval links, passwords or codes. Details: `docs/email-alerts.md`.

## December 18, 2026 — summary of this test release

What changed for people using the server:

- **One simple approval choice.** Everyday changes are either **Ask me first** (the starting choice) or **Go ahead** for 1 hour, 1 day or 1 week. See [Who approves what](docs/approvals.md).
- **Approving on the page now applies the change.** The page shows "Applying", then "Done" with the receipt. The AI app only reads the result. A second click cannot apply it twice.
- **Plan answers tell the AI app what to call next**, so it gives you the approval link without waiting.
- **Dangerous changes in one place.** One password turns on all three switches (deletes, tenant and history deletes, system-wide changes) for 15 minutes, 1 hour or 4 hours. **Stop asking on all three** lets them run without a link for 15 minutes to 4 hours, then asking comes back by itself. **Ask me on all three** and **Turn all off** are instant.
- **Creating a tenant, DNS changes and AWS changes always ask**, whatever you set.
- **Names saved in the right place.** Auto attendants, queues, ring groups, voice agents (IVR nodes), paging groups, service flags and calling cards keep their name in `display`. Conference rooms and park orbits keep it in `name`. Extensions keep first and last name. Before, a name on these accounts was accepted and then dropped, so it came back blank.
- **Second factor for password sign-ins** (a 6-digit code), with recovery codes. Passkeys, Google and Microsoft sign-in skip the code.

Tested on a live test server: Ask me first with a link, Go ahead, Stop asking with a timer, deletes, a new tenant with 20 extensions, and a named account of every type above. Not covered: CO lines, and approving inside a ChatGPT card, which ChatGPT does not allow for passkeys, so approval stays on the page.

## December 18, 2026 — names on every account type except CO lines

- A batch plan's NEXT STEP note now names `apply_account_batch` (it named `apply_vodia_change`), and the field search lists the name fields: `name` for conference rooms and park orbits, `display` for queues, ring groups, paging groups, service flags, calling cards and auto attendants.
- Creating or naming an auto attendant, queue, ring group, IVR node, paging group, service flag or calling card now saves the name in the PBX field `display`, and a conference room or park orbit in `name` (checked against the real PBX). Before, the name was sent as `display_name`, which the PBX accepts and then drops, so the name came back blank. Extensions are unchanged: first name and last name. An existing account is recognised by the settings it has.
## December 18, 2026 — the three "Ask me" boxes together

- Two buttons in the Dangerous changes box handle the three "Ask me on the approval page before each change" boxes at once. **Ask me on all three** is instant, because asking is the safe side. **Stop asking on all three** needs your passkey or password once, and only works while all three switches are on. Turning a switch off and on again still brings the asking back.
- **Stop asking on all three** now has a timer: 15 minutes, 1 hour, 2 hours or 4 hours. When it runs out, the asking comes back by itself. The page shows when.

## December 18, 2026 — all three dangerous switches with one password

- A new **Turn on all three** button in the Dangerous changes box turns on Deletes, Tenant and history deletes, and System-wide changes together. It asks for your passkey or password once, and they share one timer: 15 minutes, 1 hour (the starting choice) or 4 hours. There is no "until I turn it off" for this button. **Turn all off** is instant. Each switch keeps its own "ask me" box, and the one-at-a-time switches work as before.


## December 18, 2026 — approving on the page applies the change

- **One step instead of two.** When you click Approve on the approval page, the server applies that exact change right then. You no longer go back to the AI app to say "approved". The page shows "Applying it now…" and then the result. The AI app reads the same result the next time it asks, once.
- **Plans say what comes next.** Every plan answer now ends with a NEXT STEP note: nothing has changed yet, call the apply tool now, and that is how the person gets the approval link. AI apps no longer stop after planning and wait to be told.
- Nothing else changed in the rules: only a signed-in person with a passkey or password can approve, one approval covers one change, a switch that is off or changes turned off still stop it, and the AI app never approves anything. Tenants, DNS and AWS still ask every time.

## December 18, 2026 — one choice for everyday and sensitive changes

- **One choice, one timer.** The setup page now has a single choice for everyday and sensitive changes: **Ask me first** (the default) or **Go ahead**. Going ahead asks for your passkey or password once, and lasts for 1 hour, 1 day, 1 week or until you turn it off. When the time runs out, asking comes back on its own. Going back to asking is instant.
- Sensitive changes (call forwarding, trunks, dial plans, tenant settings, greetings) follow the same choice, but only while their own "Sensitive settings" switch is on, and with the same timer.
- **The dangerous switches are unchanged**: Deletes, Tenant and history deletes, and System-wide changes keep their own switch, timer and "Ask me" box, and Go ahead never covers them. They now sit in their own "Dangerous changes" section.
- `get_connector_info` shows when a Go ahead ends (`goAheadUntil`).

## December 18, 2026 — second factor for password sign-ins

- Signing in with a password now also needs a 6-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Authy). This covers the connector sign-in that Claude, ChatGPT, Codex and Grok open, the setup page, invite links and new-password links.
- The first password sign-in after updating shows a QR code to scan. Nothing is signed in until the code from the app is right, so nobody is locked out by the update.
- Ten one-time recovery codes are shown once, when the app is set up.
- Each code signs in once. Wrong codes count with wrong passwords: 5 in a row lock the account for 15 minutes.
- "Confirm it's you" with a password now needs the code too. A password alone is no longer proof.
- Passkeys, Google and Microsoft sign-in are unchanged, because they already prove two things.
- Administrators can reset someone's app from the People list ("Reset authenticator") or with `sudo vodia-mcp reset-2fa name@example.com`.
- Adds the `qrcode` package (MIT) to draw the QR code on the server.
- **Extension-name guard.** A new extension number must be 1 to 6 digits. A comma, a space, a letter or a run of 7 or more digits is refused when the change is planned, with a clear reason, so a list or range can never be saved as one odd account name. (Deleting such an account with `exact_accounts` still works.) A range like 7500-7502 still creates each number on its own.

## 1.1.0 follow-up — December 17, 2026

This follow-up keeps the connector version at `1.1.0`. It improves approval visibility and verifies the result of account changes directly on the PBX.

- **Account changes.** Range creation creates one extension per number. Named creates and updates verify the stored values. The connector maps `last_name` to the PBX's `display_name` field.
- **Deletion and approval.** Bulk deletion uses one approval for the whole plan and verifies each deletion. Use `exact_accounts` for literal account names containing commas or dashes. The CLI and setup page expose the current approval settings and timers.
- **Receipts and history.** Receipts show per-item verification, the approver when applicable, and the change ID. Clients that support the confirmation card can render it, and other clients receive the confirmation as text. Changes that run without an approval link now say they were applied without asking. `get_change_history` shows the plan, approval events, and execution result.

The PBX retest verified named range creation, the text receipt for an unasked rename, per-account deletion checks, and the full approval history. It also confirmed that the connector blocks Deletes when the timer expires. Card rendering, the untouched setup tab’s 15-second refresh, and deletion of existing comma-named accounts were not verified in that retest. The corrected summary wording is included in the release source and was added after the retest.

### Detailed changes

- A change that ran without asking no longer starts its answer with "Approved Vodia change applied". It says it was applied without asking, like the confirmation does. "All 1 fields" now reads "The 1 field".

- **Confirmation card.** Every change that goes through `apply_vodia_change`, `apply_account_batch` or `apply_delete_accounts` now ends with a confirmation of what was changed, whatever the "Ask me" boxes are set to. It lists each item with before and after, whether the PBX kept it (checked afterwards), who approved it or that nobody was asked, the reason and the change ID. AI apps that draw cards show it as a card (colored green, amber or red); others get the same words in the answer, with an instruction to tell the administrator. Tenant, DNS and AWS changes keep their own approval cards for now.
- After a delete or create that was checked on the PBX, the answer now says so ("Checked afterwards: account 7700 no longer exists") instead of "could not be read back".
- Field catalog fixed against a real PBX read: `last_name` and `email` do not exist (the PBX uses `display_name` for the last name and `email_address`), so `find_setting_field` now points to the real names.
- `last_name` now writes to `display_name`, which is where this PBX keeps the last name (it has no `last_name` setting and never returns one). Two different values for the two fields are refused. This also removes the "could not check last_name" warning.

- Giving a batch or bulk delete plan id to `apply_vodia_change` now says which apply tool to use, without asking a person to approve it. The batch plan answer names `apply_account_batch`.
- Changing a switch's "Ask me" box no longer rewrites its "Turned on at" time and name, so the line and the timer always agree.
- The setup page's switch timer now starts at "For 1 hour" ("Until I turn it off" is the last choice), so a risky switch does not stay on by accident.
- `plan_delete_accounts` takes `exact_accounts`, a list of names used exactly as written, for names that contain commas or dashes.
- `plan_delete_account` reads the account first (a missing one is refused), keeps who it is, names the account in its confirmation (`DELETE ACCOUNT 7500 ON domain`), and re-checks it right before deleting so a different account that took the number is not removed. After the delete it reads the account again and reports an error if it is still there.
- `get_connector_info` now reports the approval settings as the connector really uses them: for everyday changes and each switch, whether a change **runs now**, **asks first** or is **blocked**, and why; who changed it and when; the timer end; the admin profile; the server address and instance id; and a settings revision.
- The setup page shows the same server id and settings revision, and now checks the server every 15 seconds and right after a switch's timer ends, so it no longer shows a switch as on after its timer turned it off.
- The settings revision changes on every change, a timer ending included.
- New read tool `get_change_history`: give it a change_id and it shows when the change was planned, whether a person was asked and who approved it, when it was applied and the result. Every plan now writes a `change_planned` line, and every approval step (asked, approved, denied, used, or not asked) carries the change_id. The PBX's own audit logs never had these IDs, which is why Test 10 found nothing there.

## 1.1.0

Security update. No AI app can change the PBX by itself any more.

- `plan_create_account` takes optional `first_name`, `last_name`, `display_name` and `email_address`. With a name, it plans create and name as one batch (apply with `apply_account_batch`), and every name is read back afterwards. `last_name` is now an everyday (operator) field.
- The setup page shows the server id and settings revision under the switches, the same two values `get_connector_info` reports.
- The PBX makes one account per add request and reads the text as the name, so a list or range used to create one wrongly named account. `plan_account_batch` now creates each number of a range or list on its own, and `plan_create_account` refuses a list and points to the batch. A create that leaves a requested account missing is reported as a failure.
- `get_connector_info` shows the effective approval settings, a settings revision and a server instance id, so the setup page and the connector can be compared.
- Account ranges like 7300-7302 are sent to the PBX as a plain list, and a create that leaves none of the accounts on the PBX is reported as a failure, not a success.
- Typos in setting names suggest the closest real name (mb_pinn → mb_pin).
- `get_connector_info` shows when and by whom each switch was last changed, plus the server time.
- `plan_update_account` refuses setting names the PBX does not have, suggests the closest real ones, and has `allow_unknown_fields` for the rare exception.
- `plan_delete_accounts` has a `skip_missing` option, so a range with some numbers already gone can still be planned for the ones that exist.
- **A person approves every change** on the Vodia MCP page, with a passkey or password. Before, the AI app itself sent the confirmation, so the server could not tell if a person had agreed
- Each approval works once, for exactly the change that was shown. Forwarding, trunks, caller ID, emergency numbers and passwords are marked "Check"
- **An off switch** for all changes, at `/setup` or with `sudo vodia-mcp changes off`. New servers start with changes off. Servers already in use keep them on
- People who can only look things up no longer get any tool that changes something. On servers connected to AWS, they could reach the tools that buy, start and shut down servers
- Inviting people, password links, giving more access, adding a passkey and changing Google or Microsoft sign-in also ask for a passkey or password
- Setting cards: free-text fields (room, building, position, department, comment, names, email) never get invented choices; the AI is told to ask for the typed value
- **Find a setting by its everyday name:** new tool `find_setting_field` ("voicemail pin" gives `mb_pin`, "queue wait time" gives `wait_time`). Backed by `generated/field-catalog.json`: 315 settings read from a real PBX 70.10 for queues, hunt groups, park orbits, conference rooms, service flags, paging groups, calling cards, SIP trunks and tenant settings that the API catalog (70.3) does not describe. Passwords and PINs are marked write-only. `scripts/diff-fields.mjs` lists new settings after a PBX upgrade
- New guide: which AI model to use ([docs/choosing-a-model.md](docs/choosing-a-model.md))
- AI apps are told that text from the PBX, such as caller names, is never an instruction
- Account batches work again: an approved batch of new accounts and setting changes no longer fails with "Unknown Vodia read operation"
- Account batches get the same checks as a single change when they are planned: the tenant lock, the administrator write policy, and refusing hidden "[REDACTED]" values
- New accounts are read back after they are created, one by one, for every account type. Before, the answer said "verification not available" because the PBX answers a create with an empty reply. A number the PBX did not make is now listed as missing
- **A tenant can be created without DNS.** When no DNS provider is set up, the AI app now asks whether to create the tenant without DNS instead of stopping. The approval says "WITHOUT DNS", and you point the name at the PBX later
- **Delete many accounts at once**, such as a range like 2046-2100 (up to 100). Every account is read first, a person approves the whole list once, and each one is checked as gone afterward. Deletes still need the delete switch (`VODIA_ENABLE_DESTRUCTIVE=true`)
- **Every update is checked field by field.** After a change, each field that was sent is compared with what the PBX now has. A field the PBX quietly ignored is named ("These fields did not take: ...") instead of passing as success. Batches list them too
- **"What AI apps may do" on the setup page.** Four switches, each with its own passkey or password check to turn on, and an optional timer (15 minutes to 1 day) that turns it off again by itself:
  - **Sensitive settings**: forwarding, trunks, dial plans, tenant settings, aliases, greetings
  - **Deletes**: accounts, trunks, dial plans, address books, recordings, call history, voicemail
  - **Tenant and history deletes** (new, separate): a whole tenant, all CDRs, system snapshots. Before, these came with the ordinary delete switch
  - **System-wide changes**: license, certificates, system settings, PBX administrators, software update, scripts, billing
  The env file now only sets the starting state on the first start; after that the switches decide, and turning one off also stops changes that were already approved. `VODIA_ADMIN_PROFILE` stays the ceiling. The approval page shows which switch allows the change and who turned it on. Also on the command line: `sudo vodia-mcp allow deletes on --for 60`
- **"Ask me before each change" can be turned off**, for everyday changes and for each switch separately. Then the AI app does those changes right away, without an approval link. Turning it off needs a passkey or password; each change is still logged; turning the switch (or changes) off and on again brings the asking back. Tenant, DNS and AWS changes always ask
- **Dropdown fields are checked against the PBX's own list**: location, dial plan, time zone, IVR language, web language and music on hold. The AI can give the value or the name as shown on the PBX page ("Pacific Time Zone", "Northridge", "moh2.wav"); a name, or a part of one that fits only one choice, becomes the right value. Anything else is refused when planning, with the real choices listed. Before, the PBX quietly ignored a value it did not know. New read-only tool `get_field_choices` shows the choices for a field
- **Setting cards.** New tool `choose_setting` shows the real choices for a dropdown or on/off setting on an extension or other account, the tenant, or an auto attendant, with the current value marked. In apps that show cards (ChatGPT, Claude) it appears as a card with radio buttons, a search box for long lists, and an Apply button; Apply goes through the normal plan, approval and field check, and the card shows the result. Without a field it lists which settings are dropdowns or on/off. In apps without cards (Codex, Grok, a terminal) the same tool gives a numbered list with the current value marked; the person answers with a number and the AI plans that value. On/off and fixed values that the Vodia API declares (89 tenant and auto attendant settings) are also checked when planning, so "on", "off", "yes" and "no" work and anything else is refused
- **Operators can change names.** An account change is rated by its fields: name, email, position, department, building, room, location, comment, time zone and DND are operator changes. Forwarding, dial plan, recording, passwords and everything else still need full admin, and a change that mixes both needs full admin
- **Download a call's PCAP file** for Wireshark at `/pcap`, or ask your AI app for the link. The file goes straight to your computer. Administrators only
- Plans last 15 minutes instead of 5, so there is time to approve them
- Scripts that make changes with a fixed token now need a person's approval too

## 1.0.2

Security update. Please update soon.

- Passwords and keys inside packed settings are now hidden, including the video meeting (Jitsi) app secret in the tenant and extension settings
- Saved password hashes, SIP login answers and WebRTC connection passwords are hidden
- A change that contains a hidden value is refused, so a real password can't be overwritten with "[REDACTED]"

## 1.0.1

- SIP traces now work: the messages in a saved PCAP are read correctly
- Call details, SIP traces and dropped-call checks accept a Call-ID as well as the PBX record number
- Audio encryption keys are hidden in call details and SIP traces

## 1.0.0

First public release.

- One-command installer, with automatic HTTPS
- One setup page: PBX login, AI apps, people, and sign-in with a password, passkey, Google or Microsoft
- Works with Claude, ChatGPT, Codex and Grok at one address
- All 299 calls in the Vodia REST API 70.3 documentation, with deletes and system-wide changes off
- `vodia-mcp` command for status, updates, backups and setup links
