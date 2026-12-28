# Vodia MCP

Connect Claude, ChatGPT, Codex and Grok to your Vodia PBX. Ask about phones, calls, queues and trunks in plain words, and make changes that you approve yourself.

> Which phones are offline right now?
> Why did the last call to 2007 drop?
> Plan a new extension 2050 for Ana, but don't apply it yet.

You run it on your own small server. Your PBX login stays there, encrypted.

> **Test release.** This is a test version that is still being tested. It is provided as is, with no support promise and no warranty. Try it on a test or spare system first, and check every change on the approval page before you approve it. Feedback is welcome.

See [Who approves what](docs/approvals.md) for the approval choices, the danger switches and the changes that always ask.

See [Email alerts](docs/email-alerts.md) to get a daily summary of changes.

## Before you start

You need:

1. **A server** with Ubuntu 22.04 or newer, or Debian 12 or newer. 1 GB of memory is enough. Use a new one, or one without another web server.
2. **A web address** for it, such as `mcp.example.com`.
3. **A Vodia PBX**, version 70 or newer, that the server can reach over HTTPS.
4. **A PBX user just for the MCP**, with a password and **API access** set to **Enabled** (on the PBX: Settings, Security, Administrators). Do not reuse a person's login. Every change the MCP makes is then recorded in the PBX audit log under this user's name, so you can see exactly what the MCP did and what people did by hand. A name like `mcp` works well.

## Install

### 1. Create the server

**DigitalOcean:** create a Droplet with Ubuntu 24.04. If you add a Cloud Firewall, allow ports 22, 80 and 443.

**AWS:** launch an EC2 instance with Ubuntu 24.04. In its security group, allow SSH (22) from your own address, and HTTP (80) and HTTPS (443) from anywhere. Give it an Elastic IP so the address does not change.

### 2. Point your web address at it

Where you manage your domain, add an **A record** for `mcp.example.com` with the server's public IP address.

### 3. Run the installer

Sign in to the server and run:

```bash
curl -fsSL https://raw.githubusercontent.com/rebelking/vodia-mcp/main/install.sh | sudo bash
```

It asks for your web address and your email, checks that everything is ready, and gets a free certificate that renews by itself. It takes about two minutes.

### 4. Open the link it prints

Choose your password, then enter your PBX address and login. Invite your team from the same page.

## Connect an AI app

Open `https://mcp.example.com/setup` and choose your app under **Your AI apps**. The page shows the steps and the address to copy. Everyone uses the same address and signs in as themselves.

| App | Where to add it | Good to know |
|---|---|---|
| Claude | Customize, Connectors | |
| ChatGPT | chatgpt.com/plugins, Add custom MCP server | Some plans can only look things up. On a company account, an owner or admin may have to add it |
| Codex | Settings, MCP servers | Runs on your computer |
| Grok | grok.com/connectors, New Connector, Custom | May need a paid plan. On a company account, an admin adds it first |

Then ask: *List the tenants on my PBX.*

## What people can do

| | Look things up | Make changes |
|---|---|---|
| **Look things up** | Yes | No |
| **Make changes** | Yes | Yes, after approving each one |

## No AI can change your PBX by itself

1. You ask for a change. The AI app makes a plan and gives you a link.
2. You open the link on your own Vodia MCP page. It shows what is set now and what it will become.
3. You approve it with your passkey or password. It works once, for that one change only.

This check is on your server, not in the AI app. If a message, a caller name or another AI bot tricks your AI app, the change still waits for you.

- **New servers start with changes off.** An administrator turns them on at `/setup`.
- **To stop all changes right now:** click **Turn off** at `/setup`, or run `sudo vodia-mcp changes off`.
- **Use a passkey.** Add one under **Your sign-in** at `/setup`.
- **Don't let an AI control the browser you approve in**, and only approve what you asked for.

This protects changes. An AI app can still *read* everything its user can see.

## Let AI work freely

**Work freely for a set time**, on the **AI permissions** page, lets AI apps do everything for 15 minutes, 1, 4 or 8 hours: everyday and sensitive changes, deletes, tenant deletes, tenants and DNS, software updates and restarts. No approval links and no cards. Each change ends with a one-line receipt in the chat and is in **History**. Only AWS changes still ask. It turns itself off when the time is up or when you click **Stop now**. An update or restart of the server in between does not change it. Deletes and system-wide changes are only covered when `VODIA_ADMIN_PROFILE="full"`.

## Appointments

A voice agent can book appointments for one person, such as a doctor.

1. Make the calendar at `/setup`, under **Schedules**, or ask your AI app: *Make a calendar for Dr. Rivera, Monday to Friday 9 to 5.*
2. Click **Make a private link** and send it to that person. On their own small page they mark busy times and change the business hours. They see nothing else on this server.
3. Ask your AI app: *Let voice agent 800 book appointments for Dr. Rivera.*

Callers' names, phone numbers and reasons are kept in this server's database until 90 days after the appointment. The PBX must be able to reach this server's web address. Check the privacy rules for your business, such as HIPAA, before you use it for patients.

## Snapshots

Before every account delete the server saves a snapshot of those accounts' settings, passwords included, encrypted on this server. Asking to restore a snapshot (`plan_snapshot_action`) creates the accounts again with the same settings, so phones re-register on their own. You can also ask for a snapshot of some accounts, a tenant or the whole PBX at any time. Voicemail, recordings and call history are not in a snapshot. The PBX's own system snapshots are listed too, and can be created, restored or deleted (`plan_snapshot_action`). Those are a full copy of the PBX folder on the PBX's own disk, which can take hundreds of megabytes each, and a person approves each one.

| Setting in `/etc/vodia-mcp.env` | What it does |
| --- | --- |
| `VODIA_SNAPSHOT_DAYS` | Days a snapshot is kept. Default 7 |
| `VODIA_SNAPSHOT_DIR` | Where snapshots are kept. Default `/var/lib/vodia-mcp/snapshots` |
| `VODIA_SNAPSHOT_BEFORE_DELETE` | `off` stops the snapshot before deletes. Default on |

## Software updates and restarts

AI apps can show the running PBX version and the newer ones Vodia offers (`get_software_status`), and install one (`plan_software_update`). A snapshot of every tenant's accounts is saved first, the PBX installs the version, restarts, and the answer says when it is back and which version runs. Older versions than the running one are refused.

Asking for a restart shows a card (`choose_pbx_restart`) with the choices from the PBX's own Restart page: when (right away, when idle, at midnight, when no phone is registered, or no reboot) and what (only the PBX process, or the whole server). It also shows the calls in progress and any restart already waiting. A person picks, then approves it. A restart that waits can be cancelled the same way. Nothing has to be set up; `VODIA_RESTART_APP_COMMAND` and `VODIA_REBOOT_SERVER_COMMAND` are no longer used.

## Other limits

Deleting things, and system-wide changes such as licenses, certificates and administrators, are **off**. To allow them, set `VODIA_ENABLE_DESTRUCTIVE` or `VODIA_ENABLE_CRITICAL_WRITES` to `"true"` in `/etc/vodia-mcp.env`, then run `sudo systemctl restart vodia-mcp`.

**Please know:**

- **Everyone you invite can see every tenant on the PBX.** Invite your own team, not customers. To limit the whole server to some tenants, add `VODIA_ALLOWED_DOMAINS="one.example.com,two.example.com"` to `/etc/vodia-mcp.env`.
- **One server connects to one PBX.**
- **What an AI app looks up goes to the company that runs that app.** This can include names, phone numbers and call records.
- AI apps can make mistakes. Read each change before you approve it.

## Look after it

```bash
sudo vodia-mcp status                     # Is everything working?
sudo vodia-mcp update                     # Get the newest version
sudo vodia-mcp setup-link ana@example.com # New administrator, or a forgotten password
sudo vodia-mcp changes off                # Stop all changes right now
sudo vodia-mcp backup                     # Save accounts and settings
sudo vodia-mcp logs                       # Recent messages
sudo vodia-mcp uninstall                  # Remove it, but keep your data
```

An update makes a backup first, and puts the old version back if the new one does not work.

## If something goes wrong

Start with `sudo vodia-mcp status`.

| Problem | What to do |
|---|---|
| The certificate does not work | Check that the A record has the server's IP address, and that ports 80 and 443 are open in your cloud firewall. Caddy keeps trying by itself |
| The PBX refuses the login | Check capital letters in the username, and that **API access** is **Enabled** for that administrator |
| The PBX cannot be reached | Use the `https://` address you open in your browser. If the PBX only allows listed IP addresses, add this server's address |
| The setup link has expired | Run `sudo vodia-mcp setup-link` with your email |
| An AI app cannot connect | If status says `/mcp is ready for AI apps`, remove the connection in the app and add it again |

## More

- Google and Microsoft sign-in, and passkeys, are on the setup page.
- Password sign-ins also need a code from an authenticator app. Lost phone: use a recovery code, or an administrator runs `sudo vodia-mcp reset-2fa name@example.com`.
- Look up any call at `/setup/calls`: what happened, call quality, SIP trace and event log. Download its PCAP file there, or ask your AI app for the link.
- AWS, Microsoft 365 and Cloudflare settings are at `/admin-connections/`. Get the key with `sudo vodia-mcp connections-key`.
- [Which AI model to use](docs/choosing-a-model.md)
- [PBX changes that have been checked](docs/write-payloads.md)
- [Teaching it new PBX actions](docs/teaching-new-actions.md)

## License

Copyright (c) 2026 Vodia Networks Inc.

[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only). You can use, change and share it. If you change it and let other people use your version over a network, you must offer them the source code of your version (section 13). Each server links to its source on the setup page. Versions up to 1.3.0 were released under the MIT license, and copies already received under MIT keep it. See [third-party notices](THIRD_PARTY_NOTICES.md). The license does not cover the Vodia name or logo.
