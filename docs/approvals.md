# Who approves what

No AI app can change your PBX by itself. A change is planned first, shown to you, and applied only after you approve it. This page explains the choices on the **What AI apps may do** page of the setup site.

## Everyday changes

- **Ask me first** (the starting choice). The AI app plans a change and gives you an approval link. You open it, check the card and approve with your passkey, or your password and a code. The page applies the change and shows the result.
- **Go ahead**, for 1 hour, 1 day or 1 week. The AI app changes extensions and settings right away, and every change is logged with a receipt. It needs your passkey or password once. **Back to asking me** is instant.

## Dangerous changes

Deletes, tenant and history deletes, and system-wide changes are always off until you turn them on. Each has its own switch and timer.

- **Turn on all three** turns on all three for one shared time (15 minutes, 1 hour or 4 hours) with one password. **Turn all off** is instant.
- **Stop asking on all three** lets those changes run without an approval link, for a time you pick (15 minutes, 1 hour, 2 hours or 4 hours). It needs your password once and only works while all three switches are on. When the time runs out, asking comes back by itself. **Ask me on all three** brings it back at once.
- While asking is stopped, only the timer limits a delete. Use it for spare test accounts.

## Always asks, whatever you set

**Creating a tenant (a domain) always needs your approval on the approval page.** The same is true for DNS changes and AWS changes. "Go ahead" and "Stop asking" never cover them, and neither does a timer.

## How a change flows

1. The AI app plans the change. Nothing is changed yet, and the plan tells it to call apply next.
2. With **Ask me first**, apply gives you an approval link. You open it, read the card and approve. The page then applies the change and shows "Applying", then "Done" with the receipt. With **Go ahead**, apply changes it right away and says "Done without asking".
3. Afterward the server reads the PBX again and checks each change. A name or value that did not save is reported, not hidden.

## Names

Extensions have a first name and a last name. Other accounts have one name. Auto attendants, queues, ring groups, voice agents, paging groups, service flags and calling cards keep it in `display`. Conference rooms and park orbits keep it in `name`. Give a name and the server puts it in the right field.

## What stays the same

- Passwords, codes, client secrets and setup links are never shown to the AI app.
- Every change, applied or refused, is logged.
- Approval does not depend on the AI model. A model can ask for the wrong thing, but it cannot skip the approval.
