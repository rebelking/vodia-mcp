# Who approves what

No AI app can change your PBX by itself, unless you say so. A change is planned first, shown to you, and applied only after you approve it. This page explains the choices under **AI permissions** on the setup page.

## Three choices

- **Look only.** AI apps read and answer questions. They can't change anything.
- **Ask me first.** The AI app plans a change and gives you an approval link. You open it, check the card and approve with your passkey, or your password and a code. The page applies the change and shows the result. Only everyday changes can be asked for; everything else is blocked until you allow it under Advanced.
- **Work freely for a set time** (15 minutes, 1, 4 or 8 hours). Every change runs right away, deletes and software updates included. Then it goes back to asking. A red bar on every page shows until when, with **Stop now**.

Allowing more asks for your passkey, or your password and a code. Allowing less is instant.

## Advanced

Each kind of change has its own level: **Blocked**, **Ask me first** or **Don't ask**. The kinds are everyday changes, sensitive settings, deletes, tenant and history deletes, and system-wide changes.

- Pick how long it lasts: 1 hour, 4 hours, 1 day, or until you change it. When the time is up, the kind you allowed is blocked again, or asks again.
- Everyday changes ask or don't ask. To block them, choose **Look only**.
- While everyday changes are on **Don't ask**, sensitive settings that you allowed don't ask either.
- **Back to normal** makes everyday changes ask and blocks everything else. Going from **Look only** to **Ask me first** does the same.
- While deletes don't ask, only the time limit holds them back. Use it for spare test accounts.

## Always asks

**Creating a tenant (a domain) always needs your approval on the approval page.** The same is true for DNS changes, OpenAI webhooks, AWS changes and deleting MSP customers. "Don't ask" never covers them. **Work freely** covers tenants, DNS and OpenAI webhooks, but not AWS or deleting MSP customers.

## How a change flows

1. The AI app plans the change. Nothing is changed yet, and the plan tells it to call apply next.
2. With **Ask me first**, apply gives you an approval link. You open it, read the card and approve. The page then applies the change and shows "Applying", then "Done" with the receipt. With **Don't ask**, apply changes it right away and says "Done without asking".
3. Afterward the server reads the PBX again and checks each change. A name or value that did not save is reported, not hidden.

## Names

Extensions have a first name and a last name. Other accounts have one name. Auto attendants, queues, ring groups, voice agents, paging groups, service flags and calling cards keep it in `display`. Conference rooms and park orbits keep it in `name`. Give a name and the server puts it in the right field.

## What stays the same

- Passwords, codes, client secrets and setup links are never shown to the AI app.
- Every change, applied or refused, is logged.
- Approval does not depend on the AI model. A model can ask for the wrong thing, but it cannot skip the approval.
