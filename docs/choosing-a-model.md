# Which AI model to use with the Vodia MCP

Short answer: **use Claude Sonnet 5.5 for everyday work.** Switch to a bigger model only when you want the AI to build something, like a diagram, a live web page or an app.

```mermaid
flowchart TD
    A[What do you want to do?] --> B{Look things up or<br/>make a PBX change?}
    B -->|Yes| S[Sonnet 5.5<br/>everyday default]
    B -->|Only a quick lookup| H[Haiku 5.5<br/>cheapest and fastest]
    A --> C{Build a diagram,<br/>live web page or app?}
    C -->|Yes| O[Opus 5.5<br/>or another large model]
```

## Pick by job

| Job | Model | Why |
|---|---|---|
| Who is registered? Which extension dropped? What is 2001's time zone? | **Haiku 5.5** | Simple lookups. Cheapest and fastest |
| Create or change extensions, set values, tenants, setting cards, test runs, reports | **Sonnet 5.5** (recommended) | Follows the plan and approval steps correctly at a fair price |
| Build a diagram, a live HTML page, a dashboard or an app from PBX data | **Opus 5.5** (or another large model) | Writing and fixing a lot of code and layout is where a bigger model is worth the cost |

You can switch models in the middle of a chat in the app's model picker.

## Keep the cost down

- **Start a new chat for each job.** Every message sends the whole chat again, so a long chat costs more with each message.
- **Ask for one thing at a time.** "Set the time zone on 2001" costs far less than "test everything and fix what is broken".
- **Ask for a short list.** Long lists of extensions or call records use a lot of tokens. Ask for a tenant, a range, or the top 20.
- The AI app sends the list of Vodia tools with every message. That is a fixed cost on any model.

## Other AI apps

ChatGPT, Codex and Grok use their own model names. The same idea applies: use the mid-size everyday model for PBX work, and the largest model when you want it to build pages or apps.

| App | Setting cards | If there is no card |
|---|---|---|
| Claude, ChatGPT | Radio buttons with an Apply button | |
| Codex, Grok | Not shown | A numbered list. Reply with the number |

## Approvals do not depend on the model

A person approves every change on the Vodia MCP page, whichever model or app is used. A cheaper model can make a mistake in the request, but it cannot skip the approval.
