# Email alerts

Get a short email when something needs your eye. You use your own mail server. Nothing is sent until you set it up and press **Save**.

## Set it up

1. Open the setup page and choose **Alerts** in the menu.
2. Fill in your mail server, port, security (STARTTLS, SSL or none), username and password, the From address, and who gets the emails (up to 10).
3. Press **Save**. It asks for your passkey or password, because this decides where alerts go.
4. Press **Send a test email**.

The password is stored encrypted on the server. It is never shown again, and no AI app can read it.

## What gets sent

| Email | When | Default |
|---|---|---|
| **Daily summary** | Once a day, after the hour you choose (server time). Lists every change made that day, with time and who. Not sent on days without changes. | On |
| **Dangerous switch** | A risky kind of change is allowed, or stops asking first. Sent right away. | On |
| **Timer ran out** | A time limit under AI permissions ended. Sent right away. | Off |

Changes are never emailed one by one, so a busy day is still one email. At most 10 other emails go out per hour.

## What is never in an email

Approval links, passwords, codes, setup links, and PBX secrets. An email only says what happened, who did it and when.

## If a test fails

The page shows a short reason (wrong password, server not found, refused connection, secure connection failed). Check the server name, the port and the security choice. Port 587 usually means STARTTLS, port 465 means SSL.
