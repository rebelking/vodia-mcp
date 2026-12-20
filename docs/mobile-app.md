# Vodia MCP phone app (iPhone and Android)

The app lives in `mobile/`. It is a small native shell around each server's own setup page:

1. The first screen asks for **your server address** (for example `mcp.example.com`). It checks the server answers, remembers it on the phone, and opens that server's setup page inside the app.
2. Next time the app opens straight to that server. **Switch server** in the setup page's left menu goes back to the first screen.
3. Everything else (sign-in, approvals, updates, history) is the server's own setup page, so the app never needs updating when the server changes.

One app in the App Store and Play Store works for every reseller's own server.

## Building on GitHub

The **Phone app** workflow (`.github/workflows/mobile.yml`) runs on every push to `main` or `mobile-app` that touches `mobile/`, or by hand from the repo's **Actions** tab.

Without any secrets it makes test builds:

- **Android**: an installable APK. Download it from the run page under *Artifacts*, copy it to an Android phone and open it.
- **iPhone**: a simulator build, which proves the app compiles. Real iPhones need the signed build below.

### Signed store builds

Add these in **Settings > Secrets and variables > Actions**. They come from Vodia's developer accounts.

**Google Play** (Vodia's Play Console account):

| Secret | What it is |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | The upload keystore (`.jks`), base64-encoded |
| `ANDROID_KEYSTORE_PASSWORD` | Its password |
| `ANDROID_KEY_ALIAS` | The key's alias |
| `ANDROID_KEY_PASSWORD` | The key's password |

The run then also makes a signed `.aab` to upload in the Play Console.

**Apple App Store** (Vodia's Apple Developer account, $99 a year):

| Secret | What it is |
|---|---|
| `APPLE_TEAM_ID` | Vodia's team ID |
| `IOS_DIST_CERT_P12_BASE64` | An Apple Distribution certificate (`.p12`), base64-encoded |
| `IOS_DIST_CERT_PASSWORD` | Its password |
| `IOS_PROVISIONING_PROFILE_BASE64` | An App Store provisioning profile for `com.vodia.mcp`, base64-encoded |
| `APP_STORE_CONNECT_KEY_ID`, `APP_STORE_CONNECT_ISSUER_ID`, `APP_STORE_CONNECT_KEY_P8` | An App Store Connect API key |

The run then uploads the build to **TestFlight**. From there it is tested on real iPhones and submitted for review in App Store Connect.

Before the first upload, create the app record in App Store Connect with the bundle ID `com.vodia.mcp`.

## Building on your own computer

Needs Node.js 24. For Android, Android Studio; for iPhone, a Mac with Xcode.

```
cd mobile
npm ci
npm run add:android      # then: npx cap open android
npm run add:ios          # Mac only; then: npx cap open ios
```

## Known limits of version 1

- **Passkeys**: iPhone and Android only let an app use passkeys for web addresses the app is registered for, and every reseller's server has its own address. In the app, sign in with password and authenticator code. Passkeys keep working in the browser and in the home-screen version.
- **Notifications**: real phone notifications from a store app need one shared push service run by Vodia, because the Apple and Google push keys belong to Vodia and can't be put on every reseller's server. Until that exists, the app relies on the approval email. The home-screen version of the setup page can already do notifications on its own.
