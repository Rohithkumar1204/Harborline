# Harborline social publishing backend

This folder contains the single-file Harborline interface and a Python standard-library server. The backend keeps OAuth tokens and app secrets out of `index.html`.

## Run locally

1. Copy `.env.example` to `.env`.
2. Set `HARBORLINE_ADMIN_EMAIL` and a private `HARBORLINE_ADMIN_PASSWORD` of at least 16 characters.
3. For password-reset emails, set `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_USER` to the Gmail address, and `SMTP_PASSWORD` to a Google App Password. Keep `.env` private.
4. Add the credentials for the platforms you want to enable.
5. Start the server from this folder:

   ```powershell
   python server.py
   ```

6. Open `http://localhost:8000` and sign in with the configured admin email and password.

The backend uses only Python's standard library. `PORT` is read from the environment for hosting platforms.

Run the provider-payload tests without posting to real accounts:

```powershell
python -m unittest
```

## Platform setup

- **LinkedIn:** Create a LinkedIn developer app, enable the required sign-in and share permissions (including `w_member_social`), and register `PUBLIC_BASE_URL/oauth/callback/linkedin`. `LINKEDIN_API_VERSION` must be a supported `YYYYMM` version.
- **Facebook:** Configure a Meta app with Facebook Login and the required Page permissions, including `pages_show_list`, `pages_read_engagement`, and `pages_manage_posts`. Register `PUBLIC_BASE_URL/oauth/callback/facebook`.
- **Instagram:** Use a professional Instagram account connected to a Facebook Page. Enable the Instagram publishing permissions and register `PUBLIC_BASE_URL/oauth/callback/instagram`. Publishing requires a publicly accessible HTTPS image URL. Meta may require app review and Page authorization.
- **WhatsApp:** Configure WhatsApp Cloud API server-side values. Set the phone-number ID, access token, and an approved marketing template with one body-text placeholder (`{{1}}`). Only publish to a recipient who has opted in.

The provider app must approve the requested permissions. OAuth callbacks must exactly match the callback URLs registered with each provider. Set `PUBLIC_BASE_URL` to the browser-facing HTTPS origin and register those HTTPS callback URLs.

## Deploy to Render

The `render.yaml` blueprint starts this Python server and prompts for private credentials. For the Netlify frontend, the root `_redirects` file proxies API and OAuth routes to Render, and `PUBLIC_BASE_URL` must be the Netlify origin. If using Render directly, set it to the Render service's HTTPS origin. Register the provider callback URLs shown above.

## Current limits

- This is a single-admin preview, not a multi-user production service.
- Login sessions and OAuth tokens are held in server memory. Restarting the process signs out users and requires social accounts to be connected again.
- Campaign drafts are stored in the current browser's local storage; they are not synced between devices.
- The HTML demo login still works when the page is opened directly as a `file://` URL, but social publishing requires opening the site through this backend.
- Provider account approval, paid messaging rules, recipient consent, and platform API limits remain in effect. WhatsApp requires an approved message template for marketing messages.
