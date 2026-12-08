# BookNest Android

This folder contains the first Android app build for BookNest.

- Native Android launcher/activity and Compose app shell.
- Loads the existing BookNest GitHub Pages client inside Android WebView so the same Supabase backend, invite flow, and current messaging features remain compatible.
- Android WebView storage persists the anonymous Supabase session on this device.
- Gallery image selection is bridged to the web client.
- APK builds automatically through GitHub Actions.

## Build
Run the **Build BookNest Android APK** workflow from the Actions tab. Download the `BookNest-Android-APK` artifact and extract `app-debug.apk`.

## Important
This is the first installable Android shell, not yet a fully ported native chat client. Messaging UI still runs from the website inside WebView. Native chat screens, push notifications (FCM), and native media/audio flows are planned follow-up work. Website remains independently usable in Chrome.
