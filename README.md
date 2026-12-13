# BookNest — Private Messaging

BookNest is being rebuilt as a mobile-friendly, private one-to-one messaging website.

## Current build

- Sign up and sign in with email/password through Supabase Auth.
- Username profile created at signup.
- One-time invitation links that expire after 24 hours.
- Private one-to-one conversations.
- Real-time text messages.
- Row Level Security policies restrict conversation and message access to members.

## Setup required before the chat works

1. Create a free project at https://supabase.com/.
2. In Supabase, open **SQL Editor → New query**.
3. Open `supabase/schema.sql` in this repository, copy the complete SQL, paste it into the SQL Editor, and run it.
4. In Supabase, open **Project Settings → API** (or **Data API**) and copy the **Project URL** and the **anon / publishable key**.
5. Open the BookNest website, enter those two public connection values, and choose **Connect BookNest**.
6. Create an account with a username, email and password. If email confirmation is enabled, confirm the email before signing in.

Only use the public anon/publishable key in the website. **Never put the service-role key or database password in the website.**

## Message retention (7 days)

Messages are deleted 7 days after they were sent, or earlier if the message has its own expiry. Photos, videos and voice notes are removed from Storage first. Uploads are refused while the media bucket is above 900 MB.

One-time setup:

1. In the SQL Editor, run `supabase/media-retention.sql` after `supabase/schema.sql`.
2. Deploy `supabase/functions/media-retention/index.ts` as a function named `media-retention` with JWT verification off: `supabase functions deploy media-retention --no-verify-jwt`.
3. Set the function secret `CRON_SECRET` to a long random string: `supabase secrets set CRON_SECRET=...`.
4. In GitHub → Settings → Secrets and variables → Actions, add `RETENTION_URL` (`https://<project-ref>.supabase.co/functions/v1/media-retention`) and `CRON_SECRET` (the same value as in step 3).
5. Run the **BookNest media retention** workflow once from the Actions tab and check its output. It runs hourly after that.
6. Check the size calculation: run `select public.booknest_media_usage_bytes();` in the SQL Editor and compare it with the storage usage on the Supabase dashboard. If it shows 0 while files exist, object metadata has no `size` key, and the upload guard will not stop anything. Supabase's own 1 GB limit still applies.

Do not put `CRON_SECRET` or the service-role key in the repository or in `index.html`.

## Security fixes (recovery codes and profile privacy)

Run this after `supabase/schema.sql` (and after `media-retention.sql` on a fresh setup):

1. In the SQL Editor, run `supabase/security-recovery-profiles.sql`. It is safe to run again.
2. Deploy the `index.html` change. The app calls `booknest_recover_account_v2`, which exists only after step 1.

What it changes:
- New recovery codes must be 8 to 64 characters. Codes that already exist keep working until the user changes them.
- After 5 wrong codes for a username, recovery for that username is locked for 15 minutes.
- A profile is visible only to its owner and to people who share a chat with them.

Do not run `supabase/recovery-fix.sql` again. It restores the old recovery function with no attempt limit. Re-running `schema.sql` also restores the old profile policy, so run `security-recovery-profiles.sql` again after it.

## Chat lock

Run this after `supabase/security-recovery-profiles.sql`:

1. In the SQL Editor, run `supabase/chat-lock.sql`. It is safe to run again.
2. If `chat-lock.sql` was already run before the recovery fix, also run `supabase/chat-lock-recovery-fix.sql`. Without it, account recovery fails for users who have a chat lock. Fresh installs do not need it.
3. Deploy the `index.html` change.

How it works:
- In a chat, open the other person's name, then tap **Lock this chat** and set a password (4 to 32 characters).
- A locked chat disappears from the chat list. To open it, type its password in **Search conversations** and press Enter. Only that visit unlocks it.
- Opening the website again locks it again. Unlocks are kept in memory and never saved.
- 5 wrong passwords lock password checks for 10 minutes.

## Deployment note

The website source is in `index.html`. The Supabase database setup is in `supabase/schema.sql`. If the site was deployed by manually uploading files to Netlify, upload the updated `index.html` again to publish this new version.

## Planned next features

- Photo and video sharing through private storage.
- Disappearing messages and optional conversation expiry.
- Stronger privacy controls and a polished installable mobile experience.

The current version is the first working foundation. Media sharing and disappearing-message controls are not implemented yet.

## Join code

Run this after `supabase/security-recovery-profiles.sql` and `supabase/chat-lock-recovery-fix.sql` (if you ran `chat-lock.sql` earlier).

1. In the SQL Editor, run `supabase/join-code.sql`. It is safe to run again.
2. First setup only: claim ownership and set the first code in the SQL Editor, never in chat. Use exactly 6 digits:
   `select public.booknest_set_join_code('your_username', 'your-6-digit-code');`
   Anyone in the app could otherwise try to claim it, so this step is done by you.
3. Deploy the `index.html` change.

After that, change the code from the app: the **Permanent link code** button in the sidebar. It only appears for the owner account. The popup also shows the permanent link, with a copy button.

How it works:
- Someone who opens the site with no chats sees a box to enter the code. A correct code connects them with you, and their chat appears in their list.
- Each device that enters the code gets its own chat. After joining, the app asks them to save a recovery code, so they can come back on a new phone without the code.
- 5 wrong codes lock all code tries for 10 minutes. The lock is shared by everyone, because each new visitor gets a new anonymous session.
- Changing the code only affects new joins. Existing chats stay.
- The same screen has **Recover old account** (username and recovery code). It restores the whole old account, chats included, without the join code. Use it on a new phone when the old one is gone.
