# Tribal TV Admin

A mobile-friendly web console for managing the **built-in IPTV channel catalogue**
stored in Supabase. Sign in with an administrator account and manage:

- **Categories** — add, rename, reorder, activate/deactivate, delete when empty
- **Channels** — name, category, logo (upload or https URL), country, language, EPG ID
  (`tvg-id`), display order, active/inactive, search and filters
- **Streams** — several per channel: HLS / DASH / progressive, priority (0 = primary,
  higher = backups), enable/disable, per-stream User-Agent, Referer and Origin
- **Activity log** — read-only audit trail with previous and updated values
- **Overview** — live totals, catalogue version and last update

It talks to Supabase directly with the **publishable key** and your signed-in
session. Row Level Security in the database is the real enforcement. There is no
server code and no service-role key anywhere in this project.

## Requirements

- Node.js 22.12 or newer
- A Supabase project with the Tribal TV migrations applied (see below)

## Environment variables

Create `.env.local` (never commit it) from `.env.example`:

| Variable | Value |
|---|---|
| `VITE_SUPABASE_URL` | `https://<project-ref>.supabase.co` |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | the `sb_publishable_…` key |

Never put a service-role key, a `sb_secret_…` key, a TMDB key or any provider
credential in a `VITE_*` variable: everything prefixed `VITE_` is shipped to the browser.

## Run, test, build

```bash
npm install          # commit the generated package-lock.json
npm run dev          # local development
npm test             # unit tests for validation, ordering, audit diff, error messages
npm run typecheck    # strict TypeScript check
npm run build        # production build into dist/
```

## Database prerequisites

Apply the SQL files in `supabase/migrations/` with the Supabase CLI
(`supabase db push`), in timestamp order:

| Migration | Purpose |
|---|---|
| `20261104074641_phase1_iptv_catalogue.sql` | tables, RLS, audit, versioning |
| `20261104125828_add_admin_access_probe_rpc.sql` | `public.is_current_user_admin()` |
| `20261104130240_restrict_admin_access_rpc_execute.sql` | removes `service_role` execute |
| `20261106090000_channel_logos_bucket.sql` | **logo bucket and policies (apply before deploying this version)** |

The first three are already applied to project `jigzoerxsbumpijksveo`. Logo upload
will show "the channel-logos storage bucket does not exist yet" until the fourth is applied.

## Creating an administrator

There is no sign-up screen and nobody can promote themselves.

1. Supabase Dashboard → **Authentication → Users → Add user**: enter email and a strong
   password (tick *Auto Confirm User*).
2. As the **database owner** (Supabase SQL Editor), run:
   ```sql
   insert into public.admin_users (user_id, note)
   select id, 'administrator'
   from auth.users
   where email = 'YOUR_ADMIN_EMAIL';
   ```
3. Sign in to the console. Only accounts in `public.admin_users` get past the check.

## Supabase Auth settings to review (dashboard only)

- **Disable "Allow new users to sign up"** (Authentication → Sign In / Providers).
  The console has no sign-up form, but without this switch anyone could still create a
  non-admin account through the API. Non-admins cannot read or change anything
  sensitive, but there is no reason to allow it.
- Enable **leaked password protection**.
- Add your deployed site URL as the **Site URL** and a **Redirect URL**.

## Using the console

1. **Categories → Add category.** Every channel needs one.
2. **Channels → Add channel.** Fill the details and save; the *Streams* tab then opens.
3. **Add stream.** Priority `0` is the primary; add backups as `1`, `2`, … Use the ↑/↓
   buttons to reorder. Disabled streams are ignored by the app.
4. Prefer **deactivating** a channel or stream over deleting it. Deleting a category is
   only possible when it has no channels.

The Android app picks up changes on its next catalogue refresh (it compares the
catalogue version shown on the Overview page). See `docs/android-catalogue-api.md`.

## Hosting

Not implemented, and the shape is still open. `BACKEND_INTEGRATION_PLAN.md` §16
specifies a **Cloudflare Worker** serving one static page behind **Cloudflare Access**,
explicitly with no framework and no build step.

This dashboard does not match that today. It is a Vite app — `npm install`,
`npm run build`, output in `dist/` — and its subject is the **IPTV catalogue**
(categories, channels, streams). §16's Worker is the **VOD operator dashboard**
(revoke / restore / flag / status over `vod_admin_audit`). Different surfaces.

So either this panel stays a build and is hosted somewhere, or its function folds into
the Worker and the build disappears. No deploy workflow exists until that is chosen;
`vercel.json` and `.github/workflows/deploy-pages.yml` were removed rather than left to
run and fail.

Two things those files carried, with no replacement yet:

- **Security headers.** `vercel.json` set no-sniff, no-framing, no-indexing, a strict
  referrer policy and a report-only CSP. Cloudflare does this with a `_headers` file,
  which is not written.
- **Build-time environment.** Vite bakes `VITE_*` into the bundle, so any host still
  needs `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` at build time.

## Troubleshooting

| Message | Likely cause |
|---|---|
| "…was refused. Your session may have expired, or this account is not an administrator" | Signed out, or the user is not in `admin_users` |
| "the channel-logos storage bucket does not exist yet" | Apply `20261106090000_channel_logos_bucket.sql` |
| "that value already exists" | Duplicate slug, or the same stream URL on the same channel |
| "a category that still has channels" | Move or deactivate its channels first |
| "credential-like parameter" | The URL has `token=`, `key=`, `sig=` … which must not be stored in public stream data |
