# OpenRCV

Ranked choice voting for screenings, showcases, festivals, pitch nights and anything else where a room picks its favorites.
People scan a QR on the projector, rank their top picks on their phone, and you reveal the results from last place to first.

It runs on Cloudflare's free plan: one Worker, its static files and one D1 database. Nothing runs when nobody votes, so a tool you use four times a year costs nothing the rest of the year.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/lovelacecreativeco/open-rcv)

> Publishing your own copy for others? Replace `lovelacecreativeco/open-rcv` in the button link above with your public repo. The button only works for public repos on github.com or gitlab.com.

| Default brand, on a phone | Same app, LACC Cinema & Television brand |
|---|---|
| ![OpenRCV ballot](docs/ballot-open.png) | ![LACC ballot](docs/ballot-lacc.png) |

The projector: the QR voters scan, and the reveal from last place to first.

![Voting screen on the projector](docs/screen-lacc.png)
![Results reveal on the projector](docs/reveal-lacc.png)

## What it does

- **Step-by-step ballot.** Pick a favorite, then the next, then review and send. Made for phones, works at 320 px.
- **Open or guarded voting, per poll.**
  - *Open:* scan the QR, one ballot per browser. Good for a class or a meetup.
  - *Guarded:* every voter needs a printed one-time code. Use it when cheating is likely.
- **Code books.** A stack of printable slips (code + QR) for one audience. One slip votes once in each poll that uses the book, so it works for day 1 and day 2.
- **Room checks.** These make voting from outside the room harder:
  - *Scan the screen:* the QR on the projector changes every 20 seconds, so a link pasted into a group chat stops working within a minute. A voter who can't scan gets a single-use **door code** from you.
  - *Room PIN:* a 4-digit number shown on the projector.
- **Ballot review.** Every ballot is listed with its time, code and phone number (`#7 ×3` flags one phone that sent three). A per-minute strip shows bursts. You can void and restore one ballot, a whole minute, everything from one QR, or every ballot without a code.
- **Real instant-runoff counting.**
  - One entry is eliminated per round.
  - Ties are broken by the earlier rounds first, then by a draw that is fixed by the poll, so counting again gives the same result.
  - Every tie-break shows in the round-by-round breakdown.
  - Places 1 to 5 come from re-running the count without the earlier winners.
- **Results when you say so.** Reveal them on a phone page, or on a projector view that shows places from last to first, one key press at a time.
- **Import winners.** Pull the top N from earlier polls into a final round.
- **CSV import and export.** Import entries, export the winners and every ballot.
- **A grace window.** A guarded voter who had the ballot open when you closed the poll still gets 90 seconds to send it.

## Set it up

You need a free Cloudflare account to put it online. You don't need one to try it on your own computer.

### Try it on your computer first

You need [Node](https://nodejs.org) 20 or newer.

```bash
git clone https://github.com/lovelacecreativeco/open-rcv.git
cd open-rcv
npm install
cp .dev.vars.example .dev.vars      # then open .dev.vars and set ADMIN_PASSWORD (10+ characters)
npm run demo                        # optional: one open poll with 8 entries
npm run dev
```

Open http://localhost:8787 to vote and http://localhost:8787/admin to run polls. `npm test` runs the tests.

### Put it online: the button (no terminal)

1. Click **Deploy to Cloudflare** at the top of this page and sign in to Cloudflare.
2. Cloudflare asks where to put your copy of the code. Pick your GitHub account and a name.
3. It asks for `ADMIN_PASSWORD`. Pick one of 10 characters or more. This is the organizer login.
4. Click **Deploy**. Cloudflare copies the repo, creates the D1 database, builds and deploys. It takes a minute or two.
5. Open the address it gives you (`https://open-rcv.<your-account>.workers.dev`), go to `/admin` and log in.
6. Open **Branding** in admin to add your name, logo and colors (see [Change the look](#change-the-look)).

From then on, every push to your copy deploys again.

### Put it online: the command line

```bash
npx wrangler login                     # opens a browser to sign in to Cloudflare
npx wrangler secret put ADMIN_PASSWORD # type the organizer password
npm run deploy
```

`npm run deploy` creates the D1 database the first time, brings it up to date (`migrations/`), then ships the Worker. Run it again after any change.

### Settings after it's live

| Setting | Where | What it does |
|---|---|---|
| `ADMIN_PASSWORD` | secret (dashboard: Worker → **Settings → Variables and Secrets**) | The main admin login, and the emergency key that always works. Until it's set, `/admin` explains how to set it. Faculty get their own logins, see [Accounts and passkeys](#accounts-and-passkeys). |
| `BRAND` | variable (dashboard: Worker → **Settings → Variables and Secrets**) | Which folder in `brands/` dresses the site, for example `lacc`. Blank means `open`. |
| `PUBLIC_URL` | variable (dashboard) | The address slips and the projector QR point to, for example `https://vote.example.edu`. Blank means the address you opened admin at. |
| `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `SUPER_ADMINS` | variables (dashboard), optional | Sign-in through Cloudflare Access, with no passwords to hand out. See [Sign in with Cloudflare Access](#sign-in-with-cloudflare-access). |
| Time zone | admin **Branding** page, or `timeZone` in `brand.json` | Times on receipts and admin pages. |
| `OPEN_NETWORK_LIMIT` | `wrangler.jsonc` vars | Optional cap on ballots per network per minute in Open mode. Off (`"0"`) by default. See [What it can't stop](#what-it-cant-stop). |
| `SECRET_KEY` | secret, optional | Signs cookies. When it isn't set, the app makes one on first run and keeps it in D1. |

Set the dashboard variables as type **Text**, not in `wrangler.jsonc`. `wrangler.jsonc` has `"keep_vars": true`, so a deploy (from `npm run deploy` or from a push) keeps them. That way your copy can deploy straight from this repo, or from your own copy of it, and still keep its own brand, address and sign-in.

Want your own domain? In the Cloudflare dashboard open the Worker, then **Settings → Domains & Routes**, then set `PUBLIC_URL` to match.

## Accounts and passkeys

The main admin signs in with `ADMIN_PASSWORD`. Everyone else gets their own login.

1. As admin, open **Accounts** and add a person with their name and email. Pick **Faculty** or **Admin**.
2. The page shows a one-time passcode, like `K7QM-4XHP-R2TW`. It shows only once. Give it to them with the login address.
3. They sign in with their email and the passcode, and must pick their own password before anything else opens.
4. On **Your account** they can add passkeys (Face ID, Touch ID, Windows Hello, a phone or a security key). After that, **Sign in with a passkey** needs no email or password.

What each role sees:

| | Faculty | Admin |
|---|---|---|
| Polls and code books | only the ones they made | all of them, with who made each |
| Branding and Accounts | no | yes |

**Locked out?** On **Accounts**, open **Manage** and choose **Reset login**. It makes a new passcode and signs the person out on every device. Tick the box to remove their passkeys too, for a lost phone. **Turn off** stops someone signing in without touching their polls. **Delete** moves their polls and code books to the main admin.

The main admin can add passkeys from **Account** too. `ADMIN_PASSWORD` keeps working either way, so keep it somewhere safe.

Good to know:

- **Passkeys belong to one web address.** A passkey made on `rcv.example.workers.dev` won't work on `vote.example.edu`. Set up your final domain before people add passkeys, or they'll add them again after the move.
- Ten wrong passwords for one account lock it for 10 minutes, except on a laptop that has signed in to that account before. A reset clears the lock.
- Logging out, or changing a password, signs that person out everywhere. It doesn't touch anyone else.
- Polls made before accounts existed belong to the main admin.

## Sign in with Cloudflare Access

Instead of handing out passcodes, you can let organizers sign in with an account they already have: a school Google or Microsoft account, or a one-time code sent to their email. Cloudflare Access runs the sign-in in front of `/admin`, so you never send anyone a password. It's part of Cloudflare Zero Trust, which is free for up to 50 users.

When it's on:

- A person who gets through Access is signed in to the account with their email. The first time they sign in, the account is made for them as **Faculty**. Emails in `SUPER_ADMINS` are made, or raised to, **Admin**.
- Everything in [Accounts and passkeys](#accounts-and-passkeys) still applies. Faculty see only their own polls, and admins can change roles, **Turn off** someone or delete an account. A turned-off account stays out even if Access lets the person through.
- You can still add people on **Accounts** first, for example to set their name or make them an admin. With Access they don't need the passcode: they just sign in.
- Voters don't sign in. Access covers `/admin` only.
- `ADMIN_PASSWORD` is optional with Access on. If it's set, it still works as the emergency key.

### Turn it on

You need the site on your own domain, for example `vote.example.edu`. Don't put Access on the whole `workers.dev` address: voters would have to sign in too. Turn the `workers.dev` address off under **Settings → Domains & Routes**.

1. **Open Zero Trust.** In the Cloudflare dashboard open **Zero Trust**. The first time, pick a team name and the Free plan. Your team domain is `<team-name>.cloudflareaccess.com`.
2. **Choose how people sign in.** Under **Settings → Authentication**, **One-time PIN** (a code by email) is on already. To use school accounts, add Google Workspace or Microsoft Entra ID there.
3. **Add the application.** Go to **Access → Applications → Add an application → Self-hosted and private → Public DNS**. Add two public hostnames: your domain with path `admin`, and your domain with path `admin/*`. A session duration of a day or a week is a good fit: someone you remove keeps access until their session ends.
4. **Say who may sign in.** Add a policy with action **Allow**. Include their **Emails**, **Emails ending in** your school's domain, or an Access list you keep under **Reusable components → Lists**. Use **Test policies** to check one professor gets in.
5. **Copy the audience tag** (**Application Audience (AUD) Tag**) from the application's settings.
6. **Tell the app.** On the Worker, under **Settings → Variables and Secrets**, add three variables of type Text:
   - `ACCESS_TEAM_DOMAIN`: for example `your-team.cloudflareaccess.com`
   - `ACCESS_AUD`: the tag you copied
   - `SUPER_ADMINS`: the admins' emails, separated by commas
7. **Check it.** Open `/admin` in a private window. Cloudflare asks you to sign in, then the app opens with your account.

### How it stays safe

The Worker checks each sign-in itself, not just Cloudflare's sign-in page. Access sends a signed token with every request. The app checks its signature against your team's public keys, plus its audience tag, issuer and expiry. Without a valid token, `/admin` falls back to the normal login, so a missing Access policy, or the `workers.dev` address, never lets someone in as another person. The public keys are fetched from your team domain about once an hour. That's the only call the Worker makes to another server.

## Change the look

There are two ways. Most people only need the first.

### From admin, no code

Log in and open **Admin → Branding**. You can change:

- **Logo:** upload an SVG, PNG, JPG or WebP (up to 256 KB). It shows in the header, on the projector, on printed slips and as the tab icon.
- **Names and links:** the name in the header, the line under it, a tagline, the footer link, the time zone.
- **Colors:** dark or light background, card and button corners, and all 15 colors, with a live preview as you pick. The page warns when a text color is hard to read on its background.
- **Type:** headline and body fonts, a Google Fonts stylesheet link, all-caps headlines, film grain.
- **Words:** what you call things ("film" or "song", "student" or "guest") and the labels of the five optional fields. The CSV template follows them.
- **Copy:** the line above the poll title, the thank-you headline and the footer text.

Changes show for everyone as soon as you save. There's nothing to redeploy. They are stored in your D1 database, so they survive updates and redeploys. **Reset to the folder brand** at the bottom of the page undoes all of them.

Under the hood, the Branding page only stores what you changed. Everything else comes from the brand folder below.

### From a brand folder, in code

Use a brand folder when you want your look kept in git, want CSS the Branding page doesn't offer, or run several deployments with different looks.

1. Copy `brands/open` to `brands/yourname`.
2. Edit `brands/yourname/brand.json`. **[brands/README.md](brands/README.md) explains every key and exactly what each color paints.**
3. Replace `brands/yourname/logo.svg` with your mark.
4. Optional: add CSS to `brands/yourname/theme.css`. It loads after the shared styles.
5. Check it with `npm run dev` and `?brand=yourname`, then push or run `npm run deploy`. Then set the Worker's `BRAND` variable to `yourname` in the dashboard (see [Settings after it's live](#settings-after-its-live)).

New folders are picked up on their own. On your own computer, add `?brand=yourname` to any page to compare brands without changing anything.

A brand folder can also do a few things the Branding page can't: fixed colors per category, sample rows for the CSV template, the mono font, and headline weight and letter spacing.

If you use both, the Branding page wins for any setting you changed there.

### Brands that ship

- **`open`:** the neutral default. Ballot-paper colors and system fonts, with nothing to load.
- **`lacc`:** LACC Cinema & Television in the lacccinematv.com look. Set the Worker's `BRAND` variable to `lacc` to use it. It doubles as an example of a dark, condensed, uppercase brand with category colors.

## Keep your copy up to date

The Deploy button makes a copy of this repo, not a fork. To pull in later fixes:

```bash
git remote add upstream https://github.com/lovelacecreativeco/open-rcv.git   # once
git pull upstream main
git push                                                                     # deploys
```

Branding done on the admin page lives in your database, not in the code, so it never conflicts with an update. A brand folder of your own is a new folder, so it doesn't conflict either.

## Free plan limits, and what that means

Cloudflare's free plan allows 100,000 Worker requests a day and 10 ms of CPU time per request. D1 allows 5 million rows read and 100,000 rows written a day.

- A voter uses about 5 Worker requests to vote (static files like CSS and the ballot script are free and don't count). The thank-you page then checks for results every 45 seconds, for up to 20 minutes: about 25 more. A 300-person showcase uses around 10,000 requests in all.
- Counting 300 ballots across 40 entries, all five places, takes about 1.5 ms (`npm run bench`).
- The voting screen checks for updates every 5 seconds while voting is open (about 720 requests an hour), every 20 seconds otherwise, and stops once results are published.
- An admin page left open on a running poll refreshes every 8 seconds. It pauses while the tab is hidden and stops after 30 minutes without activity, so a forgotten tab can't use up the day's database reads.
- At 300 ballots and 40 entries, the public results page is about 12 KB. Each place's round-by-round count loads on its own, and long counts fold their early rounds into one line each.
- Limits reset at midnight UTC. Past a limit, requests fail until the reset.

## What it can't stop

- In **Open** mode, one person can vote again from a private window or a second phone, and a script can send many ballots. That isn't flagged, though bursts show in the per-minute strip. For a poll on the open internet you can cap ballots per network per minute with `OPEN_NETWORK_LIMIT` in `wrangler.jsonc` (for example `"120"`). It's off by default, because a whole room on one WiFi counts as one network. A refused voter keeps their picks and is asked to send again, and admin shows how many were turned away. A script that switches networks gets past it. Use **Guarded** mode when the result matters.
- **Room PIN** can be texted to a friend, and it only slows down remote guessing (a phone is locked out after 10 wrong tries, but a script can use fresh browsers).
- **Scan the screen:** one scanned link works for about a minute after it leaves the screen, and in that minute it can be reused from private windows. The Ballots list counts ballots per QR, and **Void these** removes a batch from one QR.
- One deployment has one organizer password. There are no user accounts.
- Slips are only as secret as the paper they're printed on.

## How it's built

| Part | What |
|---|---|
| Server | [Hono](https://hono.dev) on Cloudflare Workers, pages rendered with hono/jsx |
| Data | Cloudflare D1 (SQLite). Schema in `migrations/` |
| Counting | `src/tally.ts`, pure functions, tested against hand-worked counts |
| Ballot | `public/ballot.js`, no framework |
| QR codes | `public/vendor/qrcode.js` (qrcode-generator, MIT), bundled with the app, so no CDN calls |
| Tests | vitest with the Workers runtime and a local D1 |

Where things are: `src/routes/voter.tsx` (voting), `src/routes/admin.tsx` (organizer), `src/brand.ts` and `src/brand-ui.ts` (brand folders and the Branding page), `src/guards.ts` (codes, PIN, scan, rate limits), `src/accounts.ts` and `src/webauthn.ts` (logins, who sees what, passkeys checked with WebCrypto and no library), `src/access.ts` (Cloudflare Access sign-in), `src/views/` (pages), `public/` (CSS and browser scripts).

## License

GPL v2, the same as the app it was ported from. See `LICENSE`.

## Moving over from the Docker version

If you ran the earlier Docker/Flask Film RCV, you can bring its polls, films, code books and ballots along. Ids are kept, so results stay the same:

```bash
# on the Docker host: export the old database as JSON
docker compose exec -T db psql -U rcv -d rcvdb -At -c "$(node scripts/import-flask.mjs --print-query)" > flask.json
# anywhere with this repo: turn it into SQL and load it into the new, empty D1 database
node scripts/import-flask.mjs flask.json > flask.sql
npx wrangler d1 execute DB --remote --file flask.sql
```

Try it with `--local` first. Run it once, on an empty database.
