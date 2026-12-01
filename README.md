<p align="center">
  <img src="public/images/kfs-logo-transparent.png" alt="KFS - KIIT Film Society Logo" width="180" />
</p>

<h1 align="center">KFS: KIIT Film Society Platform</h1>

<p align="center">
  <b>Version 26.1.1</b> &nbsp;|&nbsp; Node.js + Express &nbsp;|&nbsp; Supabase (PostgreSQL) &nbsp;|&nbsp; Cloudinary &nbsp;|&nbsp; Vanilla JS SPA
</p>

<p align="center">
  <i>The official website, member portal, admin control panel, event and payment system of the KIIT Film Society.</i>
</p>

---

## Table of Contents

1. [Overview](#1-overview)
2. [Release Summary: Version 26.1.1](#2-release-summary-version-2611)
3. [System Architecture](#3-system-architecture)
4. [Technology Stack](#4-technology-stack)
5. [Project Structure](#5-project-structure)
6. [Feature Catalogue](#6-feature-catalogue)
7. [Use Cases by Persona](#7-use-cases-by-persona)
8. [Database Reference](#8-database-reference)
9. [Configuration Reference](#9-configuration-reference)
10. [API Reference Summary](#10-api-reference-summary)
11. [Security Model](#11-security-model)
12. [Bug Fixes and Changelog](#12-bug-fixes-and-changelog)
13. [Setup and Deployment](#13-setup-and-deployment)
14. [Operations and Maintenance](#14-operations-and-maintenance)
15. [Known Limitations and Notes](#15-known-limitations-and-notes)
16. [Credits](#16-credits)

---

## 1. Overview

KFS is a full-stack platform built for one student film society. It serves four audiences from a single codebase and a single deployment:

| Audience | Entry point | What they do |
|---|---|---|
| Visitors and the public | `/` and its sub-pages | Browse films, events, blogs, members, archives and donate |
| Registered members | `/membersaccess` and `/social-strand` | Sign in, manage a profile, post work, chat, network |
| Society admins | `/admin` | Run events, films, blogs, members, forms, emails and analytics |
| Master admin | `/admin` (master role) | Manage admin accounts, permissions, payments and the activity log |

The entire public frontend lives in one file, `public/index.html`, with logic in `public/app.js`. The server exposes roughly 438 route handlers from `server.js`. There is no frontend framework and no build step.

### Key facts at a glance

| Item | Value |
|---|---|
| Product | KFS (KIIT Film Society) Platform |
| Current version | 26.1.1 |
| Runtime | Node.js 18 or later (`engines.node >= 18.0.0`) |
| Primary database | Supabase (hosted PostgreSQL) |
| Media storage | Cloudinary (`kfs-media/` folder tree) |
| Hosting target | Render (see `render.yaml`) |
| Approximate route handlers | 438 (about 309 under `/api/*`) |
| Database tables referenced by code | About 90 |
| Admin permission sections | 15 |
| Commits in repository history | About 780 |
| Languages in use | JavaScript (client and server), HTML, CSS, SQL |

---

## 2. Release Summary: Version 26.1.1

Version **26.1.1** is the current release of the KFS platform. The table below summarises what this release line covers, based on the code in this repository.

| Area | Status in 26.1.1 |
|---|---|
| Public website (home, films, events, blog, members, archive) | Stable |
| Event registration with QR tickets (PDF and email) | Stable |
| Donations via Razorpay and KFS Pay (UPI QR) | Stable |
| Member portal with Google sign-in, 2FA and password reset | Stable |
| Social Strand feed, Network and Studio | Stable |
| End-to-end encrypted direct messages and group chats | Stable |
| Moderation ladder, reports, ban appeals and grievances | Stable |
| Live Sheets (Responses Pro) with shareable read-only links | Stable |
| Attendance sessions and QR scanner | Stable |
| Admin panel with section-level permissions | Stable |
| Master admin with activity undo | Stable |

### Version note

The version string in `package.json` still reads `1.0.0`, and the header comment of `server.js` refers to the internal server revision `v1.17.9` (security release) and `v1.17.10` (SVG upload removal). The public product version for this document is **26.1.1**. Keep `package.json` in sync with the release number when tagging.

---

## 3. System Architecture

### 3.1 High-level component map

```mermaid
flowchart LR
    subgraph Clients
        V[Visitor browser<br/>index.html + app.js]
        M[Member browser<br/>membersaccess + Social Strand]
        A[Admin browser<br/>/admin panel]
        S[Scanner device<br/>/scanner]
    end

    subgraph Server [Node.js + Express - server.js]
        MW[Middleware<br/>helmet, rate limits, auth, logging]
        API[REST API<br/>about 309 /api routes]
        SSR[SEO and share pages<br/>/blog, /films, /events, /og/*]
        KP[KFS Pay gateway<br/>/kfspay]
        ADA[admin-analytics.js<br/>analytics and trust and safety]
    end

    subgraph External
        DB[(Supabase PostgreSQL)]
        CDN[Cloudinary CDN]
        BR[Brevo email API]
        RZ[Razorpay API]
        GS[Google Sheets and Google Sign-In]
    end

    V --> MW
    M --> MW
    A --> MW
    S --> MW
    MW --> API
    MW --> SSR
    MW --> KP
    API --> ADA
    API --> DB
    API --> CDN
    API --> BR
    API --> RZ
    API --> GS
    KP --> DB
```

### 3.2 Request lifecycle

```mermaid
flowchart TD
    R[Incoming request] --> H[helmet security headers]
    H --> L[Structured access log]
    L --> RL{Rate limiter<br/>matches route?}
    RL -- over limit --> E429[HTTP 429 Too Many Requests]
    RL -- ok --> AU{Route needs auth?}
    AU -- admin --> JA[JWT check, 15 minute access token]
    AU -- member --> JM[Member JWT check, separate secret]
    AU -- public --> PC[Public cache lookup]
    JA --> SEC{Section permission<br/>or master role?}
    JM --> SUSP{Account suspended<br/>or muted?}
    SEC -- denied --> E403[HTTP 403 Forbidden]
    SUSP -- blocked --> E403
    SEC -- allowed --> H2[Route handler]
    SUSP -- allowed --> H2
    PC --> H2
    H2 --> OUT[JSON response or HTML page]
```

### 3.3 Layers

| Layer | Responsibility | Where it lives |
|---|---|---|
| Presentation | Single-page UI, modals, admin screens, member portal | `public/index.html`, `public/app.js`, `public/membersaccess.html`, `public/membersaccess.js` |
| Realtime helpers | Live sheet engine, live refresh | `/sheet-view.js`, `/live-sheet.js` served by `server.js` |
| API | Every data read and write | `server.js` |
| Analytics and trust | Engagement metrics, moderation analytics | `admin-analytics.js` (mounted into `server.js`) |
| Payments | Built-in UPI gateway | `kfspay/gateway.js`, `kfspay/app.html`, `public/kfspay.js`, `public/kfspay-qr.js` |
| Data | Relational storage | Supabase PostgreSQL |
| Media | Image and video storage and CDN | Cloudinary |
| Email | Transactional and broadcast mail | Brevo HTTP API |

---

## 4. Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Frontend | Vanilla HTML, CSS, JavaScript | No framework; one SPA shell plus separate member portal |
| Backend | Node.js with Express 4 | All HTTP routes and middleware |
| Database | Supabase (PostgreSQL) via `@supabase/supabase-js` | Relational data, two clients (service role and anon) |
| Media | Cloudinary via `cloudinary` | Image and video hosting with CDN URLs |
| Image processing | `sharp` | Resize to 1800 px, convert to WebP at quality 82 |
| Authentication | `jsonwebtoken`, `bcryptjs` | Access and refresh tokens, password hashing |
| Two-factor auth | `speakeasy`, `qrcode` | TOTP secrets and QR setup codes |
| Security headers | `helmet` | Content Security Policy and related headers |
| Rate limiting | `express-rate-limit` | Per route and per account limits |
| Cookies | `cookie-parser` | Session cookie handling |
| Uploads | `multer` | Multipart form handling |
| PDF generation | `pdfkit` | Payment receipts, invoices and QR tickets |
| Social preview images | `@resvg/resvg-js` | Server-side SVG to PNG for Open Graph images |
| Email | Brevo HTTP API, `nodemailer` | Confirmations, receipts, broadcasts |
| Spreadsheets | `xlsx` | Registration exports and imports |
| Google integration | `googleapis` | Google Sign-In verification and Google Sheets sync |
| Payments | Razorpay REST API and the built-in KFS Pay gateway | Donations and event fees |
| Keepalive | Internal timer | Pings Supabase every 29 minutes |

---

## 5. Project Structure

```
kfs/
├── server.js                       Main Express server: all API routes, middleware, email, PDFs, SEO pages
├── admin-analytics.js              Engagement and network analytics, trust and safety suite
├── kfspay/
│   ├── gateway.js                  KFS Pay server module (mounted at /kfspay)
│   └── app.html                    KFS Pay hosted checkout page
├── migrate-cloudinary-account.js   One-time script: move image URLs to a new Cloudinary account
├── migrate-legacy-images.js        One-time script: re-host legacy images to Cloudinary
├── render.yaml                     Render.com service definition
├── env.env                         Local environment values (must never be committed or shared)
├── package.json                    Dependencies and Node engine requirement
├── package-lock.json               Locked dependency tree
├── .gitignore                      Git exclusions
├── README.md                       This document
└── public/
    ├── index.html                  Entire public SPA: pages, modals, styles
    ├── app.js                      Public and admin front-end logic
    ├── membersaccess.html          Member portal shell
    ├── membersaccess.js            Member portal logic (Social Strand, DMs, groups)
    ├── scanner.html               Event QR scanner page
    ├── scanner.js                  Scanner logic
    ├── jsQR.js                     Bundled QR decoding library
    ├── kfspay.js                   KFS Pay checkout client
    ├── kfspay-qr.js                Vendored QR generator for KFS Pay
    ├── kfs-admin-patch.js          Admin enhancement patch (dashboard reports, moderation preview)
    ├── kfs-admin-refresh-patch.js  Admin live refresh patch (refresh buttons, 20 second auto-refresh)
    ├── PATCH_3_app_js.js           Social Strand public redesign functions
    ├── privacy.html                Privacy policy page
    ├── terms.html                  Terms of service page
    ├── social-strand-user-guide.html  Member-facing Social Strand guide
    └── images/                     Logos, favicons, Open Graph images, partner logos
```

Every visitor-facing screen is part of `public/index.html`. Every API route the frontend calls is defined in `server.js`. There are no build steps, bundlers or transpilers.

---

## 6. Feature Catalogue

Each feature below lists what it does and the typical use case. Features are grouped by product area.

### 6.1 Public Website

| Feature | What it does | Use case |
|---|---|---|
| Home page | Hero video, animated About Us gallery, achievements, testimonials, upcoming events and latest content loaded in parallel | First impression for prospective members and visitors |
| About Us | Admin-managed team (Founder, Deans, Deputy Director, Associate Deans, FIC), image scroller and about video | Introduce leadership and the society's history |
| Achievements | Titles, descriptions, year and image, sorted by admin | Showcase awards and milestones |
| Testimonials | Quotes from alumni and members with name, role and batch | Build credibility |
| Search | Global search across films, events, blogs and members with fuzzy matching; hidden easter-egg queries | Find any content quickly |
| Legal pages | Privacy policy, terms of service and Social Strand guide | Required disclosures |
| Chitra Vichitra archive | Year-wise archive of films by cover image and movie list | Browse the society's history by year |
| Site credits | Public credits page managed from admin | Acknowledge contributors |
| Themes | Event-specific colour, font, hero and banner themes with start and end dates | Make the site match a festival or event |

### 6.2 Events

| Feature | What it does | Use case |
|---|---|---|
| Event listing and detail | Upcoming and past events with date, time, venue, description and cover image | Let members plan attendance |
| Event detail pages | Shareable `/events/:slug` pages with dynamic social preview | Share an event on WhatsApp or Instagram |
| Event registration | Public registration creates a row, generates a QR ticket and emails it | Students register for screenings and workshops |
| QR ticket | Black-background PDF ticket and HTML email with the QR code and attendee name | Entry proof on the day |
| Registration export | Admin exports attendees as XLSX | Hand the list to the venue or sponsors |
| Registration stats | Counts per event (registered, checked in, pending) | Track turnout |
| Registration reconcile | Matches form responses to registrations, creates missing tickets, fills missing names | Fix mismatches after a form-based event |
| Backfill | Converts older form responses into registrations | Migrate legacy events |
| Event debug view | Shows what the database holds for an event | Troubleshoot a broken event |

### 6.3 Event and Standalone Forms

| Feature | What it does | Use case |
|---|---|---|
| Form builder | Build forms with questions, sections, media blocks and optional payment | Feedback forms, applications, paid workshops |
| Paid forms | Sections can carry a fixed amount and create a payment order | Collect fees for an event |
| Form embed | `/form-embed/:id` can be embedded in other pages | Use a KFS form on an external site |
| Standalone forms | Forms that do not belong to an event, with a WhatsApp group link option | Surveys, sign-ups and group joins |
| Response edit window | Respondents request an OTP by email, then edit within a 20 minute window | Let people correct their own answers safely |
| Response share links | Read-only shareable links to a live sheet of responses, with expiry (up to 90 days) | Share results with a committee without giving admin access |
| Media blocks | Images or sandboxed HTML inside form sections | Rich instructions in a form |

### 6.4 Films

| Feature | What it does | Use case |
|---|---|---|
| Film catalogue | Title, year, genre, runtime, language and full crew credits | Public archive of all KFS films |
| Film detail | Poster, description, crew, actors, support crew and links | Learn about a specific film |
| Trailer and watch links | Trailer, watch, Spotify and Apple Music links | Watch or listen to a film or its soundtrack |
| Ratings | Five scores: overall, direction, sound, cinematography, script | Audience feedback |
| Review analytics | Admin view of score distribution and trends | Learn what audiences value |
| Comments | Threaded comments with spoiler flag, pinning and KFS replies | Discussion on each film |
| Recommendations | Suggests related films for each film | Keep visitors browsing |
| Film slug pages | `/films/:slug` with dynamic OG tags | Shareable film pages |
| Film member linking | Crew names in films link to member profiles | Credit people with their work |

### 6.5 Blog

| Feature | What it does | Use case |
|---|---|---|
| Blog listing | Published posts with excerpt and cover image | Read news and essays |
| Blog detail | Rich sections, cover image, author and dates | Long-form writing |
| View counter | Atomic increments via a database function, avoiding race conditions | Accurate popularity numbers |
| Read state | Remembers read posts and recently viewed posts on the device | Pick up where you left off |
| Blog analytics | Admin view of views over time | Measure content performance |
| Share pages | `/blog/:slug` with OG tags and an OG image endpoint | Shareable articles |

### 6.6 Members Directory

| Feature | What it does | Use case |
|---|---|---|
| Member directory | Members grouped by role and domain, with batch and bio | Find who does what in the society |
| Member profile | Photo, role, domain, batch, bio and special tag | Public face of each member |
| Current members sync | Preview and apply a sync from a sheet of current members | Update the roster each semester |
| Duplicate guard | Blocks two members with the same name (case-insensitive) | Keep the roster clean |
| Past members | Flag to move a member to alumni | Keep history without clutter |

### 6.7 Collaborate (Open Calls)

| Feature | What it does | Use case |
|---|---|---|
| Open calls | Post a role needed (for example, cinematographer), skills, timeline, description and fulfilment date | Find crew for a short film |
| Contact details | Name, email and phone of the poster | Let applicants reach out |
| Edit token | Each post gets a private edit link, so no login is needed | Owners update their own call |
| Member posts | Members can post calls from the member portal | Crew finds crew |
| Admin moderation | Admins review and remove posts | Keep the board relevant |

### 6.8 KFS Wrapped

| Feature | What it does | Use case |
|---|---|---|
| Wrapped stats | Year-in-review numbers for films, events, members and engagement | Annual shareable recap |
| Wrapped configuration | Admin controls what Wrapped shows and when | Launch the recap at the right time |

### 6.9 Notifications, Testimonials, Achievements and Themes

| Feature | What it does | Use case |
|---|---|---|
| Site notifications | Banner or pop-up with a message, button text and link, toggled on or off | Announce a screening or deadline |
| Event themes | Colour set, fonts, hero copy and banner for a time window | Festival-specific looks |
| Theme preview | Admin can save and apply themes | Test a look before going live |

### 6.10 Donations and Payments

Donations support two payment paths. The server decides which gateway is active from the payment settings.

| Path | How it works | Amount rules |
|---|---|---|
| Razorpay | Standard Razorpay Checkout; the server reads the amount from Razorpay itself | Amount is never trusted from the browser |
| KFS Pay | Built-in UPI QR checkout; the donor pays by UPI and submits a UTR (transaction reference) | Range check: from INR 10 to INR 500 (1,000 to 50,000 paise) |

```mermaid
sequenceDiagram
    participant D as Donor browser
    participant S as KFS server
    participant G as Gateway (Razorpay or KFS Pay)
    participant DB as Supabase
    participant B as Brevo email

    D->>S: POST /api/donation/create-order (amount, name, semester)
    S->>G: Create order
    G-->>S: Order ID
    S-->>D: Order details
    D->>G: Pay (checkout or UPI QR)
    G-->>D: Payment result
    D->>S: POST /api/donation/verify (payment proof)
    S->>S: HMAC-SHA256 signature check
    S->>G: Fetch the true amount and status
    S->>DB: Idempotency check, then record donor
    S->>B: Send PDF receipt (non-blocking)
    S-->>D: Success
    G->>S: POST /api/donation/webhook (server-to-server)
    S->>DB: Reconcile if the browser never reported back
```

| Donation feature | What it does | Use case |
|---|---|---|
| Donor wall | Public list of donors with optional anonymity | Recognise supporters |
| Donation stats | Totals and semester breakdown | Show progress toward goals |
| Receipts | PDF invoice and payment receipt, generated with pdfkit and emailed via Brevo | Tax and personal records |
| Idempotency | Duplicate payments for the same order are not recorded twice | Safe retries |
| Webhook | Server-to-server confirmation from the gateway | Catch payments when the browser closes early |
| Donation analytics | Daily trend for the last 60 days, amount buckets, top 10 donors | Admin insight into giving |
| Donor deletion | Admin can delete a donor record | Honour a removal request |
| Test email and sheet backfill | Admin tools for receipts and Google Sheets | Fix missed records |

### 6.11 KFS Pay (Built-in Gateway)

KFS Pay is a self-hosted UPI payment gateway mounted at `/kfspay` on the same server. It has no extra dependencies.

| Feature | What it does | Use case |
|---|---|---|
| UPI QR checkout | Shows a QR code for the donor or student to scan in any UPI app | Payments without a card gateway |
| Status polling | Checkout page checks payment status every 3 seconds | Instant confirmation |
| UTR submission | Payer submits the UPI reference number | Manual match when the auto-check is pending |
| Holds | Admin can hold or release an order for review | Handle disputed or unusual payments |
| Merchant settings | Admin sets UPI details, activates the gateway, tests it, and rotates the API key | Manage the payment channel |
| Encrypted storage | Settings and keys are stored encrypted with AES-256-GCM | Keep bank details out of the code and environment |
| Lifecycle hooks | `onPaid` and `onRejected` callbacks notify the host site | Trigger ticket issue or receipts |
| Safe boot | The store is never overwritten if the initial load fails | Prevents data loss after a database blip |

### 6.12 Live Sheets (Responses Pro)

Live Sheets turn registration and form data into a spreadsheet-style view that admins and invited editors can work on together.

| Feature | What it does | Use case |
|---|---|---|
| Live sheet view | Spreadsheet grid of form responses or custom sheets | Review applications in bulk |
| Live editing | Cell edits, row add, row delete and restore, column add, update and delete | Score applicants or tick attendance |
| Editors | Invite other users with edit rights and revoke them later | Share work with a committee |
| Formatting | Per-cell format saves | Highlight rows |
| Undo and redo | Client-side history stack | Recover from mistakes |
| Realtime updates | Server-sent events stream changes to open sheets | See edits from others without refreshing |
| Public read-only share | Tokenised `/sheet/:token` link with optional download control and expiry | Share results with outsiders safely |
| Export | Export the sheet to a file | Offline analysis |
| Activity log | Records who changed what and from which IP and device | Accountability |
| Viewer audit | Records each visitor's IP and browser, de-duplicated | Investigate suspicious access |

### 6.13 Attendance and QR Scanner

| Feature | What it does | Use case |
|---|---|---|
| Attendance sessions | Admin opens a session for an event or meeting | Track who came |
| Scanner page | `/scanner` decodes ticket QR codes in the browser camera | Check-in at the door |
| Lookup then confirm | Scanner first validates a ticket (no change), then confirms entry | Stop accidental or double check-in |
| Live present count | Session list shows how many have arrived | Monitor the room |
| Session export | Export attendance records | Attendance certificates or reports |
| Fresh events list | The scanner always fetches a current events list | Scan the right event |
| Health check | Compares form responses with tickets, counts only, no personal data | Spot registration gaps |

### 6.14 Member Portal (`/membersaccess`)

| Feature | What it does | Use case |
|---|---|---|
| Sign-in | Username and password, or Google Sign-In verified server-side | Log in with the account type you have |
| Account creation | Admin creates accounts and emails credentials | Onboard new members |
| Two-factor authentication | TOTP setup with QR code, verify, disable; forced reset by admin | Protect accounts |
| Password reset | Email OTP (10 minute validity, 5 attempts), then a reset token valid for 15 minutes | Recover a forgotten password |
| Password complexity | Requires uppercase, digit and special character | Stronger passwords |
| Sessions | Access tokens last 15 minutes and refresh tokens rotate; users can see and revoke sessions, or sign out everywhere | Control where you are logged in |
| Profile | Edit profile; sensitive changes go to admin review | Keep your public profile accurate |
| Account suspension notice | Email explains suspension, appeal path and end date | Clear communication |
| Activity history | Member sees their own recent activity | Review your own actions |
| Member QR code | A personal QR code for the member | Quick identification at events |

### 6.15 Social Strand (Member Feed)

Social Strand is the member-only social feed, with a public read-only view for visitors.

| Feature | What it does | Use case |
|---|---|---|
| Post types | Project post, text post, video post, collab post | Share finished work, updates or open calls |
| Composer | Title, tags, description, media, collaborators; text grows as you type | Quick posting |
| Reactions | Emoji-style reactions on posts | Quick appreciation |
| Comments | Threaded comments with pinning by the author | Feedback on work |
| "For You" feed | Ranked feed using feed weights and momentum scores | Surface relevant work |
| Following | Follow members to see their posts first | Keep up with peers |
| Save and collections | Save posts into named collections | Build a reading or reference list |
| Post analytics | Views, reactions and comments for your own posts (counts only) | See what works |
| Collaborators | Add members as collaborators on a project | Credit joint work |
| My Movies and My Works | One panel for film submissions and works portfolio, with edit requests | Track your credits with KFS |
| Movie submissions | Members submit films for the catalogue; admins review | Add new films to the archive |
| Work edit requests | Members request changes to existing credits; admins review | Correct mistakes in credits |
| Studio | Personal studio page at `/studio/:slug` with share image | Portfolio page for your work |
| Studio Wall | Public wall of posts at `/strand` and `/social-strand` | Discover what members make |
| Admin wall posts | Admin posts pinned at the top of feeds | Announcements |
| Network | Discover members, followers and following lists, leaderboard, trending, new joiners | Find collaborators |
| Skills | Up to 12 skill tags per member, searchable, with members per skill | Find a cinematographer or editor |
| Nicknames | Private nicknames for other members, visible only to you | Remember people by context |
| Feed rule updates | Admin feed weights and momentum recalculated on a schedule | Keep ranking fair and fresh |

### 6.16 Direct Messages and Group Chats (End-to-End Encrypted)

| Feature | What it does | Use case |
|---|---|---|
| End-to-end encryption | Messages are encrypted on the sender's device; the server only relays ciphertext | Private conversations |
| Device keys | Each device creates its own key pair; the private key never leaves the device | Security by design |
| Device management | List devices, revoke one, or revoke all other devices | Remove a lost phone |
| Direct messages | One-to-one chats with text and images | Private coordination |
| Edit and delete | Edit or delete your own messages | Fix typos or remove content |
| Reactions | React to messages in DMs and groups | Quick acknowledgement |
| Read receipts | Double tick when read; can be turned off per device | Know the message was seen |
| Typing indicator | Shows when the other person is typing (short-lived) | Live feel |
| Conversation settings | Per-conversation preferences, plus clear chat | Tidy your inbox |
| Blocking | Stops new messages in both directions and hides group messages from the blocked member | Stop unwanted contact |
| Group chats | Multiple members, group name and photo, add and remove members | Crew coordination |
| Pinned messages | Group members can pin important messages | Keep a schedule visible |
| @mentions | Mentions in groups notify the mentioned person | Get someone's attention |
| Group read state | Shows who has seen the latest messages | Team accountability |
| Unread counts | Per-chat unread badges | Know what to check |
| Group key wrapping | Group keys are wrapped per member device | Keep group history private |
| KFS broadcast | Admin sends a message to all members as a notification | Announce urgent news |

Under the design, KFS can see that a conversation exists and who is in it. KFS cannot read the content of messages unless a message is reported, and then only the reported message is sent for review.

### 6.17 Moderation, Reports and Appeals

| Feature | What it does | Use case |
|---|---|---|
| Automatic profanity filter | Checks text in English, Hindi and Hinglish, including common leetspeak and spacing tricks | Keep the community clean |
| Moderation ladder | Strikes escalate: 1st warning, 2nd to 4th timed mutes (1, 2 and 5 minutes), 5th temporary suspension | Fair, graded enforcement |
| Serious misconduct | Immediate, harsher action outside the ladder | Threats, harassment, copyright abuse |
| Content reports | Any member can report a post, comment or message | Community policing |
| Report review | Admins see reports, the reported content (decrypted only for the reported message) and resolve or dismiss | Clear, auditable decisions |
| Pending report badge | Count of unreviewed reports in the admin sidebar | Never miss a report |
| Temporary suspension | Admin suspends an account for a set period; expires automatically | Time-boxed sanctions |
| Ban appeals | Suspended members submit an appeal; admins approve (lifts ban) or reject | Due process |
| Grievances | Members raise a formal grievance; admins review and update status | Redressal of disputes |
| Violations record | Each strike is recorded per member | Consistent enforcement |
| Moderation dashboard | Admin view of DM conversations for investigation, with logging | Investigate reported abuse |
| Trust and safety analytics | Patterns across reports, suspensions and repeat offenders | Spot repeat problems early |

### 6.18 Admin Panel (`/admin`)

The admin panel is one page with a sidebar. Each section requires a permission, and the master admin can grant or remove them.

| Section | Permission key | What it manages |
|---|---|---|
| Dashboard | (all admins) | Totals, pending reports, recent activity |
| Blog Posts | `blogs` | Create, edit, publish, delete posts; view counts |
| Events | `events` | Events, registrations, QR tickets, exports, attendance |
| Members | `members` | Roster, sync, accounts, credentials, suspensions, profile reviews |
| Films | `movies` | Film catalogue, credits, trailers, links, submissions |
| Forms | `forms` | Form builder, responses, live sheets |
| Chitra Vichitra | `chitra-vichitra` | Yearly archive covers and film lists |
| Testimonials | `testimonials` | Quotes, photos and ordering |
| Achievements | `achievements` | Titles, years, images and ordering |
| Notifications | `notifications` | Site-wide banners and alerts |
| Traffic Analytics | `analytics` | Page views by hour, day and range |
| Review Analytics | `review-analytics` | Score distribution and film review trends |
| Collaborate | `collaborate` | Open calls moderation |
| Broadcasts | `broadcast` | Email campaigns with open tracking |
| KFS Wrapped | `wrapped` | Recap configuration and stats |
| Settings | `settings` | Site settings, contact info, payment gateway, themes, emails, Google Sheets |
| Manage Admins | Master only | Create and remove admins, set permissions |
| Activity Log | Master only | Every admin action, with undo for supported actions |
| Moderation | Designated admins and master | Reports, ban appeals, DM investigation, Studio Wall moderation |

#### Admin tools worth knowing

| Tool | What it does |
|---|---|
| Global search | Fuzzy search across all admin entities with keyboard navigation |
| Auto refresh | Each section silently reloads every 20 seconds, plus a manual refresh button |
| Two-factor for admins | Admins can enable TOTP; setup, verify and disable endpoints exist |
| Logout everywhere | Revokes all active admin sessions |
| Lockout status | Checks whether an account is locked, using the unlock secret |
| Emergency unlock | Clears a login lockout using the unlock secret, with no admin token needed |
| Email tools | Preview email templates, send tests and test member credentials |
| Google Sheets sync | Backfill and test sync for donations and current members |

### 6.19 Master Admin

| Capability | Detail |
|---|---|
| Single master account | Auto-created on first start from `MASTER_DEFAULT_PW`; cannot be deleted |
| Second master seed | A second master account can be seeded from `MASTER2_DEFAULT_PW` |
| Admin management | Create admins, set section permissions, remove admins |
| Activity log | Full audit trail, filterable by admin |
| Undo | Reverse supported admin actions from the activity log |
| 2FA enforcement | Non-master admins without two-factor authentication are removed after 48 hours (see Section 15) |

### 6.20 Email System

| Email type | Trigger | Content |
|---|---|---|
| Event QR ticket | Successful event registration | HTML ticket with QR code and PDF attachment |
| Donation receipt | Successful donation | PDF invoice and payment receipt |
| Edit OTP | Requesting a response edit | Six-digit code, 10 minute validity |
| Password reset OTP | Forgot password | Six-digit code and reset link |
| Credentials | Admin creates or resets an account | Login details, sent on request |
| Suspension notice | Account suspended | Reason, appeal path and end date |
| Broadcast campaign | Admin sends to an audience | Rich HTML and text version, tracked opens |

**Broadcast open tracking:** each broadcast email includes a tracking pixel at `/api/track-open/:broadcastId/:recipientHash`. Opens are stored once per recipient per broadcast, using a hashed identifier rather than the raw address. The `BASE_URL` setting controls the link base for the pixel.

### 6.21 Media and Image Pipeline

| Step | Detail |
|---|---|
| Accepted formats | JPEG, PNG and WebP. GIF and SVG are not accepted for uploads |
| Resize | Longest edge capped at 1800 px; no upscaling |
| Convert | WebP at quality 82 (visually lossless for photos) |
| Folder | Files go to `kfs-media/<folder>/` (for example `kfs-media/movies/`, `kfs-media/blogs/`) |
| Video | Video upload is supported for the About Us hero clip, with size and type checks |
| Form media | Images and sandboxed HTML can be placed in form sections |
| Migration | Two scripts move legacy and cross-account images to the current Cloudinary account |

### 6.22 SEO, Sharing and Crawlers

| Feature | Endpoint | Purpose |
|---|---|---|
| Dynamic Open Graph images | `/og/event/:id`, `/og/film/:id`, `/og/blog/:id`, `/og/studio/:id` | Rich previews in WhatsApp, Instagram, LinkedIn |
| Share pages with OG tags | Blog, film, event and studio URLs | Correct title, description and image for each link |
| Canonical post URLs | `/social-strand/:username/:postid` | One permanent link per post |
| Legacy redirects | Old `/strand` paths redirect to canonical URLs | Keep old links working |
| Sitemap | `/sitemap.xml` | Search engine discovery |
| Robots | `/robots.txt` | Crawler rules; private pages excluded |
| AI summary | `/llms.txt` | Plain-text site summary for AI crawlers |
| Security contact | `/.well-known/security.txt` (RFC 9116) | Responsible disclosure contact |
| One canonical host | Non-canonical hosts redirect to the main domain | No duplicate indexing |
| Private pages | Member and admin pages are never indexed or cached | Privacy |

### 6.23 Analytics and Audit

| Tool | What it measures |
|---|---|
| Traffic analytics | Page views by hour and day with range selection |
| Review analytics | Score distribution and trends for films |
| Blog analytics | Post views over time |
| Engagement analytics | Post momentum and creator metrics, recomputed on a schedule |
| Network analytics | Leaderboards (weekly and all time), new joiners, trending |
| Viewer audit | Visitor IP and browser or device, de-duplicated |
| Admin activity log | Every admin action, with the admin name and timestamp |
| Member activity | A member's own actions in the portal |
| Access logging | Structured log line per request, including status and timing |

---

## 7. Use Cases by Persona

| Persona | Typical day | Features used |
|---|---|---|
| First-year student | Discovers the society, registers for a screening | Home, events, registration, QR ticket email |
| Member film-maker | Posts a project, finds a sound designer | Social Strand, collab posts, skills, network search |
| Crew member | Chats with the team about a shoot | Group chats, pins, @mentions, read receipts |
| Alumnus | Donates, reads the archive | Donation via UPI or card, receipt by email, Chitra Vichitra |
| Event coordinator | Sets up a workshop with a paid form | Forms, payment section, live sheet, exports |
| Door volunteer | Checks people in | Scanner page, lookup then confirm |
| Admin (society) | Publishes a blog and sends a broadcast | Blog, broadcasts, traffic analytics |
| Moderator | Handles a report and an appeal | Reports, moderation ladder, ban appeals |
| Master admin | Adds a new admin and reviews the log | Manage admins, permissions, activity log, undo |
| Visitor from social media | Clicks a shared film link | OG image, film page, share page |

---

## 8. Database Reference

The platform uses Supabase PostgreSQL. The server uses two Supabase clients: a **service-role** client for admin and internal writes (bypasses Row Level Security) and an **anon** client for public reads.

### 8.1 Table groups

| Group | Tables | Purpose |
|---|---|---|
| Core content | `settings`, `movies`, `blogs`, `events`, `members`, `testimonials`, `achievements`, `notifications`, `chitra_vichitra`, `chitra_vichitra_movies`, `site_credits`, `aboutus_team`, `aboutus_gallery`, `home_about_gallery`, `gallery_images`, `event_themes` | Public content and site configuration |
| Admin | `admins`, `admin_activity`, `refresh_tokens`, `revoked_tokens`, `password_reset_otps` | Admin accounts, sessions, audit |
| Film community | `reviews`, `film_comments`, `member_movie_submissions`, `member_work_edit_requests`, `member_profile_changes` | Reviews, comments, submissions and edits |
| Events and forms | `event_forms`, `form_responses`, `form_response_edit_otps`, `event_registrations`, `standalone_forms`, `standalone_form_responses`, `form_embeds`, `response_share_links`, `response_share_views` | Registration, forms, sharing |
| Live sheets | `live_sheets`, `live_sheet_cells`, `live_sheet_rows`, `live_sheet_editors`, `live_sheet_log` | Responses Pro spreadsheet engine |
| Attendance | `attendance_sessions`, `attendance_records` | Check-in sessions and records |
| Payments | `donors`, `payment_failures`, `kfspay_store`, `kfspay_api_key` | Donations and KFS Pay state (encrypted where sensitive) |
| Member accounts | `member_accounts`, `member_refresh_tokens`, `member_revoked_tokens`, `member_e2ee_devices`, `member_activity`, `member_grievances`, `member_notifications`, `member_violations`, `ban_appeals`, `ban_appeals_notifications` | Login, keys, activity, moderation |
| Social Strand | `member_projects`, `project_comments`, `project_reactions`, `project_collaborators`, `project_views`, `member_saves`, `save_collections`, `member_follows`, `member_skills`, `skill_tags`, `member_nicknames`, `member_blocks`, `feed_weights`, `post_momentum`, `weekly_leaderboard` | Feed, network and studio |
| Messaging | `dm_group_chats`, `dm_group_members`, `dm_group_messages`, `dm_group_reads`, `dm_conv_settings`, `dm_chat_clears`, `message_reactions`, `content_reports` | Direct messages, groups, reports |
| Broadcasts | `broadcasts`, `broadcast_opens` | Email campaigns and open tracking |
| Analytics | `page_views` | Traffic (trimmed to 90 days automatically) |

### 8.2 Core setup

The full SQL for the core tables (`settings`, `admins`, `admin_activity`, `blogs`, `events`, `members`, `movies`, `testimonials`, `achievements`, `notifications`, `reviews`, `page_views`, `chitra_vichitra`, `chitra_vichitra_movies`, `event_forms`, `form_responses`, `film_comments`, `collaborate_posts`, `broadcasts`, `broadcast_opens`, `event_themes`) was in the Database Setup section of the previous README. It is preserved in git history and can be recovered with `git show HEAD:README.md`. Run it once in the Supabase SQL Editor.

The atomic view-counter function for blogs:

```sql
CREATE OR REPLACE FUNCTION increment_blog_view(blog_id uuid)
RETURNS void AS $$
  UPDATE blogs SET view_count = COALESCE(view_count, 0) + 1 WHERE id = blog_id;
$$ LANGUAGE sql;
```

### 8.3 Later tables and migrations

Tables added after the core set (member accounts, messaging, Social Strand, live sheets, attendance, payments, moderation) have their `CREATE TABLE` and `ALTER TABLE` statements written as comment blocks inside `server.js`. Search the file for `CREATE TABLE IF NOT EXISTS` and for `SQL MIGRATION REQUIRED`, and run them in the order the comments appear. Several of these tables disable Row Level Security because the server uses the service-role key.

### 8.4 Data retention

| Data | Rule |
|---|---|
| Page views | Rows older than 90 days are deleted automatically every 24 hours |
| Share link views | Respect the link's expiry (1 to 2160 hours) |
| OTPs | Expire after 10 minutes (reset and edit) and are single use |
| Access tokens | 15 minutes; refresh tokens rotate |
| Live typing signal | Stale after 6 seconds |
| Message content | End-to-end encrypted; the server holds ciphertext only |

---

## 9. Configuration Reference

Create a `.env` file in the project root for local development, or set the same keys in the hosting dashboard. Never commit real values. The names below are the ones the code reads. Values are intentionally omitted.

### 9.1 Required

| Variable | Used for |
|---|---|
| `SUPABASE_URL` | Supabase project URL |
| `SUPABASE_KEY` | Service-role key (server-side writes only) |
| `SUPABASE_ANON_KEY` | Anon key (public reads) |
| `JWT_SECRET` | Signs admin access and refresh tokens (use 32 or more random characters) |
| `MEMBER_JWT_SECRET` | Signs member tokens (keep separate from `JWT_SECRET`) |
| `CLOUDINARY_CLOUD_NAME` | Cloudinary cloud name |
| `CLOUDINARY_API_KEY` | Cloudinary API key |
| `CLOUDINARY_API_SECRET` | Cloudinary API secret |
| `MASTER_DEFAULT_PW` | Initial master admin password, used on first start only |

### 9.2 Recommended

| Variable | Used for |
|---|---|
| `BASE_URL` or `PUBLIC_BASE_URL` | Production domain for links, tracking pixels and OG tags |
| `PORT` | HTTP port (default 3000) |
| `NODE_ENV` | Set to `production` in deployment |
| `UNLOCK_SECRET` | Protects emergency unlock and lockout status endpoints |
| `HEALTH_SECRET` | Protects the detailed health check |
| `SETTINGS_ENC_KEY` | Key for encrypting KFS Pay settings (falls back to `JWT_SECRET`) |
| `MASTER2_DEFAULT_PW` | Initial password for the second master account |

### 9.3 Email (Brevo)

| Variable | Used for |
|---|---|
| `BREVO_API_KEY` or `BREVO_KEY` | Brevo HTTP API key |
| `BREVO_SENDER_EMAIL` | From address |
| `BREVO_SENDER_NAME` | From name |
| `MAIL_FROM` and `MAIL_URL` | Mail sender settings used by the mail helper |

### 9.4 Payments

| Variable | Used for |
|---|---|
| `RAZORPAY_KEY_ID` | Razorpay public key |
| `RAZORPAY_KEY_SECRET` | Razorpay secret (server only) |
| `RAZORPAY_WEBHOOK_SECRET` | Verifies Razorpay webhook signatures |

### 9.5 Google

| Variable | Used for |
|---|---|
| `GOOGLE_CLIENT_ID` | Google Sign-In verification |
| `GOOGLE_SERVICE_ACCOUNT` | Service account credentials for Google Sheets |
| `GOOGLE_SHEET_ID` | Target Google Sheet |
| `LIVE_SHEET_SECRET` | Secret used by the live sheet feature (see its routes in `server.js`) |

### 9.6 Miscellaneous

| Variable | Used for |
|---|---|
| `SECURITY_CONTACT` | Contact in `security.txt` |
| `DEV` | Set to `1` for development behaviour in KFS Pay |

### 9.7 Hosting configuration (`render.yaml`)

| Setting | Value |
|---|---|
| Service type | Web service |
| Runtime | Node |
| Plan | Free |
| Build command | `npm install` |
| Start command | `node server.js` |
| Persistent disk | 1 GB mounted at `/opt/render/project/src` |
| Auto-generated secret | `JWT_SECRET` |

---

## 10. API Reference Summary

This is a summary by area. Each line is one resource family; the full list is in `server.js`.

| Area | Base path | Auth | Examples |
|---|---|---|---|
| Public content | `/api/movies`, `/api/blogs`, `/api/events`, `/api/members`, `/api/testimonials`, `/api/achievements`, `/api/settings`, `/api/theme` | None | List and detail reads |
| Reviews | `/api/reviews/:movieId`, `/api/reviews/all` | None (write is rate-limited) | Ratings and aggregates |
| Film comments | `/api/films/:movieId/comments` | Member for posting | Threads, pins, spoilers |
| Events and registration | `/api/events/:id/register`, `/api/events/:id/form` | None | Registration, form fetch and submit |
| Forms | `/api/forms/:slug`, `/api/forms/:slug/submit`, `/api/forms/:slug/create-order` | None | Standalone forms and paid sections |
| Donations | `/api/donation/*` | None (webhook signed) | Create order, verify, webhook, stats |
| KFS Pay | `/api/kfspay/*` and `/kfspay/*` | Order token | Status, UTR submission |
| Collaborate | `/api/collaborate/*` | Edit token | Create, edit, delete open call |
| Wrapped | `/api/wrapped/*` | None (read) | Config and stats |
| Live sheets (public) | `/api/sheet/:token/*`, `/live/:token` | Share token | Read-only data |
| Live sheets (admin) | `/api/ls/*` | Admin | Cells, rows, columns, editors, export, stream |
| Admin | `/api/admin/*` (about 117 routes) | Admin JWT and section permission | Every admin section |
| Master | `/api/master/*` (about 5 routes) | Master JWT | Admins and activity |
| Member | `/api/member/*` (about 110 routes) | Member JWT | Profile, feed, DMs, groups, network, moderation |
| E2EE keys | `/api/member/e2ee/*` | Member JWT | Publish key, public keys, device management |
| Social Strand | `/api/studio/*` and `/api/member/studio/*` | Mixed | Feed, projects, reactions, comments, collections |
| Tracking | `/api/track-open/:broadcastId/:recipientHash` | Public pixel | Email open tracking |
| Health | `/api/health` | None (basic); secret for detail | Uptime and status |
| SEO and pages | `/sitemap.xml`, `/robots.txt`, `/llms.txt`, `/.well-known/security.txt`, `/og/*`, page routes | None | Crawling and sharing |

### 10.1 Rate limits

| Limiter | Window | Max requests | Applies to |
|---|---|---|---|
| Global API | 15 minutes | 1000 | All `/api/*` routes, with per-identity keying |
| Strict write | 15 minutes | 20 | Public write endpoints such as comments and reviews, per IP |
| Admin login | 15 minutes | 10 | `POST /api/admin/login`, keyed by IP and username |
| Admin forgot password (start) | 15 minutes | 8 | Requesting a reset OTP |
| Admin forgot password (verify) | 15 minutes | 15 | Checking the 6-digit reset code |

Member sign-in, messaging, key management and block or nickname actions use their own limiters defined next to each route in `server.js`. Account-level lockouts are enforced separately in the database.

---

## 11. Security Model

### 11.1 Layers

| Control | Detail |
|---|---|
| Transport and headers | Helmet headers; Content Security Policy with `unsafe-inline` removed from scripts; sub-resource integrity hints on external scripts |
| Authentication | Separate JWT secrets for admins and members; access tokens last 15 minutes; refresh tokens rotate |
| Authorisation | Section-level permissions for admins; master-only routes; member-only routes with suspension checks |
| Two-factor | TOTP for admins and members, with enforcement options |
| Passwords | bcrypt hashing; complexity required (uppercase, digit, special character); GIF uploads disallowed |
| Lockouts | Database-backed per-account lockouts on repeated failures, plus unlock tools |
| Rate limiting | Per-route limiters; login keyed by IP and username to avoid punishing shared networks |
| Input handling | Server-side URL sanitiser (only http and https are allowed); profanity and abuse filter; HTML sanitisation for uploaded content |
| Uploads | Strict image allowlist (JPEG, PNG, WebP); SVG removed from allowlist; file size and type checks |
| Encryption | Direct messages and group messages are end-to-end encrypted; KFS Pay settings encrypted with AES-256-GCM |
| Payments | Amounts are never taken from the browser; signatures and gateway checks on every payment; webhook for server-to-server confirmation |
| Privacy | Private pages are never indexed or cached; viewer audit keeps IP and device for admins only |
| Logging | Structured access log per request; admin activity log with undo |
| Disclosure | `security.txt` published at `/.well-known/security.txt` |

### 11.2 What KFS cannot see

| Data | Visible to KFS? |
|---|---|
| That a DM or group conversation exists, and who is in it | Yes |
| The text of a DM or group message | No, unless the message is reported |
| A member's private encryption key | Never |
| Public posts, comments and reactions | Yes (public by design) |

---

## 12. Bug Fixes and Changelog

### 12.1 Fixes identified in the source code

The table below lists fixes that are documented in code comments or are evident in the implementation. Entries marked "Unversioned" have no release number in the source.

| # | Version | Area | Problem | Fix |
|---|---|---|---|---|
| 1 | v1.17.9 | Security | Injected inline scripts could run (cross-site scripting risk) | `unsafe-inline` removed from `scriptSrc` in the Content Security Policy |
| 2 | v1.17.9 | Uploads | GIF files could carry embedded payloads | GIF uploads disallowed |
| 3 | v1.17.9 | Accounts | Weak passwords accepted, including on admin creation | Complexity rule enforced for members and admins |
| 4 | v1.17.9 | Logging | Hard to trace security events | Structured access logging added |
| 5 | v1.17.9 | Disclosure | No public contact for security reports | `security.txt` (RFC 9116) added |
| 6 | v1.17.10 | Uploads | Renaming an SVG to JPG could bypass checks, and browsers could run embedded scripts | SVG removed from the image allowlist; posters and covers do not need SVG |
| 7 | Unversioned | Login | Shared campus Wi-Fi shares one public IP, so one user's failed attempts locked out everyone on that network | Login limiter now keyed by IP and username; database lockouts still protect each account |
| 8 | Unversioned | Caching | Browser cached 304 responses for group and nickname lists, so they appeared to disappear on refresh | Automatic ETag disabled for dynamic JSON; static files keep their own caching |
| 9 | Unversioned | Profanity filter | Dots, dashes and underscores between letters collapsed whole words and broke word-boundary matching | Character class corrected so words stay separate |
| 10 | Unversioned | Profanity filter | The leetspeak map turned `v` into `u`, which broke common English words | Mapping removed |
| 11 | Unversioned | Data reads | Supabase silently caps a single query at 1000 rows, so large lists were truncated | Paging helper fetches all rows in chunks |
| 12 | Unversioned | Blog views | Concurrent visits could lose view increments | Increment moved to an atomic database function |
| 13 | Unversioned | Scanner | Two scanners could check in the same ticket at the same moment | Confirm step re-checks status before marking attendance |
| 14 | Unversioned | Reconcile | Some attendee names were missing after reconciliation | Reconcile fills missing names and reports how many were fixed |
| 15 | Unversioned | Admin reviews | Reviews did not update instantly because the browser cached responses | Review responses sent with no-store caching |
| 16 | Unversioned | Home page | Sections loaded one after another, so numbers and links appeared and disappeared | All home sections load in parallel |
| 17 | Unversioned | Payments | A failed initial load could overwrite the real payment store with an empty one | Store is never written until a successful load |
| 18 | Unversioned | Admin patch v1.1 | Moderation and dashboard requests sent `Bearer undefined` and failed with 401 | Requests now go through the shared authenticated fetch |
| 19 | Unversioned | Admin patch v1.1 | Standalone messaging section and warn button duplicated existing flows and called removed endpoints | Removed |
| 20 | Unversioned | Admin sections | Admin data went stale until a hard page refresh | Per-section refresh buttons and 20 second background refresh |
| 21 | Unversioned | Social Strand | Long captions were trapped in a small scrolling box | Text areas grow as you type |
| 22 | Unversioned | Database | Idle database connections dropped after 30 minutes | Keepalive ping every 29 minutes |
| 23 | Unversioned | Mobile | Several layout problems on phones | Mobile fixes applied across the front end (commit history records these; detailed notes were not kept) |

### 12.2 Feature additions in the 26.1.1 line

| Feature | Area |
|---|---|
| Member portal with Google Sign-In and 2FA | Accounts |
| Social Strand feed, Network, Studio and Studio Wall | Community |
| End-to-end encrypted DMs and group chats | Messaging |
| Moderation ladder, reports, ban appeals and grievances | Trust and safety |
| KFS Pay built-in UPI gateway | Payments |
| Live Sheets (Responses Pro) with realtime updates | Admin tools |
| Attendance sessions and QR scanner | Events |
| Form response edit window with OTP | Forms |
| Engagement and network analytics | Analytics |
| Master admin activity undo | Administration |

### 12.3 Notes on history

The repository holds about 780 commits. Most commit messages are short or informal, so this changelog is built from code comments and implementation details. For a formal release history, tag each release (for example `v26.1.1`) and write one changelog entry per tag going forward.

---

## 13. Setup and Deployment

### 13.1 Prerequisites

| Requirement | Notes |
|---|---|
| Node.js 18 or later | Check with `node -v` |
| Supabase project | Free tier is sufficient for a small society |
| Cloudinary account | Free tier is sufficient to start |
| Brevo account | Optional; needed for emails and broadcasts |
| Razorpay account | Optional; needed for card and UPI donations via Razorpay |
| Google Cloud project | Optional; needed for Google Sign-In and Google Sheets sync |

### 13.2 Local setup

| Step | Command or action |
|---|---|
| 1. Get the code | `git clone <your-repo-url>` then `cd kfs` |
| 2. Install | `npm install` |
| 3. Configure | Create `.env` using Section 9 |
| 4. Create database | Run the core SQL in Section 8.2 in the Supabase SQL Editor, then the migrations in `server.js` |
| 5. Start | `node server.js` (or `npm start`) |
| 6. Open | Visit `http://localhost:3000` |
| 7. Sign in | Go to `/admin` and sign in as `kfsmaster` with `MASTER_DEFAULT_PW` |
| 8. Secure | Change the master password immediately from Settings |

### 13.3 Production deployment on Render

| Step | Action |
|---|---|
| 1 | Connect the repository to Render as a Web Service |
| 2 | Render reads `render.yaml`: Node runtime, `npm install` build, `node server.js` start |
| 3 | Add every required variable from Section 9 in the Render dashboard |
| 4 | Confirm the persistent disk (1 GB) is attached |
| 5 | Set `BASE_URL` or `PUBLIC_BASE_URL` to your production domain |
| 6 | Deploy and check `/api/health` |
| 7 | Point your custom domain at the service and confirm the canonical host redirect works |

### 13.4 Image migration (one-time, optional)

| Script | When to run | Command |
|---|---|---|
| `migrate-legacy-images.js` | Moving older images to Cloudinary | Run once after reviewing its dry run |
| `migrate-cloudinary-account.js` | Moving images from an old Cloudinary account | `node migrate-cloudinary-account.js` for a dry run; add `--apply` to upload and update rows |

Always run a dry run first. The migration script reads the same table and column map as the legacy script.

---

## 14. Operations and Maintenance

### 14.1 Routine tasks

| Frequency | Task |
|---|---|
| Every start | Check that the master admin exists and the health endpoint is green |
| Weekly | Review pending reports and ban appeals |
| Weekly | Review the admin activity log |
| Each semester | Sync the current members roster; update semester-based featured content |
| Each event | Create the event, its form (if any), open the scanner, and export attendance afterwards |
| Monthly | Check Cloudinary and Supabase usage against free tier limits |
| After each release | Tag the release, update `package.json`, and add the entry to the changelog |

### 14.2 Health and monitoring

| Check | How |
|---|---|
| Basic health | `GET /api/health` |
| Detailed health | `GET /api/health` with the health secret |
| Lockout status | `GET /api/admin/lockout-status` with the unlock secret |
| Emergency unlock | `/api/admin/emergency-unlock` with the unlock secret; no admin token needed |
| Messaging health | Startup checks log whether the messaging tables are present |

### 14.3 Keepalive and cache

| Mechanism | Behaviour |
|---|---|
| Supabase keepalive | Ping every 29 minutes so the connection stays warm |
| In-memory server cache | Read-through cache with a 500 entry cap |
| Page view trimming | Automatic every 24 hours (90 day retention) |
| Feed and momentum refresh | Scheduled recalculation of rankings and leaderboards |
| 2FA enforcement sweep | Scheduled check on non-master admins (see Section 15) |

---

## 15. Known Limitations and Notes

| # | Note | Recommendation |
|---|---|---|
| 1 | The free Render plan sleeps after inactivity; the first request after sleep is slow | Use a paid plan or an uptime pinger for events |
| 2 | Single server instance; the in-memory cache and rate limiters are per process | Keep one instance, or move caches to a shared store before scaling out |
| 3 | Later database tables are defined in comment blocks inside `server.js` | Move them into versioned migration files |
| 4 | Non-master admins without 2FA are removed after 48 hours by the enforcement sweep | Ensure every admin enables 2FA before the deadline; use master tools to restore an account if needed |
| 5 | Lost device means lost message history for end-to-end encrypted chats, because keys never leave the device | Tell members to keep a second device signed in |
| 6 | `env.env` holds real secret values in the working copy | Rotate any secret that has been shared, keep this file out of version control, and fix `.gitignore` (the current entry is malformed and does not reliably exclude the file) |
| 7 | `package.json` still shows version `1.0.0` | Update to `26.1.1` when releasing |
| 8 | Working copy has uncommitted changes to several files | Commit or stash before tagging a release |
| 9 | Commit messages in history are not descriptive | Adopt conventional commit messages going forward |
| 10 | Some admin patch files (`kfs-admin-patch.js`, `kfs-admin-refresh-patch.js`, `PATCH_3_app_js.js`) are standalone patches | Merge them into the main sources over time to reduce duplication |
| 11 | Limits on file size and count depend on the Cloudinary and Supabase plans | Monitor usage monthly |
| 12 | This README describes behaviour found in the source code; some numbers (rate limits, TTLs) may change in later releases | Check the code next to each route when in doubt |

---

## 16. Credits

**KFS Platform** is a Shivanshu Agarwal Creation, built for the KIIT Film Society.

| Role | Name |
|---|---|
| Designer and developer | Shivanshu Agarwal |
| Organisation | KIIT Film Society (KFS) |
| Version | 26.1.1 |

<p align="center">
  <img src="public/images/kfs-logo-transparent.png" alt="KFS Logo" width="90" />
</p>

<p align="center">
  <b>A Shivanshu Agarwal Creation</b><br/>
  <i>Built for KIIT Film Society</i>
</p>
