# CloudTrap — Secure AWS Provisioning & Monitoring

[![CI](https://github.com/AasthaThakker/Cloud-Project/actions/workflows/ci.yml/badge.svg)](https://github.com/AasthaThakker/Cloud-Project/actions/workflows/ci.yml)
[**▶ Live site**](https://cloud-project-vert.vercel.app/) · [**Source**](https://github.com/AasthaThakker/Cloud-Project)

> **Live, publicly reachable:** <https://cloud-project-vert.vercel.app/>. The web app is hosted on Vercel and talks to the API on Railway (health check: <https://cloud-project-vert.vercel.app/api/health>). It uses real accounts, so you sign in with an account an administrator created; the first administrator is created with the deployment's setup code (see *Hosted with real accounts* below).>
> A browser-only demo build (no sign-in, nothing leaves your device) also exists: see [The browser-only demo](#the-browser-only-demo).

CloudTrap is a web app for creating AWS infrastructure **safely**. You fill in a short form for an S3 bucket, EC2 instance or IAM role; the app applies a hardened security baseline, **blocks dangerous choices before they reach AWS**, and keeps watching afterwards with alerts, one-click remediation and a full audit trail.

> **In one sentence:** it is a guard rail between "I need a bucket / server / role" and your AWS account.

---

## What problem does it solve?

Most cloud breaches come from misconfiguration, not exotic attacks: a public S3 bucket, SSH open to the whole internet, an IAM policy that says `*` on `*`. CloudTrap makes the secure option the default and the insecure options impossible (or loudly flagged), then detects it if someone weakens things later.

## How it works

```mermaid
flowchart LR
    A[1. Configure<br/>short form] --> B[2. Guardrails<br/>block or warn]
    B --> C[3. Review<br/>dry run: exact config + policy]
    C --> D[4. Deploy<br/>boto3 creates it in AWS]
    D --> E[(Inventory + Audit log)]
    F[Risky change detected<br/>CloudTrail event] --> G[Detection rules]
    G --> H[Alert]
    H --> I[One-click remediation]
    I --> E
```

1. **Configure** – pick a service and enter the essentials. Everything else comes from a secure template.
2. **Guardrails** – the backend validates the request. *Errors* hard-block deployment; *warnings* are advisories. The form shows the same checks live as you type.
3. **Review (dry run)** – nothing is created yet. You see the verdict plus the exact merged configuration and the generated IAM policy JSON.
4. **Deploy** – the backend provisions the resources with boto3, stores them in a local SQLite database, and writes an audit entry. If a step fails midway it rolls back what it created, so no half-secured resource is left behind.
5. **Monitor** – five detection rules inspect CloudTrail-style events (see below). A hit creates an alert.
6. **Remediate** – *Auto-remediate* reverses the change in AWS (re-enables public-access block, revokes the open rule, removes the wildcard policy, restores encryption) and records it.

## Security templates (S3 and EC2)

S3, EC2 and IAM roles are all provisioned from **templates**. Pick one, and the form pre-sets every control; you can then tune individual controls, and each is labelled **Required** (cannot be switched off), **Always applied**, or a switch. A live *security score* shows how many controls are on. The catalog lives in the backend (`backend/app/templates/catalog.py`, served at `GET /api/templates/{s3|ec2}`) so the UI and the API can never disagree.

| | **Standard** — safe baseline | **Hardened** — recommended | **Strict** — sensitive data |
|---|---|---|---|
| **S3** | Required controls + versioning, lifecycle rules, access logging | + TLS 1.2 minimum | + SSE-KMS encryption, rejects unencrypted uploads, `confidential` classification |
| **EC2** | Required controls + Session Manager, public IP | + detailed monitoring, egress limited to HTTPS/HTTP/DNS | + **no public IP**, no SSH at all, termination protection |
| **IAM** | Least-privilege permissions, TLS enforced, no escalation | + **permissions boundary** | + role locked to **one region**, `confidential` classification |

### S3 controls (10)

| Category | Control | Level |
|---|---|---|
| Data protection | Encryption at rest (SSE-S3 or SSE-KMS) | Required |
| | Versioning | Switch |
| | Lifecycle clean-up (abort failed multipart uploads after 7 days, expire old versions after 90) | Switch |
| Access control | Block all public access (4 settings) | Required |
| | ACLs disabled (`BucketOwnerEnforced`) | Required |
| Data in transit | HTTPS only (bucket policy) | Required |
| | TLS 1.2 minimum (`s3:TlsVersion`) | Switch |
| | Reject unencrypted uploads | Switch |
| Monitoring | Access logging to a protected `-access-logs` bucket (private, encrypted, ACLs off, writable only by the S3 logging service for that source bucket, HTTPS only) | Switch |
| Governance | Tags: ManagedBy, Environment, DataClassification, Owner | Always applied |

### EC2 controls (12)

| Category | Control | Level |
|---|---|---|
| Instance hardening | IMDSv2 required, hop limit 1 | Required |
| | Instance tags hidden from the metadata service | Always applied |
| | Termination protection (lifted only by an explicit delete in the app) | Switch |
| | Detailed (1-minute) monitoring | Switch |
| Data protection | Encrypted gp3 root volume, deleted with the instance | Required |
| Network | SSH never open to `0.0.0.0/0` / `::/0`; CIDRs validated, ranges broader than /8 rejected | Required |
| | Dedicated security group per instance | Always applied |
| | Restricted outbound traffic (allow-all egress removed) | Switch |
| | No public IP (private-only) | Switch |
| Access | IAM instance profile instead of stored keys | Always applied |
| | Session Manager (`AmazonSSMManagedInstanceCore`) so no SSH or open ports are needed | Switch |
| Governance | Tags: ManagedBy, Environment, DataClassification, Owner, Name | Always applied |

**Data classification** (`public-approved`, `internal`, `confidential`, `restricted`) tightens the rules: *restricted* S3 data must use KMS, versioning and logging; a *restricted* EC2 workload must have no public IP and restricted egress.

### EC2 browser SSH

For a new public IPv4 instance, enable **EC2 Instance Connect** in the EC2 provisioning form. For an existing CloudTrap-provisioned instance, use **Inventory → Enable browser SSH**. CloudTrap adds a separate TCP 22 rule for the regional AWS-managed EC2 Instance Connect IPv4 prefix list. Open the AWS EC2 console and choose **Connect → EC2 Instance Connect → Connect using a Public IP**.

Update the CloudTrap backend identity with the current `iam_policy.json` so it can look up managed prefix lists and verify the target security group is dedicated. Your AWS console identity also needs permission to use EC2 Instance Connect. Custom AMIs need the EC2 Instance Connect package.

### IAM role controls (10)

Pick a **use case** (S3 read & write, S3 read-only, CloudWatch Logs writer, SSM parameters, Secrets Manager read, SQS consumer, DynamoDB table access) to fill in the permissions, or write your own.

| Category | Control | Level |
|---|---|---|
| Trust | Trust limited to one principal: one AWS service (EC2, Lambda, ECS tasks) **or** people in this account | Always applied |
| | Confused-deputy protection: `aws:SourceAccount` in the trust policy (ECS tasks, where AWS supports it) | Switch |
| | MFA to assume the role (`aws:MultiFactorAuthPresent` in the trust policy, for “people in this account”) | Switch |
| Permissions | No wildcard actions (`*`, `s3:*`) or wildcard resources | Required |
| | **No privilege-escalation actions** (`iam:PutRolePolicy`, `iam:CreateAccessKey`, `iam:AttachRolePolicy`, `iam:UpdateAssumeRolePolicy`, …) — also caught through patterns such as `iam:Create*` | Required |
| | **Permissions boundary** (`cp-permissions-boundary`): a fixed ceiling that allows common workload services and denies all IAM, Organizations and account actions, so the role can never widen its own access | Switch |
| | Require TLS: a `Deny` statement for any request made without HTTPS | Switch |
| | Limit to one region (`aws:RequestedRegion`) | Switch |
| Delivery | Create an EC2 instance profile with the role (EC2-trusted roles) | Switch |
| Governance | Tags: ManagedBy, SecurityBaseline, Environment, DataClassification, Owner | Always applied |

Beyond the controls: actions must be well-formed (`service:Action`), resources must be ARNs, partial wildcards and service-wide ARNs raise advisories, `iam:PassRole` / `sts:AssumeRole` warn, session length is 1–12 hours (AWS's range), and the review step shows the **trust policy, permissions policy and boundary** exactly as they will be created. A *restricted* role requires the boundary, TLS and a region lock. Creating a role whose name already exists is refused (the app never overwrites a role it didn't create), a failed creation rolls back everything it made, and deleting a role also removes its instance profile, managed policies and inline policies.

Names are free-form: `cp-` is only the suggested prefix (lowercase, because S3 bucket names must be), and nothing is flagged for using another one. Blocked create requests (a public bucket, SSH open to the world, a wildcard policy) raise a **blocked attempt** alert, so refused requests are visible too.

Advisories (non-blocking) include: no owner tag, controls switched off, a public SSH range, costly instance types, MFA off, sessions over 4 hours.

The app also refuses to **overwrite** something it didn't create: *provisioning* a bucket or role whose name already exists produces a clear `409` error instead of being silently reconfigured.

### Adding an existing resource to monitoring
**Inventory → Add an existing resource** brings a bucket, instance (by id and region) or role you already have under the same monitoring. **Find in my AWS account** lists what isn't monitored yet. Importing is read-only and scans straight away, so weaknesses that already exist raise alerts immediately:

- **Required (alerts if missing):** public access blocked, default encryption, HTTPS-only policy and versioning (S3); IMDSv2 and no world-open security groups (EC2); no `*` on `*` policy, no administrator policy, no trust-for-everyone (IAM).
- **Snapshotted (alerts only if changed later):** an existing bucket policy and logging, an instance's termination protection and instance profile, a role's own inline policies, attached managed policies and trust policy.
- **Careful with your resource:** Auto-remediate merges into an existing bucket policy rather than replacing it, restores a role's snapshot rather than a generated default, and refuses to rewrite a public bucket policy you wrote. **Stop monitoring** never deletes or terminates anything.
- The recommended IAM policy gains read-only access for this (`ImportExistingS3ReadOnly`, `ImportExistingIAMReadOnly`). Auto-remediating an imported resource whose name is outside `cp-*` needs write access to it, which the policy deliberately does not grant: attach it yourself if you want one-click fixes there.

## Alerting: how you find out when something is weakened

CloudTrap alerts you when a resource is **misconfigured, weakened, stopped, terminated or deleted**, through three layers that all feed the same alert feed and the same notification channels.

```mermaid
flowchart LR
    A[Live monitor<br/>re-checks every resource<br/>every 5 min] --> D[Alert]
    B[CloudTrail → EventBridge → Lambda<br/>near-instant, optional] --> D
    C[Threat Lab<br/>live fire or fake drills] --> D
    D --> E[Alert feed<br/>+ one-click fix]
    D --> F[Slack/Teams · Email · SNS]
```

### 1. Live monitor (on by default, no extra AWS setup)
Every `MONITOR_INTERVAL_SECONDS` (default 300, `0` = off) the server re-reads every resource it provisioned and compares it with the secure configuration stored when it was created. Click **Scan now** on the Monitoring page to run it immediately.

| Resource | What it alerts on |
|---|---|
| **S3** | public access block weakened or removed · bucket made public by a policy · encryption removed or downgraded · access logging off · versioning suspended · HTTPS/TLS policy removed · ACLs re-enabled · **bucket deleted** · access lost |
| **EC2** | **instance terminated** or stopped · IMDSv2 no longer required · **security group open to the internet** · outbound traffic unrestricted again · termination protection removed · unexpected public IP · instance profile detached |
| **IAM** | **role deleted** · trust policy changed (critical if anyone can assume it) · permissions boundary removed · permissions policy edited or deleted · wildcard (`*` on `*`) inline policy · administrator or any other managed policy attached |

Alert behaviour is designed to be useful rather than noisy:
- **One alert per problem.** A misconfiguration that stays unfixed raises a single alert, not one per scan.
- **Auto-resolve.** If someone fixes the problem by hand, the alert becomes *resolved* on the next scan. If they break it again, a fresh alert is raised.
- **AWS errors are not attacks.** If AWS throttles or a check fails, the scan reports the error instead of raising or silencing alerts.
- Severity: **critical** (public exposure, open SSH, wildcard/admin/trust-for-everyone, IMDSv1), **high** (terminated/deleted, encryption/logging/HTTPS removed, boundary removed), **medium** (stopped, versioning suspended, extra policy, no egress limit).

### 2. CloudTrail events (optional, near-instant, covers more than the dashboard's own resources)
`infra/` contains Terraform that forwards risky API calls (CloudTrail → EventBridge → Lambda). The Lambda runs the **same rules file** as the dashboard (`backend/app/monitoring/rules.py` is packaged into the Lambda by Terraform, so they can't drift apart), posts alerts to `POST /api/alerts/` with a shared `X-Ingest-Token`, and can also publish to SNS. Redelivered events are ignored (de-duplicated by CloudTrail event id), and events are linked to the matching tracked resource.

### 3. Notifications
**Settings → Alert notifications** (admins) delivers alerts to:

| Channel | Notes |
|---|---|
| **Webhook** | Slack, Microsoft Teams, Discord, ntfy… HTTPS only. Hosts resolving to private/internal addresses are refused (SSRF protection), checked again at send time. |
| **Email (SMTP)** | STARTTLS or SSL only. Gmail, SES, Office 365… |
| **Amazon SNS** | Publishes with the stored AWS key (topic must match `cp-*` under the recommended IAM policy). |

Each channel has a minimum severity (e.g. only *high and critical*), can be paused, and has **Send test**. Channel settings (webhook URLs, SMTP passwords) are **encrypted at rest and never shown again**. Delivery failures are recorded on the channel and never block alerting. Until a channel exists, the Monitoring page says so.

### An alert closes only when the resource is really secure
This is a rule the whole app follows:
- **Auto-remediate** applies the fix, then **re-reads AWS** and closes the alert (`remediated`) only if the problem is gone. If AWS still reports it, the alert **stays open** and tells you why.
- **Re-check** looks at AWS again right now. Secure → the alert closes (`resolved`). Still vulnerable → it stays open.
- If you fix something by hand, the next live scan resolves the alert on its own.
- **Acknowledge** only means "I've seen it" — the alert stays open (and isn't duplicated) until the resource is actually secure. There is no way to close a real alert by hand.
- Things that **can't be undone** (a terminated instance, a deleted bucket or role) explain what to do instead (re-provision), and the alert stays open.

Auto-remediate restores the secure configuration stored at provisioning time: re-enables public-access blocks, encryption, versioning, logging and the HTTPS/TLS policy; closes open security groups; requires IMDSv2 again; restores termination protection and the instance profile; restores a role's trust policy, permissions policy and boundary; deletes rogue inline policies and detaches unexpected managed policies.

### Threat Lab: two modes

**Live fire (real)** — creates a *real* vulnerability so you can practise the whole response on actual AWS resources.
1. Pick an attack, e.g. *open SSH to the internet*, *attach AdministratorAccess*, *turn off Block Public Access*, *re-enable IMDSv1*, *allow all outbound traffic*, *suspend versioning*.
2. CloudTrap creates its own **disposable victim** (`cp-threatlab-xxxxxx`, tagged `ThreatLab=true`) from the hardened templates: a lab bucket, role or instance. **Your own resources are never touched.**
3. The weakness is **really applied in AWS** (e.g. port 22 is genuinely opened to `0.0.0.0/0`).
4. The live monitor detects it and raises a real alert (labelled *Threat Lab · real*), sent to your notification channels.
5. You secure it with **Auto-remediate** (or by hand + **Re-check**). The alert closes only after AWS is verified secure.
6. **Clean up lab** deletes the victims (the alerts close because the vulnerable resources are gone).

Safety: every scenario is reversible, none exposes data (the lab bucket is empty, the lab role can't be assumed by anyone, the lab instance has no login key), and the dangerous ones tell you so before you launch. Irreversible actions (terminate/delete) are not offered in live fire. The lab EC2 instance is a `t3.micro`; it costs a few cents per day until you clean up.

**Detection drill (fake)** — injects a fake CloudTrail event through the same detection rules. It proves rules and notification channels work, but nothing in AWS changes, so there is nothing to secure: drill alerts (*simulation*) can only be **dismissed**, never "remediated". The drills also include irreversible events (instance terminated, trail stopped, role trust opened to everyone) that are unsafe to do for real.

## The app, page by page

| Page | Purpose |
|---|---|
| **Overview** | What the app does, live status (mode, account, resources, alerts), a getting-started checklist |
| **Provision** | Create an S3 bucket, EC2 instance or IAM role (Configure → Review → Deploy) |
| **Inventory** | Everything provisioned, with the controls applied. Delete removes the resource from AWS too |
| **Monitoring** | Live-monitor status with **Scan now**, the alert feed (Auto-remediate / Acknowledge), and the Threat Lab |
| **Audit log** | Chronological record of every create, delete, settings change, simulation and remediation |
| **Users** *(admin)* | Create users, assign roles, reset passwords, disable or delete accounts |
| **Settings** *(admin)* | Switch between **Real AWS** and **Simulation**, manage **encrypted AWS access keys**, **alert notification channels**, view the recommended IAM policy |

## The browser-only demo

The same React app built with `VITE_DEMO=true` can run with no backend and no sign-in. It is deployed to GitHub Pages by `.github/workflows/pages.yml`, but **GitHub Pages is not available for a private repository on the free plan**, so that site is offline while the repo is private. Make the repository public and set *Settings → Pages → Source* to *GitHub Actions* to publish it at `https://<owner>.github.io/Cloud-Project/app/`, or build it yourself (below) and host it anywhere static. Instead of calling the Python backend it talks to a **simulated backend that runs in your browser** (`frontend/src/demo/`): a small model of an AWS account plus a port of the product logic — templates and guardrails, the live drift monitor, alerts with verified remediation, the live-fire Threat Lab, and notification channels. It behaves like the real app, with these differences:

- It never touches AWS, never sends a notification and stores nothing outside your browser (`localStorage`; **Reset demo** wipes it).
- You are signed in as an admin automatically; AWS keys can't be added; the demo uses a fixed region.
- The template catalog and IAM policy shown are exported from the backend (`python scripts/export_demo_data.py`); a backend test fails if they go stale. The demo engine has its own self-test: `cd frontend && npm run test:demo`.

Once Pages is enabled, GitHub Actions rebuilds the demo and the project site on every push to `main` that touches `docs/` or `frontend/`. To build it locally: `cd frontend && VITE_DEMO=true npm run build` (add `-- --base=/your/path/` if you host it in a sub-folder).

## Mobile and installable (PWA)

The interface is responsive: a sidebar on desktop, a bottom tab bar on phones, tables that collapse into cards, and review dialogs that become bottom sheets. It is also a Progressive Web App — you can **install it** from the browser (an *Install app* button appears when the browser offers it) and it opens like a native app. A service worker caches the app shell so the UI opens instantly and offline; **API responses are never cached**, so what you see about your AWS resources is always live (offline, the app shows a clear “backend offline” banner).

The service worker is only registered in production builds. To try the installable version:

```bash
cd frontend
npm run build
npm run preview        # http://localhost:4173 (proxies /api to the backend on :8000)
```

## Run it locally

Prerequisites: Python 3.11+, Node.js 18+.

```bash
# Backend (terminal 1)
cd backend
python -m pip install -r requirements.txt
cp .env.example .env            # on Windows: copy .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```bash
# Frontend (terminal 2)
cd frontend
npm install
npm run dev                     # http://localhost:5173
```

API docs (development only): <http://127.0.0.1:8000/docs> · Health: <http://127.0.0.1:8000/api/health>

### First run: create the admin account

The app requires sign-in. On the very first start no users exist, so the backend prints a **one-time setup code** in its terminal:

```
FIRST-RUN SETUP: no users exist yet.
  Open the app and create the admin account with this code:
    A1B2-C3D4-E5F6-0718
```

Open the app, enter that code, choose an admin username and a password (12+ characters), and you are signed in. The code proves you control the server, so a stranger who finds a fresh deployment can't claim the admin account. It stops working once the account exists.

### AWS connection

The backend uses real AWS credentials from the vault or the standard AWS credential chain. Provisioned resources may incur charges. If you used the former local emulator, start with a separate database for real AWS to avoid carrying over emulator inventory.

**Getting keys:** AWS Console → IAM → Users → *a dedicated user* → Security credentials → *Create access key* → “Application running outside AWS”. Attach [`iam_policy.json`](iam_policy.json) to that user so it can do only what CloudTrap needs (S3 and IAM actions limited to `cp-*` names; EC2 limited to `us-east-1`; `iam:PassRole` only for `cp-*` roles passed to EC2). Then **Settings → AWS access keys → Add key**: the key is verified with AWS, encrypted, and stored in the vault (see below).

> ⚠️ EC2 instances cost money until terminated — delete them from **Inventory**.

### Tests

```bash
cd backend
python -m pip install -r requirements-dev.txt
python -m pytest
```

The backend tests and demo-engine self-test cover sign-in, sessions, CSRF, roles, lockout, the encrypted key vault, guardrails, the template catalog and every profile, S3 policies/lifecycle/ownership/log-bucket protection, IAM trust/boundary/escalation rules, the live drift monitor (detect, de-duplicate, auto-resolve, remediate), CloudTrail rules, notification channels, the live-fire Threat Lab and verify-before-close, EC2 egress/Session Manager/private networking, the API lifecycle (create, duplicate-name conflicts, delete) and the detection rules. Backend tests intercept AWS calls with Moto.

## Security: sign-in, roles and AWS key management

### Sign-in and sessions
- **Passwords** are hashed with **Argon2id**; plain passwords are never stored or logged. Minimum 12 characters; common passwords and ones containing the username are rejected.
- **Sessions** are server-side. The browser holds a random token in an **HttpOnly, SameSite=Strict** cookie (JavaScript can't read it; `Secure` is enforced when `COOKIE_SECURE=true` or in production). Only a SHA-256 hash of the token is stored, so a database leak can't be replayed. Sessions end after **12 hours** or **60 minutes idle** (both configurable) and can be revoked.
- **CSRF protection:** every state-changing request must echo a second token in an `X-CSRF-Token` header that is checked against the session.
- **Brute-force defence:** 5 wrong passwords lock the account for 15 minutes, and there is a per-IP rate limit. Error messages and response times don't reveal whether a username exists.
- Changing your password signs out your other devices; changing a user's role, disabling them or resetting their password signs them out immediately. At least one active admin must always exist.
- **Everything is audited** with the real username: sign-ins (and failures), password changes, user changes, key changes, and every provisioning action.

### Roles

| Role | Can |
|---|---|
| **viewer** | See resources, alerts and the audit log (read-only) |
| **operator** | Everything a viewer can, plus provision/delete resources, run the Threat Lab, remediate and acknowledge alerts |
| **admin** | Everything, plus manage users, AWS access keys and settings |

The UI hides what you can't do, but the **server enforces** every rule: every API route requires a session and a sufficient role (only `/api/health` and the sign-in/setup endpoints are public).

### AWS access key vault
AWS access keys are managed in **Settings → AWS access keys** (admins only):
- A key is **verified with AWS (`sts:GetCallerIdentity`) before it is stored**; invalid keys are rejected.
- The secret (and optional session token) is **encrypted at rest** (Fernet: AES + HMAC) with a master key kept **outside the database**: `APP_MASTER_KEY`, or an auto-generated `backend/.master.key`. **Back that key up** — without it stored credentials can't be decrypted (you would just re-enter them).
- Secrets are **write-only**: no endpoint returns them; the UI shows only a masked key ID, the AWS account and ARN, and when it was last verified.
- Several keys can be stored, one active at a time. **Rotate** by adding the new key (activate it), confirming things work, then deleting the old key here and in IAM.
- Secrets never appear in logs or the audit log.
- **Migration:** if AWS keys are found in plain text in `.env` at startup, they are moved into the vault and blanked in `.env` automatically.
- **Best of all, store no keys:** when hosted on AWS (EC2/ECS/Lambda) leave the vault empty and give the server an **IAM role**; CloudTrap then uses the default AWS credential chain.

### One container, one port
The backend can serve the built web app itself, so the whole product is a single process behind a single HTTPS endpoint:

```bash
docker build -t cloud-project .
docker run -p 8000:8000 -e SETUP_CODE=choose-a-long-code cloud-project   # http://localhost:8000
```

Without Docker: run `npm run build` in `frontend/` and start the backend; if `frontend/dist` exists it is served at `/` (override the folder with `FRONTEND_DIST`). The API always takes precedence, and the app gets its own strict Content-Security-Policy.

**Hosted with real accounts (Vercel + Railway):**

1. **API + database (Railway):** create a project, add a *PostgreSQL* database and a service from this repo (it builds the `Dockerfile`). Set the service variables `DATABASE_URL` (reference the Postgres one), `APP_MASTER_KEY` (`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`, keep it safe: it decrypts stored AWS keys), `SETUP_CODE` (needed to create the first admin), and `ENVIRONMENT=production`, then generate a public domain. Accounts, inventory and the key vault live in Postgres, so they survive redeploys.
2. **Web app (Vercel):** in `frontend/vercel.json` set the `/api` rewrite destination to the Railway domain, then deploy the `frontend` folder (Root Directory = `frontend`). Vercel serves the UI and forwards `/api/*` to Railway, so the browser only talks to one origin and the secure cookies keep working.

Open the Vercel URL, create the first (admin) account with your setup code, then add users under *Users*. Any container host works for step 1 (the image honours `$PORT`).

**Per-user data:** every account sees and manages only its own inventory, alerts, Threat Lab victims and activity log. Another user's resource answers 404, so it can't be listed, changed or guessed.

**Any container host** (Fly.io, Railway, Cloud Run, ECS, App Runner, a VPS…): build the image and set the environment variables below. The container serves the API and the web app on one port (`$PORT` is honoured) and trusts the platform's HTTPS proxy headers. Add a dedicated AWS access key in Settings or configure credentials through the standard boto3 chain. Containers usually have an ephemeral disk, so mount a persistent volume at `/app/data` to keep users and data across restarts.

`SETUP_CODE` is optional: if you don't set it the one-time code is printed in the startup log. `APP_MASTER_KEY` may be any long random secret (it doesn't have to be a Fernet key).

### Deploying publicly
1. **Serve over HTTPS only.** Put the app behind a reverse proxy or load balancer that terminates TLS (Caddy, nginx, an AWS ALB…). Never expose `uvicorn` or the Vite dev server directly.
2. Serve the built frontend (`npm run build` → `frontend/dist`) and proxy `/api` to the backend **on the same domain**, so cookies stay first-party.
3. Set these in `backend/.env` (see `.env.example`):
   ```
   ENVIRONMENT=production        # hides /docs and internal error details, forces Secure cookies
   COOKIE_SECURE=true
   CORS_ORIGINS=https://aegis.example.com
   APP_MASTER_KEY=<generate once: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())">
   TRUST_PROXY_HEADERS=true      # only if your proxy sets X-Forwarded-For (enables per-IP rate limits)
   ```
4. Start the backend, read the **setup code** from its log, and create the admin account immediately.
5. Use a **dedicated IAM user** (or role) limited by [`iam_policy.json`](iam_policy.json). Use the browser-only demo for public demonstrations.
6. Keep `backend/.env`, `backend/.master.key` and `dashboard.db` private and backed up; they are in `.gitignore`.
7. Rate-limit `/api/auth/*` at the proxy as well, and keep dependencies updated.
8. For the monitoring Lambda, set the same `ALERT_INGEST_TOKEN` on the backend and the Terraform `ingest_token` variable; the Lambda sends it as `X-Ingest-Token` because it has no browser session.

## Architecture

```
frontend/ (React + Vite)         backend/ (FastAPI)                     AWS
 Overview  Provision …   ──REST──▶ routers/   s3 ec2 iam alerts audit simulate settings
                                   guardrails/  validate_*_request  (errors block, warnings advise)
                                   templates/   secure defaults merged with your input
                                   provisioners/ boto3 calls (+ rollback)   ──▶ S3 / EC2 / IAM
                                   monitoring/  detection rules
                                   SQLite       resources · alerts · audit_logs
```

| Path | Responsibility |
|---|---|
| `backend/app/routers` | HTTP endpoints: `/api/{s3,ec2,iam}/{preview,create}`, list, delete; `/api/alerts`, `/api/audit`, `/api/simulate`, `/api/settings` |
| `backend/app/guardrails` | Per-service rules returning `error` / `warning` messages |
| `backend/app/templates` | Secure default configs and policy generators |
| `backend/app/provisioners` | boto3 logic, AMI lookup, rollback on failure; `aws_client.py` uses the credential vault or standard AWS credential chain |
| `backend/app/monitoring/rules.py` | The five detection rules (shared with the Lambda) |
| `backend/app/models.py` | `Resource`, `Alert`, `AuditLog` tables |
| `frontend/src/components` | Pages and forms; `ui.jsx` holds shared pieces (toasts, confirm dialog, fields) |
| `infra/` | Terraform for CloudTrail, EventBridge, Lambda and SNS |
| `iam_policy.json` | Least-privilege policy for the identity the backend runs as |

## Limitations

- Sessions, rate limits and the login lockout are held in one process/SQLite database. To run several replicas, move them to a shared store (Redis/Postgres).
- Resources are tracked in the local SQLite database; resources created outside CloudTrap aren’t discovered.
- EC2 instances are launched into the account’s default VPC with a 20 GiB encrypted root volume.
- `privileged_key_created` flags *every* new access key (it doesn’t yet check whether the user is privileged).
- Continuous monitoring in real AWS requires deploying the Terraform in `infra/`; the app alone detects only simulated events and events posted to `/api/alerts/`.
# CloudTrap
