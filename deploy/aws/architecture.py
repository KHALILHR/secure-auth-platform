"""Generate deploy/aws/architecture.svg (secure SecureAuth AWS architecture with explanations)."""
import sys
from html import escape

OUT = sys.argv[1]
W, H = 1800, 1440
F = "Segoe UI, Arial, sans-serif"

C = {
    "ink": "#16191f", "muted": "#545b64", "navy": "#232F3E",
    "sec": "#DD344C", "net": "#8C4FFF", "cmp": "#ED7100", "db": "#C925D1", "mgmt": "#E7157B",
    "sto": "#7AA116", "blue": "#147EBA",
    "pub_bg": "#EEF6E8", "pub_bd": "#7AA116", "app_bg": "#E8F2FA", "app_bd": "#147EBA",
    "dat_bg": "#F7EEF9", "dat_bd": "#C925D1",
}
parts = []


def add(s):
    parts.append(s)


def text(x, y, s, size=14, weight="normal", fill=None, anchor="start", italic=False):
    st = ' font-style="italic"' if italic else ""
    add(f'<text x="{x}" y="{y}" font-family="{F}" font-size="{size}" font-weight="{weight}" '
        f'fill="{fill or C["ink"]}" text-anchor="{anchor}"{st}>{escape(s)}</text>')


def rect(x, y, w, h, fill="none", stroke="none", sw=1.5, rx=6, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')


def icon(x, y, label, color, size=44):
    rect(x, y, size, size, fill=color, rx=8)
    fs = 13 if len(label) <= 4 else 11
    text(x + size / 2, y + size / 2 + fs / 3 + 1, label, size=fs, weight="bold", fill="#fff", anchor="middle")


def badge(x, y, n):
    add(f'<circle cx="{x}" cy="{y}" r="13" fill="{C["navy"]}" stroke="#fff" stroke-width="2"/>')
    text(x, y + 5, str(n), size=14, weight="bold", fill="#fff", anchor="middle")


def arrow(points, color=None, dash=None, width=2.2):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    pts = " ".join(f"{x},{y}" for x, y in points)
    add(f'<polyline points="{pts}" fill="none" stroke="{color or C["ink"]}" stroke-width="{width}"{d} marker-end="url(#arr)"/>')


def label_bg(x, y, s, size=12, fill=None, color=None):
    w = len(s) * size * 0.56 + 12
    rect(x - w / 2, y - size, w, size + 8, fill="#fff", stroke=color or "#c9ced6", sw=1, rx=4)
    text(x, y + 1, s, size=size, fill=fill or C["ink"], anchor="middle")


add(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">')
add('<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
    '<path d="M0,0 L10,5 L0,10 z" fill="context-stroke"/></marker></defs>')
rect(0, 0, W, H, fill="#ffffff", rx=0)

# ---------------------------------------------------------------- title
rect(0, 0, W, 58, fill=C["navy"], rx=0)
text(24, 37, "PROJECT: SecureAuth", size=22, weight="bold", fill="#fff")
text(262, 37, "— Secure AWS architecture (ECS Fargate) for a classified-document vault · corrected design",
     size=19, fill="#d5dbe3")

# ---------------------------------------------------------------- Internet column
rect(16, 74, 176, 816, fill="#f7f8fa", stroke="#aab7c4", sw=1.5)
text(104, 100, "Internet", size=17, weight="bold", anchor="middle")
add(f'<circle cx="104" cy="186" r="15" fill="none" stroke="{C["ink"]}" stroke-width="2.5"/>')
add(f'<path d="M78,232 Q104,196 130,232" fill="none" stroke="{C["ink"]}" stroke-width="2.5"/>')
text(104, 256, "Agents & admin", size=14, weight="bold", anchor="middle")
text(104, 274, "(browser)", size=13, fill=C["muted"], anchor="middle")
text(104, 300, "HTTPS only", size=12, fill=C["muted"], anchor="middle")
text(104, 318, "HTTP → 301", size=12, fill=C["muted"], anchor="middle")

# ---------------------------------------------------------------- region + WAF
rect(206, 74, 1290, 816, fill="none", stroke="#232F3E", sw=1.5)
text(222, 98, "AWS Region us-east-1 (Learner Lab) · any region in production", size=15, weight="bold")
rect(220, 160, 140, 120, fill="#fff5f6", stroke=C["sec"], sw=1.5)
icon(268, 170, "WAF", C["sec"])
text(290, 236, "AWS WAF", size=14, weight="bold", anchor="middle")
text(290, 254, "managed rules", size=12, fill=C["muted"], anchor="middle")
text(290, 270, "+ rate limits", size=12, fill=C["muted"], anchor="middle")
badge(222, 162, 1)

# ---------------------------------------------------------------- VPC + AZs
rect(376, 110, 1106, 768, fill="none", stroke=C["net"], sw=2)
text(392, 132, "Amazon VPC 10.0.0.0/16  ·  2 Availability Zones", size=15, weight="bold", fill=C["net"])
rect(392, 142, 528, 726, fill="none", stroke="#7f8b99", sw=1.2, dash="7 5")
rect(938, 142, 528, 726, fill="none", stroke="#7f8b99", sw=1.2, dash="7 5")
text(656, 160, "Availability Zone A", size=13, weight="bold", fill=C["muted"], anchor="middle")
text(1202, 160, "Availability Zone B", size=13, weight="bold", fill=C["muted"], anchor="middle")

# subnets: public / app / data in each AZ
for x0, a, b, c in ((404, "10.0.0.0/24", "10.0.10.0/24", "10.0.20.0/24"),
                    (950, "10.0.1.0/24", "10.0.11.0/24", "10.0.21.0/24")):
    rect(x0, 170, 504, 108, fill=C["pub_bg"], stroke=C["pub_bd"])
    text(x0 + 10, 188, f"Public subnet {a}", size=12, weight="bold", fill="#4d6b12")
    rect(x0, 292, 504, 300, fill=C["app_bg"], stroke=C["app_bd"])
    text(x0 + 10, 310, f"Private app subnet {b}", size=12, weight="bold", fill="#0f5a87")
    rect(x0, 606, 504, 250, fill=C["dat_bg"], stroke=C["dat_bd"])
    text(x0 + 10, 624, f"Private data subnet {c}", size=12, weight="bold", fill="#8a1a90")

text(420, 262, "✗ no NAT Gateway", size=12, weight="bold", fill=C["sec"])
text(966, 262, "✗ no NAT Gateway", size=12, weight="bold", fill=C["sec"])

# ALB spanning both AZs
rect(760, 196, 336, 70, fill="#fff", stroke=C["net"], sw=2)
icon(772, 209, "ALB", C["net"])
text(826, 224, "Application Load Balancer", size=14, weight="bold")
text(826, 242, "HTTPS :443 · TLS 1.2/1.3 only", size=12, fill=C["muted"])
text(826, 258, "HTTP :80 → 301 · bad headers dropped", size=12, fill=C["muted"])
badge(762, 198, 2)
# ACM certificate
icon(1130, 205, "ACM", C["sec"], size=36)
text(1174, 220, "ACM certificate", size=12, weight="bold")
text(1174, 236, "on the :443 listener", size=12, fill=C["muted"])
add(f'<line x1="1096" y1="230" x2="1128" y2="223" stroke="{C["sec"]}" stroke-width="1.5" stroke-dasharray="4 3"/>')

# user -> WAF -> ALB
arrow([(150, 220), (218, 220)])
arrow([(360, 220), (758, 220)])
label_bg(560, 216, "HTTPS (filtered)", size=12)

# ECS cluster
rect(416, 330, 1038, 166, fill="none", stroke=C["cmp"], sw=1.8, dash="8 5", rx=8)
text(430, 348, "Amazon ECS cluster (AWS Fargate)  ·  auto-scaling 2–4 tasks on CPU 60 %", size=13, weight="bold", fill="#a14d00")
badge(418, 332, 4)
for tx in (430, 976):
    rect(tx, 358, 462, 128, fill="#fff", stroke=C["cmp"], sw=1.5)
    text(tx + 12, 376, "Fargate task  ·  no public IP", size=12, weight="bold", fill="#a14d00")
    rect(tx + 14, 386, 196, 54, fill="#fff8f0", stroke=C["cmp"])
    icon(tx + 22, 392, "NGX", "#009639", size=42)
    text(tx + 72, 408, "Nginx sidecar :8080", size=12, weight="bold")
    text(tx + 72, 424, "headers · rate limit", size=11, fill=C["muted"])
    text(tx + 72, 437, "real client IP", size=11, fill=C["muted"])
    rect(tx + 250, 386, 198, 54, fill="#fff8f0", stroke=C["cmp"])
    icon(tx + 258, 392, "APP", C["cmp"], size=42)
    text(tx + 308, 408, "Flask + Gunicorn", size=12, weight="bold")
    text(tx + 308, 424, "127.0.0.1:8000", size=11, fill=C["muted"])
    text(tx + 308, 437, "Argon2id · AES-GCM", size=11, fill=C["muted"])
    arrow([(tx + 210, 413), (tx + 248, 413)], width=1.8)
    text(tx + 231, 476, "read-only root FS · non-root · all capabilities dropped · IAM task role = 0 permissions",
         size=11, fill=C["muted"], anchor="middle")
badge(446, 388, 3)

# ALB -> tasks
arrow([(860, 266), (860, 286), (625, 286), (625, 384)], color=C["net"])
arrow([(1000, 266), (1000, 286), (1165, 286), (1165, 384)], color=C["net"])
label_bg(715, 290, "HTTP :8080 · ALB SG only", size=11, color=C["net"])
badge(820, 286, 8)

# VPC endpoints strip
rect(416, 516, 1038, 62, fill="#f4f0ff", stroke=C["net"], sw=1.5)
icon(830, 525, "VPCE", C["net"])
text(884, 543, "VPC endpoints (private access to AWS APIs, no Internet)", size=13, weight="bold", fill="#5a2fc2")
text(884, 562, "Interface: ECR (api, dkr) · CloudWatch Logs · Secrets Manager · Gateway: S3", size=12, fill=C["muted"])
badge(418, 518, 5)
arrow([(1454, 546), (1508, 546)], color=C["net"], dash="5 4")

# data tier
def db_box(x, title, l1, l2, l3, label, color, dashed=False):
    rect(x, 640, 228, 142, fill="#fff", stroke=color, sw=1.8, dash="6 4" if dashed else None)
    icon(x + 12, 652, label, color)
    text(x + 64, 668, title, size=13, weight="bold")
    text(x + 64, 686, l1, size=12, fill=C["muted"])
    text(x + 12, 718, l2, size=12, fill=C["muted"])
    text(x + 12, 736, l3, size=12, fill=C["muted"])


db_box(424, "RDS MariaDB 11.4", "primary", "TLS required · KMS at rest", "backups 7 days · user w/o DROP", "RDS", C["db"])
text(436, 762, "documents AES-256-GCM", size=12, weight="bold", fill="#8a1a90")
text(436, 776, "encrypted by the app first", size=11, fill=C["muted"])
db_box(670, "ElastiCache Redis 7", "primary", "sessions + rate counters", "TLS + AUTH token · KMS", "REDIS", "#C7131F")
db_box(970, "RDS standby", "Multi-AZ (option)", "automatic failover", "same encryption", "RDS", C["db"], dashed=True)
db_box(1216, "Redis replica", "Multi-AZ (option)", "automatic failover", "same encryption", "REDIS", "#C7131F", dashed=True)
badge(426, 642, 6)
badge(672, 642, 7)
add(f'<line x1="652" y1="800" x2="1084" y2="800" stroke="{C["db"]}" stroke-width="1.6" stroke-dasharray="6 4"/>')
add(f'<line x1="652" y1="790" x2="652" y2="800" stroke="{C["db"]}" stroke-width="1.6"/>')
arrow([(1084, 800), (1084, 784)], color=C["db"], width=1.6)
text(660, 818, "synchronous replication (when DbMultiAZ=true)", size=11, fill=C["muted"])

# tasks -> data
arrow([(620, 486), (620, 638)], color=C["db"])
arrow([(800, 486), (800, 638)], color="#C7131F")
label_bg(620, 600, "TLS :3306", size=11, color=C["db"])
label_bg(800, 600, "TLS :6379", size=11, color="#C7131F")

# legend
rect(26, 806, 156, 70, fill="#fff", stroke="#c9ced6", sw=1)
add(f'<line x1="36" y1="828" x2="66" y2="828" stroke="{C["ink"]}" stroke-width="2.2"/>')
text(72, 832, "request path", size=11, fill=C["muted"])
add(f'<line x1="36" y1="856" x2="66" y2="856" stroke="{C["net"]}" stroke-width="2" stroke-dasharray="5 4"/>')
text(72, 860, "AWS API (private)", size=11, fill=C["muted"])

# ---------------------------------------------------------------- right column
rect(1510, 74, 274, 816, fill="#f7f8fa", stroke="#aab7c4", sw=1.5)
text(1647, 100, "Security & monitoring", size=16, weight="bold", anchor="middle")
services = [
    ("IAM", "IAM", C["sec"], "least-privilege roles, MFA"),
    ("KMS", "AWS KMS", C["sec"], "customer key, rotation on"),
    ("SM", "Secrets Manager", C["sec"], "keys & passwords injected"),
    ("ACM", "ACM", C["sec"], "public TLS certificate"),
    ("ECR", "Amazon ECR", C["cmp"], "immutable, scan on push"),
    ("CW", "CloudWatch", C["mgmt"], "logs 90 d · flow logs · WAF"),
    ("CT", "CloudTrail", C["mgmt"], "API audit, log validation"),
    ("GD", "GuardDuty", C["sec"], "threat detection"),
    ("SH", "Security Hub", C["sec"], "AWS best-practice score"),
    ("CFG", "AWS Config", C["mgmt"], "configuration history"),
    ("TRV", "Trivy (open source)", "#1A9C8C", "CVE + IaC scan before push"),
    ("PRW", "Prowler (open source)", "#1A9C8C", "account audit: public/shared"),
]
y = 118
for short, name, color, desc in services:
    icon(1524, y, short, color, size=40)
    text(1574, y + 17, name, size=13, weight="bold")
    text(1574, y + 34, desc, size=11, fill=C["muted"])
    y += 62
badge(1512, 242, 9)
badge(1512, 490, 10)

# ---------------------------------------------------------------- explanations
rect(16, 904, 1768, 404, fill="#fbfbfc", stroke="#aab7c4", sw=1.5)
text(32, 932, "How each layer protects the platform", size=17, weight="bold")
notes = [
    ("AWS WAF", ["AWS managed rules: IP reputation, known bad inputs, OWASP common rules, SQL injection.",
                 "Rate limits per IP: 100 requests / 5 min on /auth/*, 2 000 / 5 min overall. Logs with session cookie redacted."]),
    ("ALB + ACM", ["Only entry point. HTTPS with an ACM certificate, policy TLS 1.2/1.3; port 80 only redirects (301).",
                   "Drops malformed headers and blocks HTTP desync (request smuggling)."]),
    ("Nginx sidecar", ["Adds CSP, HSTS (1 year), X-Frame-Options, nosniff; 30 POST/min on login, 2 MB body (10 MB upload).",
                       "Trusts X-Forwarded-For only from the VPC, so audit log and lockout see the real client IP."]),
    ("Fargate tasks", ["Private subnets, no public IP. Gunicorn listens on 127.0.0.1 only. Read-only filesystem, non-root user,",
                       "all Linux capabilities dropped. The task IAM role has zero permissions: a compromised app cannot call AWS."]),
    ("No Internet egress", ["Private subnets have no route to the Internet (no NAT Gateway): no exfiltration or C2 path.",
                            "ECR, CloudWatch Logs, Secrets Manager and S3 are reached through VPC endpoints."]),
    ("RDS MariaDB", ["Isolated data subnets, TLS mandatory (require_secure_transport), KMS encryption, 7-day backups.",
                     "App user limited to its database, no DROP. Files are AES-256-GCM encrypted by the app before storage."]),
    ("ElastiCache Redis", ["Server-side sessions and shared rate-limit counters (lockout works across all tasks).",
                           "TLS in transit + AUTH token, encrypted at rest with the KMS key."]),
    ("Security groups chain", ["Internet → ALB 443/80 → tasks 8080 → RDS 3306 / Redis 6379 / endpoints 443.",
                               "Each tier accepts traffic only from the previous one; RDS and Redis have no outbound rules."]),
    ("Secrets & keys", ["SECRET_KEY, ENCRYPTION_KEY, HMAC_KEY and DB/Redis passwords live in Secrets Manager (KMS),",
                        "injected at task start, never in the image or Git. RDS master password is used only by the one-off ops task."]),
    ("Detection & audit", ["CloudTrail, GuardDuty, Security Hub and Config watch the account. Open-source Trivy scans images and",
                           "IaC before push; Prowler audits for public or shared resources. Logs kept 90 days + app HMAC audit chain."]),
]
for i, (title, lines) in enumerate(notes):
    col, row = divmod(i, 5)
    x = 36 + col * 878
    yy = 966 + row * 66
    badge(x + 12, yy - 5, i + 1)
    text(x + 34, yy, title, size=14, weight="bold")
    for k, line in enumerate(lines):
        text(x + 34, yy + 19 + k * 18, line, size=13, fill="#333a44")

# ---------------------------------------------------------------- changes vs original
rect(16, 1322, 1768, 104, fill="#fff7f7", stroke=C["sec"], sw=1.5)
text(32, 1348, "Changes from the original diagram", size=16, weight="bold", fill="#a3172b")
changes = [
    ("✗ Amazon Cognito", "SecureAuth is itself the identity system (Argon2id, lockout, audit)"),
    ("✗ S3 presigned URLs", "a bearer link would bypass clearance checks and download audit"),
    ("✗ NAT Gateway", "the app needs no Internet; replaced by VPC endpoints"),
    ("✗ RDS read replicas", "never used by the app; Multi-AZ standby instead"),
    ("+ ElastiCache Redis", "missing: required for sessions and rate limiting"),
]
for i, (t, d) in enumerate(changes):
    x = 32 + i * 352
    text(x, 1378, t, size=14, weight="bold", fill="#1d7a33" if t.startswith("+") else "#a3172b")
    words, line, lines = d.split(), "", []
    for w_ in words:
        if len(line) + len(w_) > 46:
            lines.append(line)
            line = w_
        else:
            line = f"{line} {w_}".strip()
    lines.append(line)
    for k, l in enumerate(lines):
        text(x, 1398 + k * 17, l, size=12, fill=C["muted"])

add("</svg>")
with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(parts))
print("wrote", OUT)
