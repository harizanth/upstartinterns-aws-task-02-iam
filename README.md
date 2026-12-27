# UpStartInterns AWS — Task 02 draft
## IAM and Least Privilege
### Same application as Task 01: WonderMechanica / WonderM4chin Shorts website · us-east-1
### Prepared 25 Dec 2026 · Due 28 Dec 2026 · DRAFT — check against the exact portal brief before submitting

> Placeholders like `<account-id>`, `<likes-table>` and `<site-bucket>` must be replaced with the real names/ARNs if the portal wants a deployed design. No real account ID, password, access key or secret belongs in the submitted document.

## 1. Goal in one line
Every person and every AWS service in this app can do **only the one job it needs, only on the one resource it needs** — so a bug or a stolen credential cannot reach the whole account.

## 2. Rules applied everywhere
1. **Root user is locked away** — MFA on, no access keys, never used for daily work.
2. **Humans sign in as named IAM users / IAM Identity Center users with MFA.** No shared login.
3. **Services use IAM roles, never stored access keys.** Lambda gets temporary credentials from its execution role.
4. **Start from zero permission, add only what is proven needed.** No `AdministratorAccess`, no `AmazonS3FullAccess`, no `Action: "*"` or `Resource: "*"` in app policies.
5. **One role per job.** The Like function and the Contact function get *different* roles, so compromising one cannot read contact messages.
6. **Deny the dangerous things explicitly** where it matters: turning off CloudTrail, deleting logs, making the site bucket public.
7. **Review with IAM Access Analyzer + CloudTrail**, and remove permissions that are never used.

## 3. Who gets what

| Identity | Type | Allowed | Explicitly NOT allowed |
|---|---|---|---|
| Account owner (harizanth) | Human, MFA | Admin only when needed for account/billing/security settings | Daily deploys from root; sharing the login |
| Deployer | Human/CI role, MFA | Upload site files to the one site bucket; create a CloudFront invalidation for the one distribution | Read DynamoDB messages, change IAM, touch billing |
| `like-lambda-role` | Lambda execution role | Write/update **only** the Likes table; write its own CloudWatch log group | Read contact messages, send email, touch S3 |
| `contact-lambda-role` | Lambda execution role | Write **only** the Messages table; send **only** via the verified SES identity to the owner; write its own log group | Read/change Likes, read S3, send mail to anyone else |
| CloudFront (Origin Access Control) | Service principal via bucket policy | `s3:GetObject` on site files in the one private bucket, only from the one distribution | List/delete objects, any other bucket, public access |
| API Gateway | Service | Invoke only the two named Lambda functions | Invoke any other function |

Visitors get **no AWS identity at all**. They only reach CloudFront and the two public API routes (`/api/like`, `/api/contact`), which are throttled in API Gateway — that is the real front door, so IAM is not asked to do a job it cannot do for anonymous users.

## 4. Example least-privilege policies

### 4.1 Like Lambda — can only record a like
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "WriteOnlyLikesTable",
      "Effect": "Allow",
      "Action": ["dynamodb:UpdateItem", "dynamodb:PutItem"],
      "Resource": "arn:aws:dynamodb:us-east-1:<account-id>:table/<likes-table>"
    },
    {
      "Sid": "OwnLogsOnly",
      "Effect": "Allow",
      "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
      "Resource": "arn:aws:logs:us-east-1:<account-id>:log-group:/aws/lambda/like-handler:*"
    }
  ]
}
```
Note what is missing on purpose: no `dynamodb:GetItem`/`Scan` (the function never reads), no Messages table, no SES, no S3.

### 4.2 Contact Lambda — messages + one email path only
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "WriteOnlyMessagesTable",
      "Effect": "Allow",
      "Action": ["dynamodb:PutItem"],
      "Resource": "arn:aws:dynamodb:us-east-1:<account-id>:table/<messages-table>"
    },
    {
      "Sid": "SendOnlyFromVerifiedIdentity",
      "Effect": "Allow",
      "Action": ["ses:SendEmail"],
      "Resource": "arn:aws:ses:us-east-1:<account-id>:identity/<verified-sender>",
      "Condition": {
        "StringEquals": { "ses:FromAddress": "<verified-sender>" }
      }
    },
    {
      "Sid": "OwnLogsOnly",
      "Effect": "Allow",
      "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
      "Resource": "arn:aws:logs:us-east-1:<account-id>:log-group:/aws/lambda/contact-handler:*"
    }
  ]
}
```

### 4.3 Private S3 site bucket — only this CloudFront distribution can read
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCloudFrontOACReadOnly",
      "Effect": "Allow",
      "Principal": { "Service": "cloudfront.amazonaws.com" },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::<site-bucket>/*",
      "Condition": {
        "StringEquals": {
          "AWS:SourceArn": "arn:aws:cloudfront::<account-id>:distribution/<distribution-id>"
        }
      }
    },
    {
      "Sid": "DenyInsecureTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": ["arn:aws:s3:::<site-bucket>", "arn:aws:s3:::<site-bucket>/*"],
      "Condition": { "Bool": { "aws:SecureTransport": "false" } }
    }
  ]
}
```
Plus: S3 Block Public Access **on** for the bucket and the account, so even a mistaken policy cannot make it public.

### 4.4 Deployer — publish the site, nothing else
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublishSiteFilesOnly",
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::<site-bucket>", "arn:aws:s3:::<site-bucket>/*"]
    },
    {
      "Sid": "InvalidateOnlyThisDistribution",
      "Effect": "Allow",
      "Action": ["cloudfront:CreateInvalidation"],
      "Resource": "arn:aws:cloudfront::<account-id>:distribution/<distribution-id>"
    }
  ]
}
```
The deployer cannot read contact messages, change Lambda code permissions, edit IAM, or see billing — a leaked deploy credential can deface the site, but it cannot steal data or take over the account. That blast-radius limit is the point of least privilege.

## 5. Guardrails around the policies
- **MFA required** for every human sign-in; a deny policy blocks sensitive actions when `aws:MultiFactorAuthPresent` is false.
- **CloudTrail on** in all regions, logs to a separate bucket nobody in this app can delete; alarm on root sign-in and on IAM policy changes.
- **IAM Access Analyzer** external-access findings reviewed; unused-access findings used to trim policies.
- **No long-lived access keys** for people or services in this design; if a key is ever created, it is rotated and deleted when unused (credential report checked monthly).
- **AWS Budgets alert** (from Task 01, $10/month) stays — cost alarms are a security control too, because crypto-mining abuse shows up as spend first.
- **Secrets never in code or in this document.** The app needs no stored secret at all: roles replace keys, which is the cleanest outcome.

## 6. What could still go wrong — honestly
- The two public API routes can be spammed (fake likes / fake messages). IAM cannot stop anonymous abuse; API Gateway throttling, input validation in Lambda, and later WAF/CAPTCHA are the controls for that layer.
- A compromised owner login with MFA still has admin power. Least privilege reduces everyday risk; it does not remove the need to protect the owner account.
- Policies drift as features grow. The fix is process, not hope: Access Analyzer + CloudTrail review whenever a feature is added, and every new permission must name its resource — never `*`.

## 7. Checklist before submitting
- [ ] Match this draft to the exact Task 02 wording in the portal (screenshot the brief if unsure).
- [ ] Replace placeholders only if the brief wants real ARNs; never paste keys/secrets.
- [ ] Confirm Task 01 was actually submitted in the portal (still unconfirmed, was due 20 Dec).
- [ ] Export as PDF/DOCX like Task 01, upload to Google Drive anyone-with-link, paste link in portal, submit before 28 Dec.
