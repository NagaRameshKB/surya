# SURYA soak runner: AWS and GitHub setup

The template is `deploy/aws/surya-soak.yaml`. To run a soak once this is set up, see "Running a soak" at the end.

This takes about 15 minutes. You create one CloudFormation stack in your AWS account and then
copy its outputs into GitHub. Nothing is launched and nothing costs money until you approve a
soak run in GitHub.

What the stack creates:

- the GitHub OIDC identity provider, unless your account already has one, so GitHub never holds
  an AWS key;
- role `surya-soak-launch`, which only jobs in the GitHub `soak` environment of
  `NagaRameshKB/surya` can assume. It can only launch from the `surya-soak` launch template, only
  the three allowed instance types, only Canonical Ubuntu images, only in your VPC;
- role `surya-soak-watch`, which only jobs in the `soak-watch` environment can assume. It reads
  reports and can terminate a stray soak instance. It cannot launch anything;
- launch template `surya-soak`: Ubuntu 24.04, m7i.xlarge, 60 GB encrypted gp3, IMDSv2 only,
  and shutdown means terminate;
- a security group with no inbound rules and outbound ports 80 and 443 only;
- an instance role that can only write to `soak-reports/` in the bucket;
- a private, encrypted S3 bucket whose reports expire after 90 days;
- a monthly budget that emails you at 80% of actual spend and when the forecast passes 100%.

Cost: a 24-hour spot run is about 2 to 4 USD. When nothing is running, the only cost is a few
cents of S3 storage.

## 1. AWS console

1. Sign in to the AWS console. In the region picker at the top right, choose
   **US East (N. Virginia) us-east-1**.
2. Check for an existing GitHub provider. Open **IAM > Identity providers**. If
   `token.actions.githubusercontent.com` is listed, open it and copy its **ARN**. You will need it
   in step 6. If it is not listed, there is nothing to copy.
3. Pick the network. Open **VPC > Your VPCs** and note the ID of the VPC marked **Default VPC:
   Yes**, which looks like `vpc-...`. Then open **VPC > Subnets**, filter by that VPC, and note two
   or three subnet IDs that are in different Availability Zones. The default VPC's subnets
   already have outbound internet, so they work as they are.
4. Open **CloudFormation > Stacks > Create stack > With new resources (standard)**.
5. Choose **Upload a template file**, upload `surya-soak.yaml`, and click **Next**.
6. Set **Stack name** to `surya-soak` and fill in the parameters:
   - **VpcId**: the default VPC from step 3.
   - **SubnetIds**: the subnets from step 3. Hold Ctrl or Cmd to pick more than one.
   - **BudgetEmail**: the address that should get the cost alerts.
   - **MonthlyBudgetUsd**: 30 is the default. This budget covers the whole account, so raise it if
     the account already spends money on other things.
   - **ExistingOidcProviderArn**: the ARN from step 2, or leave it empty.
   - Leave everything else at its default.
7. Click **Next**. On the options page, change nothing and click **Next** again.
8. On the review page, tick **I acknowledge that AWS CloudFormation might create IAM resources
   with custom names**, then click **Submit**.
9. Wait for **CREATE_COMPLETE**, which takes about 2 minutes, then open the **Outputs** tab. You
   will copy these values into GitHub in the next section.

If creation fails, the **Events** tab shows the first error, and CloudFormation rolls back what
it created.

## 2. GitHub `soak` environment

Create it under **Settings > Environments > New environment**, named exactly `soak`. Tick
**Required reviewers** and add the maintainers who may start a soak; untick **Allow
administrators to bypass**; under **Deployment branches and tags** allow `main` only. Then add
these environment variables from the stack's **Outputs** tab:

| Variable | Stack output |
|---|---|
| `AWS_ROLE_ARN` | `AwsRoleArn` |
| `AWS_REGION` | `AwsRegion` (`us-east-1`) |
| `SOAK_BUCKET` | `SoakBucket` |
| `SOAK_SUBNETS` | `SoakSubnets` |
| `SOAK_SECURITY_GROUP` | `SoakSecurityGroup` |

None of these values are secrets, so they belong under variables, not secrets.

## 3. GitHub `soak-watch` environment

The collect job uses this environment. It checks every hour for a finished report and needs no
approval, because it can only read reports and clean up.

1. Open **Settings > Environments > New environment** and name it exactly `soak-watch`.
2. Leave **Required reviewers** unticked.
3. Under **Deployment branches and tags**, choose **Selected branches and tags** and add `main`.
4. Add these environment variables:

| Variable | Stack output |
|---|---|
| `AWS_ROLE_ARN` | `AwsWatchRoleArn` (the role ending `surya-soak-watch`) |
| `AWS_REGION` | `AwsRegion` |
| `SOAK_BUCKET` | `SoakBucket` |

Both environments use the name `AWS_ROLE_ARN`, each with its own role. A job sees only its own
environment's variables, so the workflow never has to choose between them.

## 4. How a run goes, once the workflow exists

1. In **Actions > soak > Run workflow**, choose `hours` (2 or 24) and, optionally, `on-demand`.
2. The run pauses at **Waiting for review**. Click **Review deployments** and approve it.
3. The launch job checks that the commit is on `main`, starts one instance and then ends. The instance checks out the exact commit
   from the public repository, runs the soak, uploads its report to S3 and terminates itself. If
   it is still running after 26 hours, it terminates anyway.
4. The hourly collect job finds the report, attaches it to a workflow run, and reports pass or
   fail. If the report says a spot interruption stopped the run, the collect job starts the
   launch workflow again in another zone or with the next instance type. That retry waits for your
   approval like any other run.

## 5. Removing it all

Delete the `surya-soak` stack in CloudFormation. The report bucket is kept on purpose, so
deleting the stack doesn't remove reports. Empty the bucket and delete it in S3 when you no longer
need them. If the stack created the GitHub provider, the delete removes it too. If you supplied an
existing provider, the delete leaves it alone.

## 6. Running a soak

1. Open **Actions > soak > Run workflow** on `main`, keep `hours` at 24 (the release run; 2 is
   a dry run) and tick `on_demand` when spot keeps reclaiming the instance. The launch uses the
   launch template's latest version, so a stack update takes effect at once.
2. Approve it under **Review deployments**. The launch job takes about a minute and lists the
   instance, the commit and where the report will appear.
3. Within an hour of the instance finishing, **soak-collect** attaches the report as the
   `soak-report-<run>-a<attempt>` artifact (report.json, log.txt, gateway-logs.txt) and shows
   every check in its summary. A failed soak fails that run. An interrupted first attempt starts
   attempt 2, which waits for your approval.
4. The same soak runs on any Linux machine with Docker and Go: `sudo make test-soak HOURS=2`.

To see an instance while it runs: **EC2 > Instances**, filter by tag `surya-soak`. There is no
way in (no SSH, no inbound rule). Instead, every hour the soak uploads
`progress.json` (counts so far, events, the memory samples) and `log.txt` next to its report. While
it runs, a **soak-collect** run (start one by hand from Actions at any time) shows the latest
progress in its summary. If spot reclaims the instance, the "interrupted" report keeps the counts
and memory samples up to the last hour.

## 7. "Not authorized to perform sts:AssumeRoleWithWebIdentity"

The token's subject did not match the role's trust policy. The workflow's first step prints the
subject AWS checks. Repositories created, renamed or transferred on GitHub after 15 July 2026
send an immutable subject, `repo:<owner>@<owner-id>/<repo>@<repo-id>:environment:soak`, instead
of `repo:<owner>/<repo>:environment:soak`. The roles accept both exact values: the stack
parameter `GitHubRepositoryIds` holds `owner@owner-id/repo@repo-id` (for this repository
`NagaRameshKB@44817294/surya@1488745564`; `gh api repos/<owner>/<repo>` shows `owner.id` and
`id`). To change it: **CloudFormation > surya-soak > Update > Replace existing template**, upload
`deploy/aws/surya-soak.yaml`, check the parameters, tick the IAM acknowledgement, **Submit**.
