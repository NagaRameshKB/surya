#!/bin/bash
# Launch job of .github/workflows/soak.yml: starts one soak instance from the surya-soak launch
# template (deploy/aws/surya-soak.yaml) and returns. The instance reports to S3 and terminates
# itself; soak-collect.yml picks the report up.
#   env: SOAK_COMMIT SOAK_HOURS SOAK_ON_DEMAND(true|false) SOAK_ATTEMPT SOAK_RUN
#        SOAK_BUCKET SOAK_SUBNETS(a,b,c) SOAK_SECURITY_GROUP AWS_REGION
# Spot capacity: every instance type in every subnet is tried in turn. Attempt n starts at the
# n-th type and subnet, so a retry after an interruption uses another type and zone.
set -euo pipefail
: "${SOAK_COMMIT:?}" "${SOAK_HOURS:?}" "${SOAK_ATTEMPT:?}" "${SOAK_RUN:?}" "${SOAK_BUCKET:?}" \
  "${SOAK_SUBNETS:?}" "${SOAK_SECURITY_GROUP:?}" "${AWS_REGION:?}"
[[ $SOAK_COMMIT =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || { echo "commit must be a full SHA" >&2; exit 2; }
[[ $SOAK_HOURS =~ ^(2|24)$ ]] || { echo "hours must be 2 or 24" >&2; exit 2; }
[[ $SOAK_ATTEMPT =~ ^[1-9]$ ]] || { echo "attempt must be 1..9" >&2; exit 2; }
# The soak environment allows main only, and its approver sees a run of main. That has to hold for
# the commit the instance checks out as well.
git merge-base --is-ancestor "$SOAK_COMMIT" origin/main || { echo "commit $SOAK_COMMIT is not on main" >&2; exit 2; }

types=(m7i.xlarge m7a.xlarge m6i.xlarge)   # 4 vCPU / 16 GB; the role refuses any other type
IFS=, read -ra subnets <<<"$SOAK_SUBNETS"
rotate() { local a=("$@"); local k=$(( (SOAK_ATTEMPT - 1) % ${#a[@]} )); echo "${a[@]:k}" "${a[@]:0:k}"; }
read -ra types <<<"$(rotate "${types[@]}")"
read -ra subnets <<<"$(rotate "${subnets[@]}")"

market=spot
args=()
if [ "${SOAK_ON_DEMAND:-false}" = true ]; then
  market=on-demand
else
  args=(--instance-market-options 'MarketType=spot,SpotOptions={SpotInstanceType=one-time,InstanceInterruptionBehavior=terminate}')
fi
prefix="soak-reports/${SOAK_RUN}-a${SOAK_ATTEMPT}"
tags=("ResourceType=instance,Tags=[{Key=surya-soak,Value=true},{Key=Name,Value=surya-soak},{Key=surya-soak-run,Value=$prefix}]")
# Only a spot launch creates a spot request; EC2 refuses its tags on an on-demand launch, so
# they are set here and not in the launch template.
[ "$market" = spot ] && tags+=("ResourceType=spot-instances-request,Tags=[{Key=surya-soak,Value=true}]")

ud=$(mktemp)
cat >"$ud" <<EOF
#!/bin/bash
shutdown -h +1560   # 26-hour backstop: the instance terminates whatever happens below
apt-get update -q && apt-get install -yq git
git clone -q https://github.com/NagaRameshKB/surya /opt/surya
git -C /opt/surya checkout -q --detach $SOAK_COMMIT
export SOAK_COMMIT=$SOAK_COMMIT SOAK_HOURS=$SOAK_HOURS SOAK_BUCKET=$SOAK_BUCKET SOAK_PREFIX=$prefix
export SOAK_REGION=$AWS_REGION SOAK_MARKET=$market SOAK_ATTEMPT=$SOAK_ATTEMPT
exec /opt/surya/test/soak/bootstrap.sh
EOF

# $Latest: a stack update adds a template version but can leave an older one as the default,
# so a fix to the template (PR 131) would not reach the launch.
for type in "${types[@]}"; do
  for subnet in "${subnets[@]}"; do
    echo "trying $type ($market) in $subnet"
    if id=$(aws ec2 run-instances --launch-template 'LaunchTemplateName=surya-soak,Version=$Latest' --instance-type "$type" \
      --network-interfaces "DeviceIndex=0,SubnetId=$subnet,Groups=$SOAK_SECURITY_GROUP,AssociatePublicIpAddress=true,DeleteOnTermination=true" \
      "${args[@]}" --user-data "file://$ud" \
      --tag-specifications "${tags[@]}" \
      --query 'Instances[0].InstanceId' --output text); then
      echo "launched $id: $type $market in $subnet; report at s3://$SOAK_BUCKET/$prefix/report.json"
      {
        echo "### Soak launched"
        echo "| | |"; echo "|---|---|"
        echo "| instance | \`$id\` ($type, $market, $subnet) |"
        echo "| commit | \`$SOAK_COMMIT\` |"
        echo "| length | $SOAK_HOURS h, attempt $SOAK_ATTEMPT |"
        echo "| report | \`s3://$SOAK_BUCKET/$prefix/report.json\`, collected hourly by soak-collect |"
      } >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
      exit 0
    fi
  done
done
echo "no capacity for any instance type in any subnet" >&2
exit 1
