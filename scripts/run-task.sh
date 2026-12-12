#!/bin/sh
# Run a one-off ECS task with a command, wait for it, and print its exit code
# and log stream. For the admin tools (docs/stage2/manual-steps.md).
#
#   run-task.sh admin ARG...             in the application account: the admin
#                                        task definition in the "app" cluster,
#                                        private subnets, admin-task security group
#   run-task.sh admin-eu ARG...          the same in the EU stack (eu-central-1)
#   run-task.sh v1b REGION ARG...        in the probe account: "prober v1b" on a
#                                        probe host in REGION (us-east-1 or us-west-2)
#
# Run it with credentials for the right account. It exits with the task's
# exit code; 0 for "admin panel compare" is a pass, 1 blocked, 3 borderline.
set -eu
[ $# -ge 2 ] || { sed -n '2,14p' "$0" >&2; exit 2; }
what=$1; shift
case "$what" in
  admin|admin-eu)
    if [ "$what" = admin ]; then region=us-east-1 tag='app-private-*'; else region=eu-central-1 tag='app-eu-private-*'; fi
    cluster=app family=admin container=admin
    subnets=$(aws ec2 describe-subnets --region "$region" --filters "Name=tag:Name,Values=$tag" --query 'Subnets[].SubnetId' --output text | tr '\t' ',')
    sg=$(aws ec2 describe-security-groups --region "$region" --filters 'Name=group-name,Values=admin-task' --query 'SecurityGroups[0].GroupId' --output text)
    if [ -z "$subnets" ] || [ "$sg" = None ]; then
      echo "run-task: no $tag subnets or admin-task group in $region" >&2; exit 1
    fi
    launch="--launch-type FARGATE --network-configuration awsvpcConfiguration={subnets=[$subnets],securityGroups=[$sg],assignPublicIp=DISABLED}"
    ;;
  v1b)
    region=$1; shift
    case "$region" in us-east-1) short=use1 ;; us-west-2) short=usw2 ;; *) echo "run-task: region us-east-1 or us-west-2" >&2; exit 2 ;; esac
    cluster=probe-$short family=prober-v1b container=v1b
    set -- v1b "$@"
    launch="--launch-type EC2"
    ;;
  *) sed -n '2,14p' "$0" >&2; exit 2 ;;
esac
# NUL-separated, so arguments starting with "-" or holding JSON pass unchanged.
overrides=$(printf '%s\0' "$@" | jq -cRs --arg c "$container" '{containerOverrides: [{name: $c, command: (split("\u0000") | .[:-1])}]}')
# shellcheck disable=SC2086 # $launch holds several arguments
arn=$(aws ecs run-task --region "$region" --cluster "$cluster" --task-definition "$family" $launch \
  --started-by "run-task.sh $(id -un)" --overrides "$overrides" --query 'tasks[0].taskArn' --output text)
[ "$arn" != None ] || { echo "run-task: the task did not start" >&2; exit 1; }
echo "started $arn: $*"
aws ecs wait tasks-stopped --region "$region" --cluster "$cluster" --tasks "$arn" 2>/dev/null || true
while [ "$(aws ecs describe-tasks --region "$region" --cluster "$cluster" --tasks "$arn" --query 'tasks[0].lastStatus' --output text)" != STOPPED ]; do
  sleep 60
done
code=$(aws ecs describe-tasks --region "$region" --cluster "$cluster" --tasks "$arn" --query "tasks[0].containers[?name=='$container'].exitCode | [0]" --output text)
echo "exit code $code; log stream ${container}/${container}/${arn##*/} (prefix as in the task definition)"
[ "$code" = 0 ] && exit 0
case "$code" in ''|None) exit 1 ;; *) exit "$code" ;; esac
