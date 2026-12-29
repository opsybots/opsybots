# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from opsybots_agents.compute_optimizer import RESIZE_WARNINGS
from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..severity import (
    DYNAMODB_THROTTLE_ACUTE_EVENTS,
    DYNAMODB_THROTTLING,
    EC2_BURST_CREDIT,
    EC2_CREDIT_ACUTE_BALANCE,
    LAMBDA_THROTTLE_TIMEOUT,
    OPSYBOTS_OWN,
    RDS_CPU_ACUTE_PCT,
    RDS_CPU_SATURATION,
    SQS_BACKLOG,
    SQS_BACKLOG_ACUTE_SECONDS,
)
from ._common import _candidate, metric_stat, prod_signal_for

CPU_SATURATION_PCT = 80.0
LOOKBACK_DAYS = 14
NEAR_TIMEOUT_RATIO = 0.9
_BURSTABLE_PREFIXES = ("t2.", "t3.", "t3a.", "t4g.")
CREDIT_FLOOR = 5.0
BACKLOG_AGE_SECONDS = 900


def scan_rds_cpu_saturation(
    region: str,
    rds,
    cloudwatch,
    cpu_threshold: float = CPU_SATURATION_PCT,
    lookback_days: int = LOOKBACK_DAYS,
) -> list[Finding]:
    """RDS/Aurora instances sustaining high p95 CPU (mirror-image of cost's idle-CPU scanner)."""
    instances: list[dict] = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        instances.extend(page.get("DBInstances", []))
    hot: list[dict] = []
    for db in instances:
        p95 = metric_stat(
            cloudwatch,
            namespace="AWS/RDS",
            metric="CPUUtilization",
            dimensions=[{"Name": "DBInstanceIdentifier", "Value": db["DBInstanceIdentifier"]}],
            stat="p95",
            days=lookback_days,
            extended=True,
        )
        if p95 is not None and p95 >= cpu_threshold:
            hot.append(
                {
                    "id": db["DBInstanceIdentifier"],
                    "class": db.get("DBInstanceClass"),
                    "p95_cpu": round(p95, 1),
                }
            )
    if not hot:
        return []
    ids = [h["id"] for h in hot]
    return [
        _candidate(
            finding_id=f"perf-rds-cpu-saturation-{region}",
            severity_str=RDS_CPU_SATURATION.severity(
                len(hot), acute=any(h["p95_cpu"] >= RDS_CPU_ACUTE_PCT for h in hot)
            ),
            title=(
                f"{len(hot)} RDS/Aurora instance(s) CPU-saturated (p95 >= "
                f"{cpu_threshold:.0f}%) in {region}"
            ),
            description=(
                f"{len(hot)} database instance(s) in {region} had a daily p95 CPUUtilization at or "
                f"above {cpu_threshold:.0f}% on at least one day in the last {lookback_days}d, so "
                "queries compete for CPU and latency degrades under load."
            ),
            resource_type="aws:rds:db",
            resource_ids=ids,
            region=region,
            evidence_query=(
                f"rds.describe_db_instances + cloudwatch CPUUtilization p95 {lookback_days}d "
                f">= {cpu_threshold}"
            ),
            evidence_raw=hot,
            rec_summary=(
                "Scale up one instance class or add an Aurora read replica to shed read load; "
                "confirm the workload is not runaway before resizing."
            ),
            rec_warning=RESIZE_WARNINGS["rds"],
            tags=["rds", "cpu", "saturation"],
            metadata=RDS_CPU_SATURATION.with_ceiling(prod_signal_for(ids)),
        )
    ]


def scan_dynamodb_throttling(
    region: str, dynamodb, cloudwatch, lookback_days: int = LOOKBACK_DAYS
) -> list[Finding]:
    """DynamoDB tables (and their GSIs) returning throttle events (under-provisioned/hot key)."""
    tables: list[str] = []
    for page in dynamodb.get_paginator("list_tables").paginate():
        tables.extend(page.get("TableNames", []))
    throttled: list[dict] = []
    for name in tables:
        # A GSI is provisioned and scaled independently of its base table, and
        # GlobalSecondaryIndexName is a DISTINCT CloudWatch dimension combination, so a
        # TableName-only query does not aggregate GSI-scoped throttle events. A table whose
        # base path is healthy but whose index is hot was invisible to this check.
        scopes: list[tuple[str, list[dict]]] = [(name, [{"Name": "TableName", "Value": name}])]
        try:
            desc = dynamodb.describe_table(TableName=name).get("Table", {})
        except ClientError as e:
            if not skip_if_refused(e, "dynamodb:DescribeTable"):
                raise  # throttling / genuine API failure: per-scanner error (partial run)
            desc = {}  # not readable by this role: check the table scope only
        for gsi in desc.get("GlobalSecondaryIndexes") or []:
            index_name = gsi.get("IndexName")
            if not index_name:
                continue
            scopes.append(
                (
                    f"{name}/index/{index_name}",
                    [
                        {"Name": "TableName", "Value": name},
                        {"Name": "GlobalSecondaryIndexName", "Value": index_name},
                    ],
                )
            )
        for scope, dimensions in scopes:
            reads = (
                metric_stat(
                    cloudwatch,
                    namespace="AWS/DynamoDB",
                    metric="ReadThrottleEvents",
                    dimensions=dimensions,
                    stat="Sum",
                    days=lookback_days,
                )
                or 0
            )
            writes = (
                metric_stat(
                    cloudwatch,
                    namespace="AWS/DynamoDB",
                    metric="WriteThrottleEvents",
                    dimensions=dimensions,
                    stat="Sum",
                    days=lookback_days,
                )
                or 0
            )
            if reads + writes > 0:
                throttled.append(
                    {
                        "table": name,
                        "scope": scope,
                        "read_throttles": int(reads),
                        "write_throttles": int(writes),
                    }
                )
    if not throttled:
        return []
    ids = [t["scope"] for t in throttled]
    # Severity keys on distinct TABLES, not scopes. Counting scopes would let one table with
    # five hot indexes reach the rubric's widespread threshold on its own, which is a different
    # claim from five tables throttling.
    table_count = len({t["table"] for t in throttled})
    return [
        _candidate(
            finding_id=f"perf-dynamodb-throttling-{region}",
            severity_str=DYNAMODB_THROTTLING.severity(
                table_count,
                acute=any(
                    t["read_throttles"] + t["write_throttles"] >= DYNAMODB_THROTTLE_ACUTE_EVENTS
                    for t in throttled
                ),
            ),
            title=f"{table_count} DynamoDB table(s) throttling requests in {region}",
            description=(
                f"{table_count} table(s) in {region} returned throttled read/write events over "
                f"{lookback_days}d across {len(throttled)} table or index scope(s), so requests "
                "are being rejected under load (under-provisioned throughput or a hot "
                "partition). A global secondary index is provisioned and scaled independently "
                "of its base table, so an index can throttle while the table itself is healthy."
            ),
            resource_type="aws:dynamodb:table",
            resource_ids=ids,
            region=region,
            evidence_query=(
                "dynamodb.list_tables + describe_table + cloudwatch Read/WriteThrottleEvents "
                f"sum {lookback_days}d > 0, per table and per GlobalSecondaryIndexName"
            ),
            evidence_raw=throttled,
            rec_summary=(
                "Raise provisioned capacity or switch to on-demand, and check for a hot "
                "partition key; enable auto scaling if on provisioned."
            ),
            tags=["dynamodb", "throttling", "saturation"],
            metadata=DYNAMODB_THROTTLING.with_ceiling(prod_signal_for(ids)),
        )
    ]


def _lambda_is_failing(flagged: dict) -> bool:
    """True when this function is already losing invocations, not merely close to it.

    The distinction the detection threshold cannot make: `near_ratio` catches anything from 90%
    of the timeout upward, and 90% is a warning while 100% is a p95 invocation that Lambda
    killed. Real accounts sit at both ends, and before this they produced the same severity.
    """
    if flagged["throttles"] > 0:
        return True
    p95 = flagged["p95_duration_ms"]
    return p95 is not None and p95 >= flagged["timeout_ms"]


def _own_functions_finding(
    region: str, flagged: list[dict], own: OwnResources, lookback_days: int, near_ratio: float
) -> list[Finding]:
    """OpsyBots' own functions, whose size and concurrency the customer can't set. The one thing
    that is theirs is the account's concurrency limit, which a new account can have as low as 10:
    the ten agents alone reach it when they start together."""
    if not flagged:
        return []
    names = [f["function"] for f in flagged]
    throttled = [f["function"] for f in flagged if f["throttles"] > 0]
    slow = [
        f["function"]
        for f in flagged
        if f["p95_duration_ms"] is not None and f["p95_duration_ms"] >= near_ratio * f["timeout_ms"]
    ]
    says, advice = ["OpsyBots created these functions."], []
    if throttled:
        says.append(
            f"In the last {lookback_days} days, AWS turned away requests to "
            f"{', '.join(throttled)}. That happens when this account is already running as many "
            f"Lambda functions at once in {region} as its limit allows. A scan starts when there "
            "is room, and a dashboard page has to be loaded again."
        )
        advice.append(
            "If it keeps happening, ask AWS to raise this account's Lambda concurrency limit in "
            f"{region}."
        )
    if slow:
        says.append(
            f"In the last {lookback_days} days, {', '.join(slow)} ran for at least "
            f"{round(near_ratio * 100)}% of {'its' if len(slow) == 1 else 'their'} timeout on one "
            "day or more. AWS stops a function that reaches its timeout, and a scan that is "
            "stopped can leave older results in place."
        )
        advice.append(
            "If an agent's results look out of date, open it from the Fleet page and choose Run now."
        )
    return [
        _candidate(
            finding_id=f"perf-lambda-throttle-timeout-opsybots-{region}",
            severity_str=OPSYBOTS_OWN.severity(len(names)),
            title=(
                f"{len(names)} of OpsyBots' own Lambda functions "
                f"{'was' if len(names) == 1 else 'were'} throttled or near "
                f"{'its' if len(names) == 1 else 'their'} timeout in {region}"
            ),
            description=" ".join(says),
            resource_type="aws:lambda:function",
            resource_ids=names,
            region=region,
            evidence_query=(
                f"lambda.list_functions + cloudwatch Throttles>0 or Duration p95 >= "
                f"{near_ratio}*timeout ({lookback_days}d), OpsyBots' own functions"
            ),
            evidence_raw=flagged,
            rec_summary=" ".join(advice),
            action_type="informational",
            tags=["lambda", "opsybots", "info"],
            metadata=OPSYBOTS_OWN.with_ceiling({}),
        )
    ]


def scan_lambda_throttle_and_timeout(
    region: str,
    lambda_client,
    cloudwatch,
    own: OwnResources = OwnResources(),
    lookback_days: int = LOOKBACK_DAYS,
    near_ratio: float = NEAR_TIMEOUT_RATIO,
) -> list[Finding]:
    """Lambda functions hitting concurrency throttles or running p95 duration near their timeout."""
    fns: list[dict] = []
    for page in lambda_client.get_paginator("list_functions").paginate():
        fns.extend(page.get("Functions", []))
    flagged: list[dict] = []
    for fn in fns:
        name = fn["FunctionName"]
        timeout_ms = int(fn.get("Timeout", 3)) * 1000
        throttles = (
            metric_stat(
                cloudwatch,
                namespace="AWS/Lambda",
                metric="Throttles",
                dimensions=[{"Name": "FunctionName", "Value": name}],
                stat="Sum",
                days=lookback_days,
            )
            or 0
        )
        dur_p95 = metric_stat(
            cloudwatch,
            namespace="AWS/Lambda",
            metric="Duration",
            dimensions=[{"Name": "FunctionName", "Value": name}],
            stat="p95",
            days=lookback_days,
            extended=True,
        )
        near_timeout = dur_p95 is not None and dur_p95 >= near_ratio * timeout_ms
        if throttles > 0 or near_timeout:
            flagged.append(
                {
                    "function": name,
                    "throttles": int(throttles),
                    "p95_duration_ms": round(dur_p95, 1) if dur_p95 is not None else None,
                    "timeout_ms": timeout_ms,
                }
            )
    own_findings = _own_functions_finding(
        region, [f for f in flagged if own.named(f["function"])], own, lookback_days, near_ratio
    )
    flagged = [f for f in flagged if not own.named(f["function"])]
    if not flagged:
        return own_findings
    ids = [f["function"] for f in flagged]
    # round(), not int(): (1 - 0.9) * 100 is 9.999... in floating point, which int() printed as 9%.
    pct = round((1 - near_ratio) * 100)
    return [
        _candidate(
            finding_id=f"perf-lambda-throttle-timeout-{region}",
            # This finding merges conditions of unequal weight. A throttle is an invocation
            # already dropped, and a p95 that has REACHED the timeout is one already killed;
            # both are active failure. Running merely close to the timeout is a warning about an
            # invocation that might fail, and stays at the base.
            severity_str=LAMBDA_THROTTLE_TIMEOUT.severity(
                len(flagged), acute=any(_lambda_is_failing(f) for f in flagged)
            ),
            title=f"{len(flagged)} Lambda function(s) throttling or near timeout in {region}",
            description=(
                f"{len(flagged)} function(s) in {region} had throttled invocation requests and/or "
                f"a daily p95 Duration within {pct}% of their configured timeout on at least one "
                f"day in the last {lookback_days}d, so requests are being rejected with a "
                "throttling error or invocations are at or near the point of timing out."
            ),
            resource_type="aws:lambda:function",
            resource_ids=ids,
            region=region,
            evidence_query=(
                f"lambda.list_functions + cloudwatch Throttles>0 or Duration p95 >= "
                f"{near_ratio}*timeout ({lookback_days}d)"
            ),
            evidence_raw=flagged,
            rec_summary=(
                "Raise reserved/provisioned concurrency for throttled functions and increase memory "
                "or the timeout (and optimize the hot path) for near-timeout functions."
            ),
            tags=["lambda", "throttling", "saturation"],
            metadata=LAMBDA_THROTTLE_TIMEOUT.with_ceiling(prod_signal_for(ids)),
        ),
        *own_findings,
    ]


def scan_ec2_burst_credit_exhaustion(
    region: str,
    ec2,
    cloudwatch,
    lookback_days: int = LOOKBACK_DAYS,
    credit_floor: float = CREDIT_FLOOR,
) -> list[Finding]:
    """Running t-family instances in standard credit mode whose CPU credit balance is starved."""
    instances: list[dict] = []
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["running"]}]
    ):
        for r in page.get("Reservations", []):
            instances.extend(r.get("Instances", []))
    burstable = [
        i for i in instances if str(i.get("InstanceType", "")).startswith(_BURSTABLE_PREFIXES)
    ]
    if not burstable:
        return []
    ids_all = [i["InstanceId"] for i in burstable]
    # Only flag instances POSITIVELY confirmed as standard credit mode. unlimited-mode instances
    # bill for burst instead of throttling (and can show a low CPUCreditBalance under load), so they
    # must never be flagged. Fail closed: if the credit-spec lookup fails we cannot tell the modes
    # apart, so skip this scanner rather than risk flagging unlimited instances.
    standard: set[str] = set()
    try:
        for page in ec2.get_paginator("describe_instance_credit_specifications").paginate(
            InstanceIds=ids_all
        ):
            for spec in page.get("InstanceCreditSpecifications", []):
                if str(spec.get("CpuCredits", "")).lower() == "standard":
                    standard.add(spec["InstanceId"])
    except ClientError as e:
        if skip_if_refused(e, "ec2:DescribeInstanceCreditSpecifications", count=len(ids_all)):
            return []
        raise  # throttling / genuine API failure: per-scanner error (partial run)
    if not standard:
        return []
    starved: list[dict] = []
    for inst in burstable:
        iid = inst["InstanceId"]
        if iid not in standard:
            continue
        low = metric_stat(
            cloudwatch,
            namespace="AWS/EC2",
            metric="CPUCreditBalance",
            dimensions=[{"Name": "InstanceId", "Value": iid}],
            stat="Minimum",
            days=lookback_days,
        )
        if low is not None and low <= credit_floor:
            starved.append(
                {"id": iid, "type": inst.get("InstanceType"), "min_credit_balance": round(low, 2)}
            )
    if not starved:
        return []
    names: list[str] = []
    tags_by_name: dict[str, list[dict]] = {}
    for s in starved:
        inst = next(i for i in burstable if i["InstanceId"] == s["id"])
        tags = inst.get("Tags", []) or []
        nm = next((t["Value"] for t in tags if t.get("Key") == "Name"), s["id"])
        names.append(nm)
        tags_by_name[nm] = tags
    ids = [s["id"] for s in starved]
    return [
        _candidate(
            finding_id=f"perf-ec2-burst-credit-{region}",
            severity_str=EC2_BURST_CREDIT.severity(
                len(starved),
                acute=any(s["min_credit_balance"] <= EC2_CREDIT_ACUTE_BALANCE for s in starved),
            ),
            title=f"{len(starved)} burstable EC2 instance(s) exhausting CPU credits in {region}",
            description=(
                f"{len(starved)} t-family instance(s) in {region} in standard (not unlimited) "
                f"credit mode ran CPUCreditBalance down to <= {credit_floor} at some point in the "
                f"last {lookback_days}d; a standard-mode instance with no credits left is held to "
                "its baseline CPU until it earns more, so it slows under sustained load."
            ),
            resource_type="aws:ec2:instance",
            resource_ids=ids,
            region=region,
            evidence_query=(
                f"ec2 running t-family + standard credits + cloudwatch CPUCreditBalance min "
                f"<= {credit_floor} ({lookback_days}d)"
            ),
            evidence_raw=starved,
            rec_summary=(
                "Enable unlimited credits, which needs no restart, or for sustained-CPU workloads "
                "move to a larger or non-burstable instance type."
            ),
            rec_warning=(
                "Changing the instance type requires stopping the instance, which releases its "
                "public IP address unless that is an Elastic IP. If the instance belongs to an Auto "
                "Scaling group, the group may terminate it when it stops and launch a replacement."
            ),
            tags=["ec2", "burstable", "saturation"],
            metadata=EC2_BURST_CREDIT.with_ceiling(prod_signal_for(names, tags_by_name)),
        )
    ]


def _queue_arns_and_dlq_targets(sqs, urls: list[str]) -> tuple[dict[str, str], set[str]]:
    """Each queue's own ARN, and the ARNs named as redrive targets by any queue.

    Returns both from ONE pass, because both come from the same `get_queue_attributes` call.
    Reading `RedrivePolicy` here and then re-reading `QueueArn` per queue in the caller would
    double the call volume of a brand-new permission on every account with queues.

    Built from each queue's own RedrivePolicy rather than from ListDeadLetterSourceQueues,
    which needs one call per queue either way and returns less. A queue whose ARN is in the
    target set is a DLQ, and a DLQ holds unconsumed messages BY DESIGN: its
    ApproximateAgeOfOldestMessage climbs without bound once a message lands, so the same DLQ
    tripped the backlog check on every run forever.

    Fails SOFT: sqs:GetQueueAttributes is new in this release, so an account that has not yet
    upgraded its stack cannot read it. A queue whose attributes cannot be read is absent from
    the ARN map, so it can never match a target and is still reported, which is exactly the
    pre-fix behaviour.
    """
    arn_by_url: dict[str, str] = {}
    targets: set[str] = set()
    for url in urls:
        try:
            attributes = sqs.get_queue_attributes(
                QueueUrl=url, AttributeNames=["RedrivePolicy", "QueueArn"]
            ).get("Attributes", {})
        except ClientError as e:
            if skip_if_refused(e, "sqs:GetQueueAttributes"):
                continue
            raise  # throttling / genuine API failure: per-scanner error (partial run)
        queue_arn = attributes.get("QueueArn")
        if queue_arn:
            arn_by_url[url] = queue_arn
        raw = attributes.get("RedrivePolicy")
        if not raw:
            continue
        try:
            target = json.loads(raw).get("deadLetterTargetArn")
        except (TypeError, ValueError):
            continue
        if target:
            targets.add(target)
    return arn_by_url, targets


def scan_sqs_backlog(
    region: str,
    sqs,
    cloudwatch,
    lookback_days: int = LOOKBACK_DAYS,
    age_threshold_s: int = BACKLOG_AGE_SECONDS,
) -> list[Finding]:
    """SQS queues whose oldest message waited past the threshold (consumers cannot keep up)."""
    urls = [
        u
        for page in sqs.get_paginator("list_queues").paginate()
        for u in page.get("QueueUrls") or []
    ]
    arn_by_url, dlq_arns = _queue_arns_and_dlq_targets(sqs, urls)
    backed_up: list[dict] = []
    for url in urls:
        name = url.rsplit("/", 1)[-1]
        # Already read above, in the same pass that found the redrive targets. No second call.
        queue_arn = arn_by_url.get(url)
        # A dead-letter queue is SUPPOSED to hold a backlog: that is what it is for, and
        # reporting it as a consumer-keeping-up problem was a finding no action could clear.
        if queue_arn and queue_arn in dlq_arns:
            continue
        age = metric_stat(
            cloudwatch,
            namespace="AWS/SQS",
            metric="ApproximateAgeOfOldestMessage",
            dimensions=[{"Name": "QueueName", "Value": name}],
            stat="Maximum",
            days=lookback_days,
        )
        if age is not None and age >= age_threshold_s:
            backed_up.append({"queue": name, "max_oldest_age_s": int(age)})
    if not backed_up:
        return []
    ids = [b["queue"] for b in backed_up]
    return [
        _candidate(
            finding_id=f"perf-sqs-backlog-{region}",
            severity_str=SQS_BACKLOG.severity(
                len(backed_up),
                acute=any(b["max_oldest_age_s"] >= SQS_BACKLOG_ACUTE_SECONDS for b in backed_up),
            ),
            title=(
                f"{len(backed_up)} SQS queue(s) with messages waiting "
                f"{age_threshold_s // 60}+ minutes in {region}"
            ),
            description=(
                f"{len(backed_up)} queue(s) in {region} had a message at least "
                f"{age_threshold_s // 60} minutes old (ApproximateAgeOfOldestMessage) at some "
                f"point in the last {lookback_days}d, which usually means consumers are not "
                "keeping up with the arrival rate. Dead-letter queues are excluded, since they "
                "hold failed messages by design."
            ),
            resource_type="aws:sqs:queue",
            resource_ids=ids,
            region=region,
            evidence_query=(
                f"sqs.list_queues minus redrive targets + cloudwatch "
                f"ApproximateAgeOfOldestMessage max >= {age_threshold_s}s ({lookback_days}d)"
            ),
            evidence_raw=backed_up,
            rec_summary=(
                "Scale out consumers (more workers or higher Lambda concurrency) or shard the queue "
                "so the backlog drains; for a dead-letter queue, find why the messages failed and "
                "redrive them once that is fixed."
            ),
            tags=["sqs", "backlog", "saturation"],
            metadata=SQS_BACKLOG.with_ceiling(prod_signal_for(ids)),
        )
    ]
