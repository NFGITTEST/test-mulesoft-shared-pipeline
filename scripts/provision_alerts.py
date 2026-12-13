#!/usr/bin/env python3
"""Provision Anypoint Monitoring basic alerts for the deployed CH2 app.

CloudHub 2.0 applications are represented as Runtime Fabric resources in
Anypoint Monitoring. Use the Monitoring v2 alerts API instead of the older
Runtime Manager CloudHub alert endpoint.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from hashlib import sha1
from typing import Any, Optional


ANYPOINT_URL = os.getenv("ANYPOINT_URL", "https://anypoint.mulesoft.com").rstrip("/")
TOKEN_URL = f"{ANYPOINT_URL}/accounts/api/v2/oauth2/token"
RUNTIME_FABRIC_URL = f"{ANYPOINT_URL}/runtimefabric/api"
MONITORING_ALERTS_URL_TEMPLATE = f"{ANYPOINT_URL}/monitoring/api/v2/organizations/{{org_id}}/alerts"
AMC_DEPLOYMENTS_URL_TEMPLATE = (
    f"{ANYPOINT_URL}/amc/application-manager/api/v2"
    "/organizations/{org_id}/environments/{env_id}/deployments"
)
ARMUI_APPLICATIONS_URL = f"{ANYPOINT_URL}/armui/api/v1/applications"
MANAGED_BY = "fl-prepaid-mulesoft-shared-pipeline"
DEFAULT_ANYPOINT_ORG_ID = "825925bb-f2da-4f6a-bc61-9159d071f35c"
DEFAULT_ALERT_RECIPIENT_EMAILS = (
    "enael.woldemichael@neuraflash.com,"
    "damon.payne@neuraflash.com,"
    "matthew.tabios@neuraflash.com"
)


@dataclass(frozen=True)
class MonitoringAlertSpec:
    alert_type: str
    display_name: str
    default_metric_type: str
    metric_type_env: str
    threshold_env: str
    default_uat: str
    default_prod: str
    value_mode: str = "raw"
    operator: str = "above"
    operator_env: str = ""
    severity: str = "warning"
    aggregation_function: str = "mean"
    aggregation_function_env: str = ""
    aggregation_interval: int = 1
    violation_interval: int = 5
    enabled_env: str = ""
    default_enabled: bool = True


ALERT_SPECS = [
    MonitoringAlertSpec(
        "app-status",
        "Application status",
        "application_status",
        "APP_STATUS_METRIC_TYPE",
        "APP_STATUS_THRESHOLD",
        "STARTED",
        "STARTED",
        operator="not_equal",
        operator_env="APP_STATUS_OPERATOR",
        enabled_env="APP_STATUS_ALERT_ENABLED",
        default_enabled=False,
    ),
    MonitoringAlertSpec(
        "cpu",
        "CPU utilization",
        "cpu_utilization",
        "CPU_METRIC_TYPE",
        "CPU_THRESHOLD_PCT",
        "90",
        "80",
        value_mode="percent_fraction",
        enabled_env="CPU_ALERT_ENABLED",
    ),
    MonitoringAlertSpec(
        "memory",
        "Memory utilization",
        "memory_utilization",
        "MEMORY_METRIC_TYPE",
        "MEMORY_THRESHOLD_PCT",
        "95",
        "85",
        value_mode="percent_fraction",
        enabled_env="MEMORY_ALERT_ENABLED",
    ),
    MonitoringAlertSpec(
        "response-time",
        "p95 response time",
        "message_response_time",
        "RESPONSE_TIME_METRIC_TYPE",
        "RESPONSE_TIME_THRESHOLD_MS",
        "5000",
        "2000",
        aggregation_function="p95",
        aggregation_function_env="RESPONSE_TIME_AGGREGATION_FUNCTION",
        enabled_env="RESPONSE_TIME_ALERT_ENABLED",
    ),
    MonitoringAlertSpec(
        "error-rate",
        "Message error count",
        "message_error_count",
        "ERROR_RATE_METRIC_TYPE",
        "ERROR_COUNT_THRESHOLD",
        "5",
        "1",
        enabled_env="ERROR_RATE_ALERT_ENABLED",
    ),
]


class ConfigError(RuntimeError):
    pass


def env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def required_env(name: str) -> str:
    value = env(name)
    if not value:
        raise ConfigError(f"{name} is required")
    return value


def bool_env(name: str, default: bool = False) -> bool:
    value = env(name)
    if not value:
        return default
    return value.lower() in {"1", "true", "yes", "y"}


def enabled_env(name: str, default: bool = True) -> bool:
    if not name:
        return default
    value = env(name)
    if not value:
        return default
    return value.lower() in {"1", "true", "yes", "y"}


def parse_emails(value: str) -> list[str]:
    if not value:
        return []
    if value.startswith("["):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ConfigError("ALERT_RECIPIENT_EMAILS must be JSON array or comma-separated emails") from exc
        emails = parsed
    else:
        emails = [part.strip() for part in value.split(",")]

    clean = [email for email in emails if isinstance(email, str) and email.strip()]
    if not clean:
        raise ConfigError("ALERT_RECIPIENT_EMAILS did not contain any usable email addresses")
    return clean


def request_json(
    method: str,
    url: str,
    token: Optional[str] = None,
    org_id: Optional[str] = None,
    env_id: Optional[str] = None,
    active_org_id: Optional[str] = None,
    body: Optional[dict[str, Any]] = None,
) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if org_id:
        headers["X-ANYPNT-ORG-ID"] = org_id
    if env_id:
        headers["X-ANYPNT-ENV-ID"] = env_id
    if active_org_id:
        headers["X-Active-Org-Id"] = active_org_id

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            payload = resp.read().decode("utf-8")
            if not payload:
                return {}
            return json.loads(payload)
    except urllib.error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {url} failed with HTTP {exc.code}: {details}") from exc


def safe_request_json(
    method: str,
    url: str,
    token: str,
    org_id: str,
    env_id: Optional[str],
    label: str,
    results: list[tuple[str, str, str]],
) -> Any:
    try:
        return request_json(method, url, token=token, org_id=org_id, env_id=env_id, active_org_id=org_id)
    except Exception as exc:
        results.append(("resource-discovery", "warning", f"{label} lookup skipped: {compact_error(exc)}"))
        return None


def get_token(client_id: str, client_secret: str) -> str:
    payload = {
        "client_id": client_id,
        "client_secret": client_secret,
        "grant_type": "client_credentials",
    }
    response = request_json("POST", TOKEN_URL, body=payload)
    token = response.get("access_token")
    if not token:
        raise RuntimeError("Anypoint token response did not include access_token")
    return token


def alert_items(response: Any) -> list[dict[str, Any]]:
    if isinstance(response, list):
        return [item for item in response if isinstance(item, dict)]
    if isinstance(response, dict):
        for key in ("data", "items", "alerts", "content"):
            value = response.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


def walk_dicts(value: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(value, dict):
        found.append(value)
        for child in value.values():
            found.extend(walk_dicts(child))
    elif isinstance(value, list):
        for child in value:
            found.extend(walk_dicts(child))
    return found


def normalized(value: Any) -> str:
    return str(value).strip().lower()


def field_values(item: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
    values: list[str] = []
    for key in keys:
        value = item.get(key)
        if isinstance(value, (str, int, float)):
            text = str(value).strip()
            if text:
                values.append(text)
    return values


def first_field(item: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = item.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value).strip()
    return ""


def compact_error(exc: Exception) -> str:
    text = str(exc)
    marker = '"message":"'
    if marker in text:
        message = text.split(marker, 1)[1].split('"', 1)[0]
        return " ".join(message.replace("\\/", "/").split())
    try:
        payload = json.loads(text.split(": ", 1)[1])
        if isinstance(payload, dict):
            for key in ("message", "error", "status"):
                if key in payload:
                    return " ".join(str(payload[key]).split())
    except Exception:
        pass
    return " ".join(text.split())


def resolve_env_id(token: str, org_id: str, env_name: str, lookup_name: str) -> str:
    configured = env("ANYPOINT_ENV_ID")
    if configured:
        return configured

    response = request_json(
        "GET",
        f"{ANYPOINT_URL}/accounts/api/organizations/{org_id}/environments",
        token=token,
        active_org_id=org_id,
    )
    wanted_names = {env_name.lower(), lookup_name.lower()}
    for item in alert_items(response):
        name = str(item.get("name", "")).lower()
        environment_type = str(item.get("type", "")).lower()
        if name in wanted_names or environment_type in wanted_names:
            item_id = item.get("id")
            if item_id:
                return str(item_id)

    raise ConfigError(
        "ANYPOINT_ENV_ID is required; could not resolve environment id "
        f"for {env_name!r} or {lookup_name!r}"
    )


def matching_application_records(response: Any, app_name: str) -> list[dict[str, Any]]:
    app = normalized(app_name)
    match_keys = (
        "name",
        "domain",
        "domainName",
        "applicationName",
        "artifactName",
        "muleApplicationName",
        "deploymentName",
        "appId",
    )
    records: list[dict[str, Any]] = []
    for item in walk_dicts(response):
        values = field_values(item, match_keys)
        if any(normalized(value) == app for value in values):
            records.append(item)
    return records


def discover_application_records(
    token: str,
    org_id: str,
    env_id: str,
    app_name: str,
    results: list[tuple[str, str, str]],
) -> list[dict[str, Any]]:
    responses = [
        (
            "Runtime Manager applications",
            safe_request_json("GET", ARMUI_APPLICATIONS_URL, token, org_id, env_id, "Runtime Manager applications", results),
        ),
        (
            "Application Manager deployments",
            safe_request_json(
                "GET",
                AMC_DEPLOYMENTS_URL_TEMPLATE.format(org_id=org_id, env_id=env_id),
                token,
                org_id,
                env_id,
                "Application Manager deployments",
                results,
            ),
        ),
    ]

    records: list[dict[str, Any]] = []
    sources: list[str] = []
    for label, response in responses:
        matches = matching_application_records(response, app_name)
        if matches:
            sources.append(label)
            records.extend(matches)

    if sources:
        results.append(("resource-discovery", "resolved", f"Matched {app_name} via {', '.join(sources)}"))
    else:
        results.append(("resource-discovery", "warning", f"No application lookup matched {app_name}"))
    return records


def find_nested_field(item: dict[str, Any], keys: tuple[str, ...]) -> str:
    for record in walk_dicts(item):
        value = first_field(record, keys)
        if value:
            return value
    return ""


def resolve_cluster_id(
    token: str,
    org_id: str,
    env_id: str,
    app_name: str,
    app_records: list[dict[str, Any]],
    results: list[tuple[str, str, str]],
) -> str:
    configured = env("ANYPOINT_CLUSTER_ID") or env("ANYPOINT_PRIVATE_SPACE_ID") or env("CH2_PRIVATE_SPACE_ID")
    if configured:
        results.append(("resource-discovery", "override", f"Using configured cluster/private-space id {configured}"))
        return configured

    cluster_keys = (
        "clusterId",
        "privateSpaceId",
        "targetId",
        "deploymentTargetId",
        "runtimeFabricId",
        "fabricId",
    )
    for item in app_records:
        found = find_nested_field(item, cluster_keys)
        if found:
            results.append(("resource-discovery", "resolved", f"Resolved clusterId {found} from app metadata"))
            return found

    private_spaces = safe_request_json(
        "GET",
        f"{RUNTIME_FABRIC_URL}/organizations/{org_id}/privatespaces",
        token,
        org_id,
        None,
        "Private spaces",
        results,
    )
    target_name = env("CH2_TARGET")
    env_matches: list[dict[str, Any]] = []
    for item in alert_items(private_spaces):
        if target_name and normalized(item.get("name")) == normalized(target_name):
            item_id = first_field(item, ("id", "clusterId"))
            if item_id:
                results.append(("resource-discovery", "resolved", f"Resolved clusterId {item_id} from CH2_TARGET {target_name}"))
                return item_id
        text = json.dumps(item)
        if env_id in text:
            env_matches.append(item)

    if len(env_matches) == 1:
        item_id = first_field(env_matches[0], ("id", "clusterId"))
        if item_id:
            results.append(("resource-discovery", "resolved", f"Resolved clusterId {item_id} from private-space environment mapping"))
            return item_id

    raise ConfigError(
        "ANYPOINT_CLUSTER_ID or ANYPOINT_PRIVATE_SPACE_ID is required; "
        f"could not resolve private-space clusterId for {app_name}"
    )


def threshold_value(spec: MonitoringAlertSpec, env_name: str) -> str:
    raw = env(spec.threshold_env)
    default_value = spec.default_prod if env_name.lower() == "prod" else spec.default_uat
    if not raw:
        raw = str(default_value)

    if spec.value_mode != "percent_fraction":
        return raw

    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{spec.threshold_env} must be numeric, got {raw!r}") from exc

    if "." in raw and value <= 1:
        return f"{value:.4g}"
    return f"{value / 100:.4g}"


def metric_type(spec: MonitoringAlertSpec) -> str:
    return env(spec.metric_type_env, spec.default_metric_type) or spec.default_metric_type


def operator_value(spec: MonitoringAlertSpec) -> str:
    if spec.operator_env:
        return env(spec.operator_env, spec.operator) or spec.operator
    return spec.operator


def aggregation_function(spec: MonitoringAlertSpec) -> str:
    if spec.aggregation_function_env:
        return env(spec.aggregation_function_env, spec.aggregation_function) or spec.aggregation_function
    return spec.aggregation_function


def alert_name(app_name: str, env_name: str, alert_type: str) -> str:
    candidate = f"{app_name}-{env_name}-{alert_type}"
    if len(candidate) <= 40:
        return candidate
    digest = sha1(candidate.encode("utf-8")).hexdigest()[:8]
    suffix = alert_type.replace("-", "")
    return f"fp-{digest}-{env_name.lower()}-{suffix}"[:40]


def mule_var(name: str) -> str:
    return "$" + "{" + name + "}"


def notification_subject(app_name: str, spec: MonitoringAlertSpec) -> str:
    return f"{mule_var('severity')}: {app_name} {spec.display_name} {mule_var('condition')}"


def notification_message() -> str:
    return (
        "Hello,\n"
        "You are receiving this alert because:\n"
        f"The resource {mule_var('resource')} has {mule_var('condition')} of {mule_var('value')} at {mule_var('timestamp')}.\n"
        f"The resource has reached the threshold based on {mule_var('condition')} defined by alert condition of "
        f"{mule_var('operator')} {mule_var('threshold')} for {mule_var('period')}.\n\n"
        f"Environment: {mule_var('environment')}\n"
        f"{mule_var('dashboardLink')}\n"
        f"{mule_var('alertLink')}"
    )


def monitoring_alert_payload(
    spec: MonitoringAlertSpec,
    app_name: str,
    env_name: str,
    org_id: str,
    env_id: str,
    cluster_id: str,
    emails: list[str],
) -> dict[str, Any]:
    threshold = threshold_value(spec, env_name)
    return {
        "alertType": "basic",
        "alertName": alert_name(app_name, env_name, spec.alert_type),
        "severity": spec.severity,
        "metricType": metric_type(spec),
        "aggregationFunction": aggregation_function(spec),
        "aggregationInterval": spec.aggregation_interval,
        "alertViolationInterval": spec.violation_interval,
        "masterOrganizationId": env("ANYPOINT_ALERT_MASTER_ORG_ID", org_id) or org_id,
        "organizationId": org_id,
        "properties": [
            {"name": "operator", "value": operator_value(spec)},
            {"name": "threshold", "value": threshold},
        ],
        "resource": {
            "type": "application",
            "organizationId": org_id,
            "environmentId": env_id,
            "appId": app_name,
            "clusterId": cluster_id,
            "deploymentType": "RTF",
        },
        "alertNotifications": [
            {
                "type": "email",
                "recipients": emails,
                "subject": notification_subject(app_name, spec),
                "message": notification_message(),
            }
        ],
    }


def monitoring_alert_id(alert: dict[str, Any]) -> str:
    return first_field(alert, ("id", "alertId", "uuid"))


def monitoring_alert_name(alert: dict[str, Any]) -> str:
    return first_field(alert, ("alertName", "name"))


def monitoring_alerts_url(org_id: str) -> str:
    return MONITORING_ALERTS_URL_TEMPLATE.format(org_id=org_id)


def create_or_update_monitoring_alert(
    payload: dict[str, Any],
    current: Optional[dict[str, Any]],
    token: str,
    org_id: str,
) -> tuple[str, str]:
    name = str(payload["alertName"])
    base_url = monitoring_alerts_url(org_id)
    if not current:
        request_json("POST", base_url, token=token, active_org_id=org_id, body=payload)
        return "created", name

    current_id = monitoring_alert_id(current)
    if not current_id:
        return "failed", f"{name}: existing alert has no id"

    errors: list[str] = []
    for method in ("PUT", "PATCH"):
        try:
            request_json(f"{method}", f"{base_url}/{current_id}", token=token, active_org_id=org_id, body=payload)
            return "updated", name
        except Exception as exc:
            errors.append(f"{method}: {compact_error(exc)}")
    if all("403" in error or "permission" in error.lower() for error in errors):
        return (
            "exists-update-forbidden",
            f"{name}: existing alert found but this connected app cannot update it. "
            "Delete the manually-created alert or grant alert update permission to allow reconciliation.",
        )
    return "failed", f"{name}: update failed; " + "; ".join(errors)


def write_summary(summary: str) -> None:
    path = env("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as summary_file:
            summary_file.write(summary)
            summary_file.write("\n")
    else:
        print(summary)


def main() -> int:
    strict = bool_env("ALERT_PROVISIONING_STRICT", False)
    dry_run = bool_env("ALERT_PROVISIONING_DRY_RUN", False)
    results: list[tuple[str, str, str]] = []

    try:
        app_name = required_env("DEPLOYED_APP_NAME")
        org_id = env("ANYPOINT_ORG_ID") or env("assetGroup") or DEFAULT_ANYPOINT_ORG_ID
        env_name = required_env("ANYPOINT_ENV_NAME")
        lookup_name = env("ANYPOINT_ENV_LOOKUP_NAME", env_name)
        client_id = required_env("CA_CLIENTID")
        client_secret = required_env("CA_CLIENTSECRET")
        emails = parse_emails(env("ALERT_RECIPIENT_EMAILS", DEFAULT_ALERT_RECIPIENT_EMAILS))

        active_specs: list[MonitoringAlertSpec] = []
        for spec in ALERT_SPECS:
            if enabled_env(spec.enabled_env, spec.default_enabled):
                active_specs.append(spec)
            elif not spec.default_enabled and not env(spec.enabled_env):
                results.append((spec.alert_type, "blocked-api-unsupported", "metricType not validated for Anypoint Monitoring basic alerts API"))
            else:
                results.append((spec.alert_type, "skipped", f"{spec.enabled_env}=false"))

        if dry_run:
            env_id = env("ANYPOINT_ENV_ID", "dry-run-environment-id")
            cluster_id = (
                env("ANYPOINT_CLUSTER_ID")
                or env("ANYPOINT_PRIVATE_SPACE_ID")
                or env("CH2_PRIVATE_SPACE_ID")
                or "dry-run-cluster-id"
            )
            app_records: list[dict[str, Any]] = []
        else:
            token = get_token(client_id, client_secret)
            env_id = resolve_env_id(token, org_id, env_name, lookup_name)
            app_records = discover_application_records(token, org_id, env_id, app_name, results)
            cluster_id = resolve_cluster_id(token, org_id, env_id, app_name, app_records, results)

        payloads = [
            monitoring_alert_payload(spec, app_name, env_name, org_id, env_id, cluster_id, emails)
            for spec in active_specs
        ]

        if dry_run:
            for spec, payload in zip(active_specs, payloads):
                print(json.dumps({"alert_type": spec.alert_type, "payload": payload}, indent=2))
                results.append((spec.alert_type, "dry-run", payload["alertName"]))
        else:
            existing = request_json(
                "GET",
                monitoring_alerts_url(org_id),
                token=token,
                active_org_id=org_id,
            )
            by_name = {
                monitoring_alert_name(item): item
                for item in alert_items(existing)
                if monitoring_alert_name(item)
            }

            for spec, payload in zip(active_specs, payloads):
                current = by_name.get(str(payload["alertName"]))
                try:
                    result, detail = create_or_update_monitoring_alert(payload, current, token, org_id)
                except Exception as exc:
                    result = "failed-warning-only"
                    detail = compact_error(exc)
                results.append((spec.alert_type, result, detail))

    except Exception as exc:
        message = f"::warning::Anypoint alert provisioning failed: {compact_error(exc)}"
        if strict:
            print(f"::error::Anypoint alert provisioning failed: {compact_error(exc)}", file=sys.stderr)
            return 1
        print(message)
        results.append(("provisioning", "failed-warning-only", compact_error(exc)))

    lines = [
        f"### Anypoint Monitoring alerts for {env('DEPLOYED_APP_NAME', 'unknown app')} ({env('ANYPOINT_ENV_NAME', 'unknown env')})",
        "",
        "| Alert | Result | Detail |",
        "| --- | --- | --- |",
    ]
    for alert_type, result, detail in results:
        safe_detail = detail.replace("|", "\\|")
        lines.append(f"| {alert_type} | {result} | {safe_detail} |")
    write_summary("\n".join(lines))

    failed = any(result.startswith("failed") for _, result, _ in results)
    return 1 if strict and failed else 0


if __name__ == "__main__":
    sys.exit(main())
