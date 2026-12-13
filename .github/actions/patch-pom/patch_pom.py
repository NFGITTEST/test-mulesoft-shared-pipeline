import json
import os
import sys
import xml.etree.ElementTree as ET

NS = "http://maven.apache.org/POM/4.0.0"
ET.register_namespace("", NS)
ET.register_namespace("xsi", "http://www.w3.org/2001/XMLSchema-instance")

E = os.environ
MODE = E["MODE"]  # build | deploy
EXCHANGE_REPO_ID = "REDACTED-REPOSITORY-ID"
EXCHANGE_URL = "https://maven.anypoint.mulesoft.com/api/v3/organizations/${groupId}/maven"


def q(tag):
    return f"{{{NS}}}{tag}"


def make(tag, text=None):
    el = ET.Element(q(tag))
    el.text = text
    return el


def ensure(parent, tag, text=None, overwrite=False):
    """Return child <tag>, creating it if missing. Optionally overwrite its text."""
    el = parent.find(q(tag))
    if el is None:
        el = make(tag, text)
        parent.append(el)
    elif overwrite:
        el.text = text
    return el


def find_plugin(plugins, group_id, artifact_id=None):
    for p in plugins.findall(q("plugin")):
        g, a = p.find(q("groupId")), p.find(q("artifactId"))
        if g is not None and g.text == group_id and (
            artifact_id is None or (a is not None and a.text == artifact_id)
        ):
            return p
    return None


def bump_patch(version):
    parts = version.strip().split(".")
    if parts[-1].isdigit():
        parts[-1] = str(int(parts[-1]) + 1)
    return ".".join(parts)


def exchange_repo():
    repo = make("repository")
    repo.append(make("id", EXCHANGE_REPO_ID))
    repo.append(make("name", "FP Anypoint Exchange"))
    repo.append(make("url", EXCHANGE_URL))
    return repo


def add_all(parent, pairs):
    for tag, val in pairs:
        parent.append(make(tag, val))
    return parent


tree = ET.parse("pom.xml")
root = tree.getroot()

# --- project version -------------------------------------------------------
version_el = root.find(q("version"))
if version_el is not None and version_el.text:
    new_version = bump_patch(E["VERSION"]) if MODE == "build" and E["EXISTING"] == "true" else E["VERSION"]
    version_el.text = new_version

# --- properties ------------------------------------------------------------
props = root.find(q("properties"))
if props is not None:
    for tag, val in [
        ("deployment.muleVersion", E["MULE_VERSION"]),
        ("deployment.javaVersion", E["JAVA_VERSION"]),
        ("deployment.releaseChannel", E["RELEASE_CHANNEL"]),
        ("app.majorVersion", f"v{E['MAJOR_VERSION']}"),
        ("anypoint.uri", "anypoint.mulesoft.com"),
        ("categories", "[]"),
        ("tags", None),
    ]:
        ensure(props, tag, val)

# --- repositories / distributionManagement ----------------------------------
repos = root.find(q("repositories"))
if repos is not None and repos.find(f"{q('repository')}/[{q('id')}='{EXCHANGE_REPO_ID}']") is None:
    repos.append(exchange_repo())

if root.find(q("distributionManagement")) is None:
    dist = make("distributionManagement")
    dist.append(exchange_repo())
    root.append(dist)

plugins = root.find(f"{q('build')}/{q('plugins')}")

# --- MUnit (build only) -----------------------------------------------------
if MODE == "build" and E["RUN_MUNIT"] == "true":
    munit = find_plugin(plugins, "com.mulesoft.munit.tools", "munit-maven-plugin")
    if munit is not None:
        cfg = ensure(munit, "configuration")
        cov = ensure(cfg, "coverage")
        ensure(cov, "failBuild", "true", overwrite=True)
        ensure(cov, "requiredApplicationCoverage", E["MUNIT_COVERAGE"], overwrite=True)
        ensure(ensure(cov, "formats"), "format", "html", overwrite=True)
        ensure(cfg, "runtimeVersion", E["MULE_VERSION"], overwrite=True)
        env_vars = ensure(cfg, "environmentVariables")
        ensure(env_vars, "mule.env", E["MULE_ENV"])
        if E["MUNIT_ENC_KEY"]:
            ensure(env_vars, "enc.key", E["MUNIT_ENC_KEY"])

# --- mule-maven-plugin: CloudHub 2.0 deployment ------------------------------
mule = find_plugin(plugins, "org.mule.tools.maven")
if mule is not None:
    cfg = ensure(mule, "configuration")
    ensure(cfg, "classifier", "mule-application", overwrite=True)

    if cfg.find(q("cloudhub2Deployment")) is None:
        ch = add_all(make("cloudhub2Deployment"), [
            ("connectedAppClientId", "${connectedApp.clientId}"),
            ("connectedAppClientSecret", "${connectedApp.clientSecret}"),
            ("connectedAppGrantType", "client_credentials"),
            ("uri", "https://${anypoint.uri}"),
            ("muleVersion", "${deployment.muleVersion}"),
            ("releaseChannel", "${deployment.releaseChannel}"),
            ("javaVersion", "${deployment.javaVersion}"),
            ("applicationName", f"${{project.name}}-v{E['MAJOR_VERSION']}{E.get('APP_NAME_SUFFIX', '')}"),
            ("target", "${ch2.target}"),
            ("provider", "MC"),
            ("environment", "${environment}"),
            ("replicas", "${ch2.replicas}"),
            ("vCores", "${ch2.vCores}"),
            ("businessGroupId", "${project.groupId}"),
        ])
        ch.append(add_all(make("secureProperties"), [
            ("enc.key", "${enc.key}"),
            ("anypoint.platform.client_id", "${anypoint.client_id}"),
            ("anypoint.platform.client_secret", "${anypoint.client_secret}"),
        ]))
        ch.append(add_all(make("properties"), [
            ("api.id", "${api.id}"),
            ("mule.env", "${mule.env}"),
            ("anypoint.platform.config.analytics.agent.enabled", "true"),
            ("anypoint.platform.visualizer.layer", "${visualizer.layer}"),
            ("anypoint.platform.visualizer.tags", "${visualizer.tags}"),
        ]))

        inbound = make("inbound")
        inbound.append(make("lastMileSecurity", E["LAST_MILE_SECURITY"] or "false"))
        if E["PUBLIC_URL"]:
            inbound.append(make("publicUrl", E["PUBLIC_URL"]))
            inbound.append(make("pathRewrite", E["PATH_REWRITE"]))
        http = make("http")
        http.append(inbound)
        settings = make("deploymentSettings")
        settings.append(http)
        settings.append(make("generateDefaultPublicUrl", "true"))
        ch.append(settings)

        cfg.append(ch)

# --- custom properties (CUSTOM_PROPERTIES = ["key:value", ...]) -----------------
raw = E.get("CUSTOM_PROPERTIES", "").strip()
if raw and mule is not None:
    try:
        entries = json.loads(raw)
        assert isinstance(entries, list)
    except (ValueError, AssertionError):
        sys.exit('CUSTOM_PROPERTIES must be a JSON array of "key:value" strings, e.g. ["Test1:test2"]')
    ch = mule.find(f"{q('configuration')}/{q('cloudhub2Deployment')}")
    if ch is not None:
        app_props = ensure(ch, "properties")
        for entry in entries:
            key, sep, value = str(entry).partition(":")  # split on first ':' so values may contain ':'
            key = key.strip()
            if not sep or not key:
                sys.exit(f'CUSTOM_PROPERTIES entry "{entry}" is not in "key:value" form')
            ensure(app_props, key, value.strip(), overwrite=True)
            print(f"Custom property added: {key}")

# --- protected properties (SECURE_PROPERTIES = ["name", ...]) -------------------
raw = E.get("SECURE_PROPERTIES", "").strip()
if raw and mule is not None:
    try:
        names = json.loads(raw)
        assert isinstance(names, list)
    except (ValueError, AssertionError):
        sys.exit('SECURE_PROPERTIES must be a JSON array of property names')
    ch = mule.find(f"{q('configuration')}/{q('cloudhub2Deployment')}")
    if ch is not None:
        secure = ensure(ch, "secureProperties")
        for name in names:
            ensure(secure, name, "${" + name + "}", overwrite=True)  # value comes from -D<name> at deploy time
            print(f"Protected property added: {name}")

ET.indent(tree, space="  ")
tree.write("pom.xml", encoding="utf-8", xml_declaration=True)