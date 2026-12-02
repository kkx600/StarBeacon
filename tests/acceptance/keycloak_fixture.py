"""为专属 Keycloak 验收实例生成随机凭据和可导入的测试域。"""

import json
import os
import pathlib
import secrets
import sys
import uuid

ISSUER = "http://127.0.0.1:8080/realms/starbeacon-acceptance"
CALLBACK = "http://127.0.0.1:8089/api/v1/auth/oidc/callback"
MFA = "urn:starbeacon:acceptance:mfa"


def write_exclusive(path, data):
    with path.open("x", encoding="utf-8") as file:
        os.fchmod(file.fileno(), 0o600)
        json.dump(data, file, ensure_ascii=False)


def execution(authenticator, priority, *, flow=False, requirement="REQUIRED", config=None):
    return {
        "flowAlias" if flow else "authenticator": authenticator,
        "authenticatorFlow": flow,
        "requirement": requirement,
        "priority": priority,
        **({"authenticatorConfig": config} if config else {}),
    }


def make_fixture(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    imports = directory / "import"
    imports.mkdir(mode=0o700)
    fixture = {
        "issuer": ISSUER,
        "client_id": "starbeacon-test",
        "client_secret": secrets.token_hex(32),
        "mfa_acr": MFA,
        "username": "audit-fixture",
        "password": secrets.token_urlsafe(32),
        "otp_secret": secrets.token_hex(20),
        "subject": str(uuid.uuid4()),
    }
    flows = [
        {"alias": "sb browser", "providerId": "basic-flow", "topLevel": True, "builtIn": False,
         "authenticationExecutions": [execution("auth-username-password-form", 10),
                                      execution("sb otp", 20, flow=True, requirement="CONDITIONAL")]},
        {"alias": "sb otp", "providerId": "basic-flow", "topLevel": False, "builtIn": False,
         "authenticationExecutions": [execution("conditional-level-of-authentication", 10, config="sb level 2"),
                                      execution("auth-otp-form", 20)]},
    ]
    client = {
        "clientId": fixture["client_id"], "secret": fixture["client_secret"], "enabled": True,
        "protocol": "openid-connect", "publicClient": False, "clientAuthenticatorType": "client-secret",
        "bearerOnly": False, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "redirectUris": [CALLBACK], "attributes": {"pkce.code.challenge.method": "S256"},
        "protocolMappers": [
            {"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
             "config": {"claim.name": "groups", "full.path": "true", "id.token.claim": "true"}},
            {"name": "verified ACR", "protocol": "openid-connect", "protocolMapper": "oidc-acr-mapper",
             "config": {"id.token.claim": "true"}},
        ],
    }
    user = {
        "id": fixture["subject"], "username": fixture["username"], "enabled": True,
        "firstName": "Audit", "lastName": "Fixture", "email": "audit-fixture@example.test", "emailVerified": True,
        "groups": ["/audit-team"],
        "credentials": [
            {"type": "password", "value": fixture["password"], "temporary": False},
            {"type": "otp", "userLabel": "隔离测试令牌",
             "secretData": json.dumps({"value": fixture["otp_secret"]}),
             "credentialData": json.dumps({"digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1", "subType": "totp"})},
        ],
    }
    realm = {
        "realm": "starbeacon-acceptance", "enabled": True, "sslRequired": "none",
        "browserFlow": "sb browser", "groups": [{"name": "audit-team"}],
        "attributes": {"acr.loa.map": json.dumps({MFA: 2})},
        "authenticatorConfig": [{"alias": "sb level 2", "config": {"loa-condition-level": "2", "loa-max-age": "0"}}],
        "authenticationFlows": flows,
        "clients": [client], "users": [user],
    }
    write_exclusive(imports / "starbeacon-acceptance-realm.json", realm)
    write_exclusive(directory / "client.json", fixture)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 2:
        sys.exit("请指定验收机上的专属私有目录")
    make_fixture(pathlib.Path(sys.argv[1]))
