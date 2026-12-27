#!/usr/bin/env python3
"""Public-safe container identity smoke client for Nexus OIDC flows."""

import argparse
import base64
import hashlib
import http.client
import json
import secrets
import sys
from urllib.parse import parse_qs, urlencode, urlsplit


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


class Client:
    def __init__(self, base_url):
        parts = urlsplit(base_url)
        self.scheme = parts.scheme
        self.host = parts.hostname or "127.0.0.1"
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        self.cookies = {}

    def request(self, method, path, headers=None, body=None):
        headers = dict(headers or {})
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if body is not None and "Content-Type" not in headers:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read()
        raw_headers = response.getheaders()
        conn.close()
        target = None
        for name, value in raw_headers:
            if name.lower() == "set-cookie":
                first = value.split(";", 1)[0]
                if "=" in first:
                    key, val = first.split("=", 1)
                    key = key.strip()
                    val = val.strip()
                    if not val or "max-age=0" in value.lower():
                        self.cookies.pop(key, None)
                    else:
                        self.cookies[key] = val
            if name.lower() == "location":
                target = value
        return response.status, dict((k.lower(), v) for k, v in raw_headers), data, target


def pkce_pair():
    verifier = b64url(secrets.token_bytes(32))
    challenge = b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def verify_rs256(token, jwks):
    parts = token.split(".")
    if len(parts) != 3:
        raise AssertionError("id_token is not a compact JWS")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    sig = b64url_decode(parts[2])
    if header.get("alg") != "RS256":
        raise AssertionError("id_token algorithm is not RS256")
    keys = [key for key in jwks.get("keys", []) if key.get("kid") == header.get("kid")]
    if not keys:
        raise AssertionError("id_token kid not found in JWKS")
    key = keys[0]
    if key.get("kty") != "RSA" or "d" in key:
        raise AssertionError("JWKS key is not a public RSA key")
    n = int.from_bytes(b64url_decode(key["n"]), "big")
    e = int.from_bytes(b64url_decode(key["e"]), "big")
    mod_len = (n.bit_length() + 7) // 8
    digest = hashlib.sha256(f"{parts[0]}.{parts[1]}".encode("ascii")).digest()
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    expected = b"\x00\x01" + b"\xff" * (mod_len - len(prefix) - len(digest) - 3) + b"\x00" + prefix + digest
    actual = pow(int.from_bytes(sig, "big"), e, n).to_bytes(mod_len, "big")
    if actual != expected:
        raise AssertionError("id_token signature verification failed")
    return payload


def flow(args):
    client = Client(args.base_url)
    verifier, challenge = pkce_pair()
    state = b64url(secrets.token_bytes(16))
    nonce = b64url(secrets.token_bytes(16))
    auth_query = urlencode(
        {
            "client_id": args.client_id,
            "redirect_uri": args.redirect_uri,
            "response_type": "code",
            "scope": "openid email profile account:read",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    auth_path = f"/oidc/auth?{auth_query}"
    status, headers, body, location = client.request("GET", auth_path, headers={"Host": args.origin_host})
    if status != 303 or not location or not location.startswith("/interaction/"):
        raise AssertionError(f"authorize did not create an interaction (status={status})")
    interaction = location
    status, _, page, _ = client.request("GET", interaction)
    if status != 200 or b"nexus-identity-data" not in page:
        raise AssertionError("interaction page did not render the identity UI")

    form = urlencode({"email": args.email, "password": args.password})
    status, _, _, location = client.request(
        "POST",
        f"{interaction}/login",
        headers={
            "Host": args.origin_host,
            "Origin": args.public_origin,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        body=form,
    )
    if status != 303 or location != auth_path:
        raise AssertionError(f"login did not resume authorize (status={status})")
    status, _, _, location = client.request("GET", auth_path, headers={"Host": args.origin_host})
    if status != 302 or not location or not location.startswith(args.redirect_uri):
        raise AssertionError(f"authorize did not redirect to registered callback (status={status})")
    callback = urlsplit(location)
    params = parse_qs(callback.query)
    code = (params.get("code") or [""])[0]
    if not code or (params.get("state") or [""])[0] != state:
        raise AssertionError("authorization callback missing code/state")
    if (params.get("iss") or [""])[0] != f"{args.public_origin}/oidc":
        raise AssertionError("authorization callback issuer mismatch")

    token_form = urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": args.redirect_uri,
            "client_id": args.client_id,
            "code_verifier": verifier,
        }
    )
    status, _, data, _ = client.request(
        "POST",
        "/oidc/token",
        headers={"Host": args.origin_host, "Content-Type": "application/x-www-form-urlencoded"},
        body=token_form,
    )
    if status != 200:
        raise AssertionError(f"token endpoint failed (status={status})")
    token = json.loads(data)
    id_token = token.get("id_token")
    access_token = token.get("access_token")
    if not id_token or not access_token:
        raise AssertionError("token response missing tokens")

    status, _, jwks_data, _ = client.request("GET", "/oidc/jwks", headers={"Host": args.origin_host})
    if status != 200:
        raise AssertionError("JWKS endpoint failed")
    jwks = json.loads(jwks_data)
    if b'"d"' in jwks_data:
        raise AssertionError("JWKS exposed private key material")
    claims = verify_rs256(id_token, jwks)
    if claims.get("iss") != f"{args.public_origin}/oidc":
        raise AssertionError("id_token issuer mismatch")
    aud = claims.get("aud")
    if aud != args.client_id and not (isinstance(aud, list) and args.client_id in aud):
        raise AssertionError("id_token audience mismatch")
    if claims.get("nonce") != nonce:
        raise AssertionError("id_token nonce mismatch")
    if claims.get("email") != args.email.lower() or claims.get("email_verified") is not True:
        raise AssertionError("id_token email claims mismatch")
    if not claims.get("sub"):
        raise AssertionError("id_token missing sub")
    if args.expect_sub and claims.get("sub") != args.expect_sub:
        raise AssertionError("id_token sub changed during migration")

    status, _, userinfo_data, _ = client.request(
        "GET",
        "/oidc/me",
        headers={"Host": args.origin_host, "Authorization": f"Bearer {access_token}"},
    )
    if status != 200 or json.loads(userinfo_data).get("email") != args.email.lower():
        raise AssertionError("userinfo endpoint verification failed")
    status, _, _, _ = client.request(
        "GET",
        "/api/v1/me",
        headers={"Host": args.origin_host, "Authorization": f"Bearer {access_token}"},
    )
    if status != 200:
        raise AssertionError("API bearer token verification failed")
    print("status=PASS check=identity_flow")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--public-origin", required=True)
    parser.add_argument("--origin-host", required=True)
    parser.add_argument("--client-id", default="workspace")
    parser.add_argument("--redirect-uri", default="http://localhost:8787/api/v1/auth/callback")
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--expect-sub", default="")
    args = parser.parse_args()
    flow(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - do not print secret-bearing details
        print(f"status=FAIL check=identity_flow reason={type(exc).__name__}", file=sys.stderr)
        sys.exit(1)
