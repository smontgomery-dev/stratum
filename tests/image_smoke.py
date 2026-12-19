"""Run inside the API image via stdin. No network, accounts or external state required."""

import os
import re
import secrets
import tempfile


def smoke(folder):
    os.environ.update(
        STATE=folder,
        DATABASE_URL="sqlite:///" + folder + "/routes.db",
        STRATUM_KEY="",
        STRATUM_EVENT_STORE="0",
        MANAGEMENT_CIDRS="192.0.2.0/24",
    )
    from fastapi.testclient import TestClient

    import api
    import db

    with TestClient(
        api.app, base_url="https://test", headers={"x-stratum": "1"}
    ) as client:
        password = secrets.token_urlsafe(32)
        with db.engine.begin() as conn:
            db.run(
                conn,
                "INSERT INTO users(name,digest,role) VALUES ('smoke',:pw,'admin')",
                pw=db.digest(password),
            )
        client.post(
            "/login", json={"username": "smoke", "password": password}
        ).raise_for_status()
        client.get("/inventory").raise_for_status()
        downloads = client.get("/connectors/downloads")
        downloads.raise_for_status()
        assert downloads.json()["windows"] and downloads.json()["docker"]
        paths = {r.path for r in api.app.routes if "GET" in getattr(r, "methods", [])}
        checked = 0
        for path in sorted(paths):
            target = re.sub(r"\{[^}]+\}", "missing", path)
            response = client.get(target, follow_redirects=False)
            code = response.status_code
            if code >= 500 or (
                path.endswith(
                    (".js", ".css", ".png", ".svg", ".woff2", ".txt", ".html")
                )
                and code != 200
            ):
                raise AssertionError(f"{path} returned {code}")
            checked += 1
        print(
            f"Checked {checked} GET routes, including expected missing-resource and authorization responses."
        )
    db.engine.dispose()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        smoke(folder)
