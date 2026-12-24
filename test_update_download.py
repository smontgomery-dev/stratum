"""The update download of a paired site: connector_enroll.fetch through a proxy."""

import pytest


def test_update_download_names_itself_and_says_who_refused(monkeypatch, tmp_path):
    """Through Cloudflare, Python's default client name is refused with a 403:
    the download uses the connector's own name, and a refusal says whose it is."""
    import email.message
    import urllib.error
    import urllib.request

    import connector_enroll

    seen = {}
    headers = email.message.Message()
    headers["cf-ray"] = "0000000000000000-EWR"

    class Opener:
        def open(self, request, timeout):
            seen["agent"] = request.get_header("User-agent")
            raise urllib.error.HTTPError(
                request.full_url, 403, "Forbidden", headers, None
            )

    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tunnel")
    monkeypatch.delenv("CONNECTOR_STATE", raising=False)
    monkeypatch.setattr(connector_enroll, "channel_mode", lambda folder: False)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener())
    with pytest.raises(
        connector_enroll.Failed, match="Cloudflare refused it"
    ) as failed:
        connector_enroll.fetch("hub.example.net", tmp_path, tmp_path, ["install.sh"])
    assert seen["agent"] == "StratumConnector"
    assert "HTTP 403" in str(failed.value)
    plain = urllib.error.HTTPError(
        "https://hub", 403, "Forbidden", email.message.Message(), None
    )
    assert "Stratum refused it" in connector_enroll.refused(plain)
    gone = urllib.error.HTTPError(
        "https://hub", 502, "Bad Gateway", email.message.Message(), None
    )
    assert connector_enroll.refused(gone) == "the server answered HTTP 502"
