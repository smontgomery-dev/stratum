"""The update download of a paired site: connector_enroll.fetch through a proxy."""

import pytest


@pytest.mark.parametrize("name", ["install-site.sh", "install-site.ps1"])
def test_the_install_scripts_name_an_older_download_too(name, tmp_path):
    """Installs from before the fix keep their connector_enroll.py until they update."""
    import re
    import subprocess
    import sys
    from pathlib import Path

    text = (Path(__file__).parent / name).read_text(encoding="utf-8")
    if name.endswith(".sh"):
        code = re.search(r"fetch='(import runpy.*?)'\n", text, re.DOTALL)[1]
    else:
        block = re.search(r"\$Fetch = @\((.*?)\n        \) -join", text, re.DOTALL)[1]
        code = "\n".join(line.strip()[1:-1] for line in block.strip().splitlines())
        assert '"' not in code
    (tmp_path / "beside.py").write_text("")
    (tmp_path / "old.py").write_text(
        "import sys, urllib.request, beside\n"
        "if __name__ == '__main__':\n"
        "    print(urllib.request.build_opener().addheaders, sys.argv[1:])\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code, "old.py", "fetch", "/out"],
        cwd=tmp_path, capture_output=True, text=True, check=True,
    )  # fmt: skip
    assert done.stdout.strip() == (
        "[('User-Agent', 'StratumConnector')] ['fetch', '/out']"
    )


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
