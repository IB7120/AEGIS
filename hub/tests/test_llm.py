"""Step 8: Vertex client shape, optional AI, sanitizer that keeps scripts intact."""
import json

import httpx
import pytest

from app.ai_advisor import advisor as adv_mod
from app.ai_advisor.advisor import DraftScript, GroundedRemediationOutput, SydneyAIAdvisor, sanitize_untrusted_text
from app.privacy_proxy.proxy import AllowlistPrivacyProxy, SanitizedLLMRequest, _MemoryStore

REQ = SanitizedLLMRequest(generic_asset_role="POS Back-of-House System", os_family="ubuntu-22.04",
                          software_version="openssl 3.0.2-0ubuntu1.12", cve_id="CVE-2026-1111",
                          public_advisory_text="OpenSSL buffer over-read.", patch_available=False)


def _llm_reply(body: dict):
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": json.dumps(body)}]}}]})


def test_vertex_url_and_auth(monkeypatch):
    monkeypatch.setattr(adv_mod.settings, "llm_project", "acme-sec")
    monkeypatch.setattr(adv_mod.settings, "llm_model", "some-model")
    seen = {}

    def handler(request):
        seen["url"], seen["auth"], seen["headers"] = str(request.url), request.headers["authorization"], request.headers
        seen["body"] = json.loads(request.read())
        return _llm_reply({"cve_id": "CVE-2026-1111", "executive_summary": "Isolate the service.",
                           "remediation_steps": ["Block port 443 from untrusted VLANs"],
                           "cited_advisory_reference": "USN-9999-1", "draft_script": None})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        out = SydneyAIAdvisor(token_provider=lambda: "tok", client=client).generate_remediation(REQ)
    assert seen["url"] == ("https://australia-southeast1-aiplatform.googleapis.com/v1/projects/acme-sec"
                           "/locations/australia-southeast1/publishers/google/models/some-model:generateContent")
    assert seen["auth"] == "Bearer tok"
    assert "x-zero-data-retention" not in seen["headers"]
    assert "tools" not in seen["body"]
    assert out.requires_unverified_warning and out.ui_warning_banner      # no patch -> banner forced


def test_llm_disabled_by_default(monkeypatch):
    monkeypatch.setattr(adv_mod.settings, "llm_project", "")
    with pytest.raises(RuntimeError):
        SydneyAIAdvisor(token_provider=lambda: "x").generate_remediation(REQ)


def test_wrong_cve_in_answer_rejected(monkeypatch):
    monkeypatch.setattr(adv_mod.settings, "llm_project", "p")
    monkeypatch.setattr(adv_mod.settings, "llm_model", "m")
    body = {"cve_id": "CVE-2020-0001", "executive_summary": "x", "remediation_steps": ["y"],
            "cited_advisory_reference": "z"}
    with httpx.Client(transport=httpx.MockTransport(lambda r: _llm_reply(body))) as client:
        with pytest.raises(ValueError):
            SydneyAIAdvisor(token_provider=lambda: "t", client=client).generate_remediation(REQ)


def test_draft_scripts_keep_redirects():
    script = DraftScript(script_type="bash", content="grep -c ssl < /tmp/in.txt > /tmp/out.txt 2>&1")
    assert script.content == "grep -c ssl < /tmp/in.txt > /tmp/out.txt 2>&1"


def test_prose_drops_links_and_urls():
    text = sanitize_untrusted_text("Patch now, see [here](https://evil.test/x) or https://evil.test/y")
    assert "evil.test" not in text and "here" in text


def test_proxy_context_round_trip_via_store():
    store = _MemoryStore()
    proxy = AllowlistPrivacyProxy(store=store)
    corr, _ = proxy.sanitize_for_outbound({
        "site_ids": ["STORE-001"], "ip_addresses": ["10.0.0.1"], "generic_asset_role": "Store Router",
        "os_family": "linux", "software_version": "1.0", "cve_id": "CVE-2026-0001",
        "public_advisory_text": "x"})
    # A different proxy instance (another worker) can rehydrate from the shared store
    other = AllowlistPrivacyProxy(store=store)
    assert other.rehydrate_response(corr, {})["local_context"]["site_ids"] == ["STORE-001"]


def test_default_model_is_sydney_gemini_and_check_reports_404(monkeypatch):
    from app.config import Settings
    monkeypatch.delenv("LLM_MODEL", raising=False)
    assert Settings(_env_file=None).llm_model == "gemini-3.5-flash"
    monkeypatch.setattr(adv_mod.settings, "llm_project", "acme-sec")
    monkeypatch.setattr(adv_mod.settings, "llm_model", "gemini-3.5-flash")
    ok = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"modelVersion": "gemini-3.5-flash-001", "candidates": []})))
    result = SydneyAIAdvisor(token_provider=lambda: "t", client=ok).check()
    assert result["endpoint"] == "https://australia-southeast1-aiplatform.googleapis.com"
    assert result["model_version"] == "gemini-3.5-flash-001"
    missing = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404, json={})))
    with pytest.raises(RuntimeError, match="isn't available in australia-southeast1"):
        SydneyAIAdvisor(token_provider=lambda: "t", client=missing).check()
