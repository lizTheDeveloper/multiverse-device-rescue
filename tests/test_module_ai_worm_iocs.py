import json
from pathlib import Path

IOC_DIR = Path(__file__).parent.parent / "modules" / "security" / "ai_worm_iocs"


def _entries(name):
    return json.loads((IOC_DIR / name).read_text()).get("entries", [])


def test_manifest_does_not_overclaim_empty_hash_and_ip_lists():
    # known_hashes.json and known_ips.json ship empty (no published indicators
    # have been added), so nothing can ever match them. The manifest must say
    # so while that is true, rather than imply hash and IP matching works.
    manifest = json.loads((IOC_DIR / "manifest.json").read_text())
    description = manifest["description"].lower()
    for name, word in (("known_hashes.json", "hash"), ("known_ips.json", "ip")):
        if not _entries(name):
            assert f"{word}" in description and "empty" in description, (
                f"{name} is empty but the manifest description does not say so"
            )


def test_loader_still_loads_the_other_lists():
    from modules.security.ai_worm_iocs.loader import load_iocs

    db = load_iocs()
    assert db.domains and db.paths
