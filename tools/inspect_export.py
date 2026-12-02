"""Read-only inventory of a local Lewear Case export. No code execution or device writes."""
import argparse
import collections
import hashlib
import json
import pathlib
import re
import tempfile
import zipfile

RULES = {
    "ble_gatt": re.compile(r"BluetoothGatt|BluetoothLeScanner|writeCharacteristic|onCharacteristicChanged|requestMtu|setCharacteristicNotification", re.I),
    "wifi_socket": re.compile(r"WifiP2pManager|WifiNetworkSpecifier|java/net/(?:Socket|ServerSocket|DatagramSocket)|java\\.net\\.(?:Socket|ServerSocket|DatagramSocket)|WebSocket|LocalSocket", re.I),
    "media": re.compile(r"MediaCodec|MediaMuxer|MediaMetadataRetriever|Bitmap\\$CompressFormat|BitmapFactory|VideoEncoder|sendVideo|sendImage|uploadImage|uploadVideo|transferFile", re.I),
    "device_control": re.compile(r"setBrightness|screenBrightness|batteryLevel|screenOff|screenOn|firmwareVersion|deviceInfo|watchFace|dialTransfer", re.I),
    "uuid": re.compile(r"\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b", re.I),
}
TEXT_EXTS = {".smali", ".java", ".kt", ".xml", ".json", ".js"}
MAX_MEMBER = 8 * 1024 * 1024
MAX_TOTAL = 3 * 1024 * 1024 * 1024

def analyze(archive):
    counts = collections.Counter()
    candidates = {k: [] for k in RULES}
    totals = collections.Counter()
    skipped = collections.Counter()
    with zipfile.ZipFile(archive) as z:
        members = [i for i in z.infolist() if not i.is_dir()]
        if len(members) > 250000 or sum(i.file_size for i in members) > MAX_TOTAL:
            raise ValueError("Archive exceeds analysis safety limits")
        for item in members:
            suffix = pathlib.PurePosixPath(item.filename).suffix.lower()
            counts[suffix or "(none)"] += 1
            if suffix not in TEXT_EXTS:
                continue
            if item.file_size > MAX_MEMBER:
                skipped["oversize_text"] += 1
                continue
            try:
                data = z.read(item).decode("utf-8")
            except (UnicodeError, RuntimeError, zipfile.BadZipFile):
                skipped["unreadable_text"] += 1
                continue
            for category, rule in RULES.items():
                locations = [n for n, line in enumerate(data.splitlines(), 1) if rule.search(line)]
                if locations:
                    totals[category] += len(locations)
                    candidates[category].append({"file": item.filename, "matches": len(locations), "lines": locations[:12]})
    for k in candidates:
        candidates[k] = sorted(candidates[k], key=lambda x: (-x["matches"], x["file"]))[:30]
    with open(archive, "rb") as src:
        digest = hashlib.file_digest(src, "sha256").hexdigest()
    return {"sha256": digest, "file_types": dict(counts), "skipped": dict(skipped),
            "match_counts": dict(totals), "candidates": candidates,
            "note": "Keyword matches are leads, not verified protocol or functionality."}

def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "test.zip"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("classes.dex/com/example/Test.smali", "invoke-virtual BluetoothGatt;->writeCharacteristic\n")
            z.writestr("assets/test.txt", "not executable")
        report = analyze(p)
        assert report["file_types"][".smali"] == 1
        assert report["match_counts"]["ble_gatt"] == 1
        assert report["candidates"]["ble_gatt"][0]["lines"] == [1]
        print("Self-test passed (synthetic ZIP only).")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", nargs="?")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--output", default="analysis-report.json")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    else:
        if not args.archive:
            parser.error("archive required")
        result = analyze(args.archive)
        pathlib.Path(args.output).write_text(json.dumps(result, indent=2, ensure_ascii=True), encoding="utf-8")
        print(json.dumps(result, indent=2, ensure_ascii=True))
