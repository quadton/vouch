"""Fingerprint accuracy evaluation.

These are representative SYNTHETIC fixtures. They test expected calibration
behavior and the evaluation metrics. They are not real-world accuracy numbers.
"""

from __future__ import annotations

import copy

from vouch.anti_alt.evaluation import EvaluationCase, evaluate_cases


def _mobile_payload(**overrides):
    base = {
        "version": "3",
        "browser": {
            "platform": "iPhone",
            "languages": ["en-us", "en"],
            "timezone": "America/New_York",
        },
        "device": {
            "screen": "390x844",
            "pixel_ratio": 3,
            "color_depth": 32,
            "hardware_concurrency": 6,
            "device_memory": 4,
            "max_touch_points": 5,
            "orientation": "portrait",
        },
        "rendering": {
            "canvas_hash": "a1b2c3d4e5f6a1b2",
            "webgl_hash": "b2c3d4e5f6a1b2c3",
            "webgl_renderer": "Apple GPU",
            "canvas_available": True,
            "webgl_available": True,
        },
        "session": {"viewport": "390x664", "timezone": "America/New_York", "languages": ["en-us"]},
        "privacy": {"protections": ["safari"]},
        "automation": {"webdriver": False, "headless": False},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key].update(value)
        else:
            base[key] = value
    return base


def _android_payload(**overrides):
    base = {
        "version": "3",
        "browser": {"platform": "Linux armv8l", "languages": ["en-us"], "timezone": "Europe/Berlin"},
        "device": {
            "screen": "412x915",
            "pixel_ratio": 2.625,
            "color_depth": 24,
            "hardware_concurrency": 8,
            "device_memory": 6,
            "max_touch_points": 5,
            "orientation": "portrait",
        },
        "rendering": {
            "canvas_hash": "1111aaaa2222bbbb",
            "webgl_hash": "3333cccc4444dddd",
            "webgl_renderer": "Adreno (TM) 730",
            "canvas_available": True,
            "webgl_available": True,
        },
        "session": {"viewport": "412x780", "timezone": "Europe/Berlin", "languages": ["en-us"]},
        "privacy": {"protections": []},
        "automation": {"webdriver": False, "headless": False},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key].update(value)
        else:
            base[key] = value
    return base


def _desktop_payload(**overrides):
    base = {
        "version": "3",
        "browser": {"platform": "Win32", "languages": ["en-us", "de-de"], "timezone": "Europe/Berlin"},
        "device": {
            "screen": "2560x1440",
            "pixel_ratio": 1,
            "color_depth": 24,
            "hardware_concurrency": 12,
            "device_memory": 8,
            "max_touch_points": 0,
            "orientation": "landscape",
        },
        "rendering": {
            "canvas_hash": "abcd1234abcd1234",
            "webgl_hash": "dcba4321dcba4321",
            "webgl_renderer": "NVIDIA GeForce RTX 4070",
            "canvas_available": True,
            "webgl_available": True,
        },
        "session": {"viewport": "1920x937", "timezone": "Europe/Berlin", "languages": ["en-us", "de-de"]},
        "privacy": {"protections": []},
        "automation": {"webdriver": False, "headless": False},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key].update(value)
        else:
            base[key] = value
    return base


def build_fixtures() -> list[EvaluationCase]:
    iphone = _mobile_payload()
    android = _android_payload()
    desktop = _desktop_payload()

    return [
        # Different devices: must stay below the moderate threshold.
        EvaluationCase(
            "two unrelated iPhones with common Safari values", "unrelated_mobile", iphone, _mobile_payload(), False
        ),
        EvaluationCase(
            "different Android devices",
            "unrelated_android",
            android,
            _android_payload(
                device={"screen": "360x780", "pixel_ratio": 2, "hardware_concurrency": 4, "device_memory": 4},
                rendering={
                    "canvas_hash": "9999eeee8888ffff",
                    "webgl_hash": "7777gggg6666hhhh",
                    "webgl_renderer": "Mali-G68",
                },
                browser={"platform": "Android", "timezone": "Europe/Paris", "languages": ["fr-fr"]},
                session={"viewport": "360x700", "timezone": "Europe/Paris", "languages": ["fr-fr"]},
            ),
            False,
        ),
        EvaluationCase(
            "different desktop browsers",
            "unrelated_desktop",
            desktop,
            _desktop_payload(
                browser={"platform": "MacIntel", "timezone": "America/Chicago", "languages": ["en-us"]},
                device={"screen": "1440x900", "hardware_concurrency": 8, "device_memory": 8, "max_touch_points": 0},
                rendering={
                    "canvas_hash": "ffff0000eeee1111",
                    "webgl_hash": "2222aaaa3333bbbb",
                    "webgl_renderer": "Apple M2",
                },
                session={"viewport": "1440x800", "timezone": "America/Chicago", "languages": ["en-us"]},
            ),
            False,
        ),
        EvaluationCase(
            "privacy-protected browsers with missing rendering",
            "privacy",
            iphone,
            _mobile_payload(
                rendering={
                    "canvas_available": False,
                    "webgl_available": False,
                    "canvas_hash": "",
                    "webgl_hash": "",
                    "webgl_renderer": "",
                },
                device={"screen": "360x800", "pixel_ratio": 2, "hardware_concurrency": 8, "device_memory": 4},
                privacy={"protections": ["browser_privacy_protection", "global_privacy_control"]},
            ),
            False,
        ),
        EvaluationCase(
            "spoofed inconsistent payload",
            "spoofed",
            android,
            _android_payload(
                device={"screen": "1920x1080", "hardware_concurrency": 64, "max_touch_points": 0, "memory": 64},
                rendering={"canvas_available": False, "canvas_hash": "1111aaaa2222bbbb"},
                browser={"platform": "Win32", "timezone": "Europe/Berlin"},
                automation={"webdriver": True},
            ),
            False,
        ),
        # Same device: should match even when mutable details change.
        EvaluationCase(
            "same Android phone after browser upgrade",
            "browser_upgrade",
            android,
            _android_payload(
                browser={"languages": ["en-us", "en"], "timezone": "Europe/Berlin"},
                device={"orientation": "landscape"},
                session={"viewport": "915x412"},
            ),
            True,
            note="Browser version and orientation are mutable and must not break the match.",
        ),
        EvaluationCase(
            "same desktop after OS upgrade",
            "os_upgrade",
            desktop,
            _desktop_payload(
                browser={"platform": "Win32", "languages": ["en-us"], "timezone": "Europe/Berlin"},
                session={"viewport": "1600x900"},
            ),
            True,
        ),
        EvaluationCase(
            "same fingerprint rotation with new canvas output",
            "rotation",
            android,
            _android_payload(
                rendering={"canvas_hash": "5555aaaa6666bbbb"},
            ),
            True,
            note="Canvas is low reliability, so a changed canvas alone keeps the other signals.",
        ),
        EvaluationCase(
            "same device from a different network",
            "network_change",
            desktop,
            copy.deepcopy(desktop),
            True,
            note="Network is server-side only and not part of browser similarity.",
        ),
        EvaluationCase(
            "different devices sharing the same network", "shared_network", desktop, _mobile_payload(), False
        ),
        EvaluationCase(
            "missing Canvas and WebGL on unrelated device",
            "missing_rendering",
            iphone,
            _android_payload(
                rendering={
                    "canvas_available": False,
                    "webgl_available": False,
                    "canvas_hash": "",
                    "webgl_hash": "",
                    "webgl_renderer": "",
                },
            ),
            False,
        ),
    ]


def test_evaluation_metrics_and_fixtures():
    cases = build_fixtures()
    # 0.25 is the weak "similar device candidate" band. Strong device
    # correlation still needs additional independent categories in the engine.
    report = evaluate_cases(cases, threshold=0.25)
    data = report.to_dict()

    assert data["total"] == len(cases)
    assert sum(data["confusion_matrix"].values()) == len(cases)
    assert 0.0 <= data["precision"] <= 1.0
    assert 0.0 <= data["recall"] <= 1.0
    assert 0.0 <= data["f1"] <= 1.0
    assert 0.0 <= data["false_positive_rate"] <= 1.0
    assert 0.0 <= data["false_negative_rate"] <= 1.0
    assert 0.0 <= data["accuracy"] <= 1.0

    by_name = {case.name: case for case in report.cases}
    # Unrelated common-signal devices must not be predicted as the same device.
    assert not by_name["two unrelated iPhones with common Safari values"].predicted
    assert not by_name["different Android devices"].predicted
    assert not by_name["different desktop browsers"].predicted
    assert not by_name["different devices sharing the same network"].predicted
    assert not by_name["missing Canvas and WebGL on unrelated device"].predicted
    # Same device survives browser/OS upgrades, rotation and network changes.
    assert by_name["same Android phone after browser upgrade"].predicted
    assert by_name["same desktop after OS upgrade"].predicted
    assert by_name["same device from a different network"].predicted
    # Overall synthetic false-positive rate stays low.
    assert data["false_positive_rate"] <= 0.25
    assert data["precision"] >= 0.6


def test_evaluation_threshold_is_configurable():
    cases = build_fixtures()
    strict = evaluate_cases(cases, threshold=0.95)
    loose = evaluate_cases(cases, threshold=0.05)
    assert strict.threshold == 0.95
    assert loose.threshold == 0.05
    assert strict.true_positives <= loose.true_positives
    assert strict.false_positives <= loose.false_positives


def test_spoofed_and_privacy_payloads_record_uncertainty():
    cases = {case.name: case for case in build_fixtures()}
    report = evaluate_cases(
        [cases["spoofed inconsistent payload"], cases["privacy-protected browsers with missing rendering"]]
    )
    spoofed, privacy = report.cases
    assert not spoofed.predicted
    assert not privacy.predicted
    assert privacy.privacy_protected
    assert spoofed.conflicts
