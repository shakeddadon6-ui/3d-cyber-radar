"""Stage-3 frontend markers: timeline/replay, layers+legend, explained
score, smart alerts, ops wall. Static checks (no browser in CI)."""

import unittest
from pathlib import Path

HTML = "\n".join(
    Path(p).read_text(encoding="utf-8")
    for p in ("static/index.html", "static/app.css", "static/app.js")
)


class Stage3FrontendTests(unittest.TestCase):
    def test_timeline_and_replay(self):
        for marker in ("timelineSlider", "scrubTimeline", "toggleReplay",
                       "goLive", "REPLAY", "history"):
            self.assertIn(marker, HTML)

    def test_map_layers_and_legend(self):
        for marker in ("Map Layers", "layerThreats", "layerLegit",
                       "layerCountries", "Source countries", "countryPoints",
                       "legend-threat", "legend-legit", "legend-country"):
            self.assertIn(marker, HTML)

    def test_explained_risk_score(self):
        for marker in ("Score (why?)", "scoreConnection", "risk_factors",
                       "score-bar"):
            self.assertIn(marker, HTML)

    def test_smart_alerts(self):
        for marker in ("SMART ALERT", "checkSmartAlerts", "ALERT_THRESHOLD",
                       "IP on the threat intelligence blocklist"):
            self.assertIn(marker, HTML)

    def test_ops_wall(self):
        for marker in ("Ops Wall", "toggleOpsWall", "ops-wall",
                       "requestFullscreen", "opsClock"):
            self.assertIn(marker, HTML)

    def test_demo_safety_kept(self):
        self.assertIn("SYNTHETIC DEMO", HTML)
        self.assertIn("Demo — disabled", HTML)
        self.assertNotIn("Rishon", HTML)


if __name__ == "__main__":
    unittest.main()
