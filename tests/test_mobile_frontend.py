"""Mobile regression tests (static checks, no browser in CI).

Covers: smart alerts covering the phone screen with no way to dismiss,
"Back to Live" clipped in the timeline bar, the HUD header clipped on
narrow screens, "Active Links" counting layer-hidden connections, and an
empty/black globe when the CDN or its texture fails.
"""

import unittest
from pathlib import Path

CSS = Path("static/app.css").read_text(encoding="utf-8")
HTML = "\n".join(
    Path(p).read_text(encoding="utf-8")
    for p in ("static/index.html", "static/app.css", "static/app.js")
)
MOBILE = CSS.split("@media (max-width: 720px)", 1)[1]


class MobileLayoutTests(unittest.TestCase):
    def test_mobile_media_query_exists(self):
        self.assertEqual(CSS.count("@media (max-width: 720px)"), 1)

    def test_header_not_clipped_on_mobile(self):
        # Panels flow with the page on phones instead of fixed overlays.
        self.assertIn("overflow-y: auto", MOBILE)
        self.assertIn("#globeViz { position: fixed; inset: 0;", MOBILE)
        self.assertIn("position: relative; top: auto; left: auto; right: auto;", MOBILE)
        self.assertIn("grid-template-columns: repeat(4, minmax(0, 1fr))", MOBILE)
        self.assertIn("overflow-x: hidden", MOBILE)

    def test_controls_wrap_instead_of_clipping(self):
        # Retest bug: the sideways-scrolling button row looked cut off.
        # All buttons now fit in a 3 x 2 grid with wrapping labels.
        self.assertIn("grid-template-columns: repeat(3, minmax(0, 1fr))", MOBILE)
        self.assertIn("white-space: normal", MOBILE)
        self.assertNotIn("flex-wrap: nowrap", MOBILE)
        self.assertNotIn(".controls::-webkit-scrollbar", HTML)
        self.assertIn("min-height: 44px", MOBILE)  # touch targets

    def test_back_to_live_reachable_on_mobile(self):
        self.assertIn("flex-wrap: wrap", MOBILE)
        self.assertIn("#btnLive { order: 3; margin-left: auto; }", MOBILE)
        self.assertIn("#timelineSlider { order: 4; flex: 1 1 100%;", MOBILE)
        # Desktop label must be able to shrink instead of pushing the
        # button off-screen.
        self.assertIn("#timelineLabel { min-width: 0;", HTML)
        self.assertNotIn("min-width: 190px", HTML)


class SmartAlertTests(unittest.TestCase):
    def test_alert_has_close_button(self):
        self.assertIn("alert-close", HTML)
        self.assertIn("aria-label', 'Dismiss alert'", HTML)
        self.assertIn("close.addEventListener('click', () => toast.remove())", HTML)

    def test_alert_stack_capped_on_mobile(self):
        self.assertIn("window.innerWidth <= 720 ? 1 : 4", HTML)
        # Retest bug: the toast covered the legend/globe. It is now a
        # compact in-flow sticky bar that auto-dismisses after 6s.
        self.assertIn("position: sticky; top: 8px;", MOBILE)
        self.assertIn("max-height: 104px", MOBILE)
        self.assertIn("window.innerWidth <= 720 ? 6000 : 14000", HTML)

    def test_escape_dismisses_alert(self):
        self.assertIn("e.key !== 'Escape'", HTML)


class MobileTableTests(unittest.TestCase):
    """Retest bug: the events table was cut off on phones."""

    def test_table_scrolls_inside_its_container(self):
        self.assertIn('class="table-scroll"', HTML)
        self.assertIn('tabindex="0"', HTML)
        self.assertIn("Scroll sideways for more columns", HTML)
        self.assertIn(".table-scroll { overflow-x: auto; overflow-y: auto; }", MOBILE)
        self.assertIn(".feed-panel table { min-width: 640px; }", MOBILE)
        # The scroll container and the feed panel both close after the table.
        self.assertIn("</table>\n    </div>\n  </div>", HTML)

    def test_table_header_and_first_column_pinned(self):
        self.assertIn(".feed-panel thead th", HTML)
        self.assertIn("position: sticky; top: 0;", HTML)
        self.assertIn(".feed-panel th:first-child, .feed-panel td:first-child", MOBILE)
        self.assertIn("position: sticky; left: 0;", MOBILE)

    def test_legend_flows_below_toast_not_under_it(self):
        self.assertIn("display: grid; grid-template-columns: 1fr 1fr;", MOBILE)
        self.assertNotIn("bottom: calc(28dvh + 132px)", MOBILE)


class VisibleStatsTests(unittest.TestCase):
    def test_active_links_counts_only_visible(self):
        self.assertIn("statTotal').innerText = visible.length", HTML)
        self.assertNotIn("statTotal').innerText = conns.length", HTML)

    def test_countries_and_high_risk_follow_layers(self):
        self.assertIn("new Set(visible.map(c => c.country))", HTML)
        self.assertIn("visible.filter(c => c.risk === 'HIGH')", HTML)
        self.assertIn("countryPoints(visible)", HTML)
        self.assertIn("updateCountryList(visible)", HTML)


class GlobeRobustnessTests(unittest.TestCase):
    def test_cdn_versions_pinned(self):
        self.assertIn("globe.gl@2.46.2/dist/globe.gl.min.js", HTML)
        self.assertIn("three-globe@2.45.7/example/img/earth-night.jpg", HTML)
        self.assertNotIn("unpkg.com/globe.gl\"", HTML)

    def test_globe_failure_does_not_kill_page(self):
        self.assertIn("typeof Globe !== 'function'", HTML)
        self.assertIn("globeFallback", HTML)
        self.assertIn("if (world) world.arcsData", HTML)

    def test_sphere_visible_without_texture(self):
        self.assertIn("showGraticules(true)", HTML)
        self.assertIn("showAtmosphere(true)", HTML)
        self.assertIn("globeMaterial().color.set", HTML)

    def test_globe_resizes_with_viewport(self):
        self.assertIn("addEventListener('resize', sizeGlobe)", HTML)
        self.assertIn("orientationchange", HTML)

    def test_invalid_coordinates_filtered(self):
        self.assertIn("geoVisible", HTML)
        self.assertIn("Number.isFinite(Number(c.lat))", HTML)


if __name__ == "__main__":
    unittest.main()
