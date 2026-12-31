import re
import unittest
from pathlib import Path


DASHBOARD = Path(__file__).resolve().parents[1] / "app" / "templates" / "dashboard.html"
DASHBOARD_CSS = Path(__file__).resolve().parents[1] / "app" / "static" / "dashboard.css"


class DashboardSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = DASHBOARD.read_text(encoding="utf-8")
        cls.css = DASHBOARD_CSS.read_text(encoding="utf-8")

    def test_history_date_filters_are_labelled_as_utc(self):
        for field, label in (("ph-f-start", "Desde (UTC)"), ("ph-f-end", "Hasta (UTC)")):
            tag = re.search(rf'<input[^>]*id="{field}"[^>]*>', self.html).group(0)
            self.assertIn(f'aria-label="{label}"', tag)
            self.assertIn(f'title="{label}"', tag)

    def test_reports_and_exports_use_the_product_name(self):
        blueprints = DASHBOARD.parents[1] / "blueprints"
        for name in ("reports.py", "export.py"):
            source = (blueprints / name).read_text(encoding="utf-8")
            self.assertNotIn("Live Server Monitor", source)
            self.assertIn("Mini-SIEM - ", source)

    def test_dashboard_styles_load_from_same_origin_static_asset(self):
        self.assertIn("dashboard.css", self.html)
        self.assertNotRegex(self.html, r"<style\b")
        self.assertTrue(self.css.strip())
        self.assertIn(":root", self.css)

    def test_dashboard_styles_use_classes_not_inline_attributes(self):
        self.assertIsNone(re.search(r"\sstyle\s*=", self.html, re.I))
        self.assertNotRegex(self.html, r"<style\b")
        classes = set(re.findall(r"\bsiem-inline-[a-f0-9]{8}\b", self.html))
        self.assertGreaterEqual(len(classes), 180)
        for class_name in classes:
            self.assertRegex(self.css, rf"\.{class_name}\s*\{{")
        self.assertIn(".siem-cpu-core-progress", self.css)
        self.assertIn(".disk-bar-fill.disk-usage-critical", self.css)
        script = self.html[self.html.rfind("<script"):self.html.rfind("</script>")]
        self.assertIsNone(re.search(r"\.style\.[A-Za-z_]", script))

    def test_dynamic_row_actions_use_delegation_not_inline_handlers(self):
        self.assertIsNone(
            re.search(r"on[a-z]+\s*=\s*['\"][^'\"]*\$\{", self.html, re.I)
        )
        for action in (
            "request-kill", "unblock-mac", "block-mac",
            "add-blacklist-suspicious", "clear-suspicious",
            "remove-blacklist", "remove-whitelist", "ph-details", "fa-details",
        ):
            self.assertIn(f'data-action="{action}"', self.html)

    def test_generic_set_helper_writes_text_only(self):
        self.assertRegex(
            self.html,
            r"function set\(id,value\)\{const e=document\.getElementById\(id\);if\(e\)e\.textContent=",
        )

    def test_mutating_fetches_attach_csrf_header(self):
        self.assertIn("window.fetch=async function", self.html)
        self.assertIn("headers.set('X-CSRF-Token',token)", self.html)
        self.assertIn("function logoutOperator()", self.html)
        self.assertIn("form.action='/auth/logout'", self.html)

    def test_read_only_notice_is_inside_main_content(self):
        # Outside main-content the fixed top bar covers this security notice.
        html = (Path(__file__).resolve().parents[1] / "app/templates/dashboard.html").read_text(encoding="utf-8")
        self.assertGreater(html.index('id="read-only-notice"'), html.index('class="main-content"'))

    def test_every_external_dashboard_asset_has_sri(self):
        tags = re.findall(r"<(?:script|link)\b[^>]*>", self.html, re.I)
        external = [
            tag for tag in tags
            if re.search(r"(?:src|href)=['\"]https://", tag, re.I)
        ]
        self.assertGreaterEqual(len(external), 4)
        for tag in external:
            self.assertRegex(tag, r"\bintegrity=['\"]sha384-[A-Za-z0-9+/=]+['\"]")
            self.assertRegex(tag, r"\bcrossorigin=['\"]anonymous['\"]")

    def test_exported_browser_csv_escapes_formula_cells(self):
        self.assertIn("function csvCell(value)", self.html)
        self.assertIn("text=\"'\"+text", self.html)
        self.assertIn(".map(csvCell).join(',')", self.html)

    def test_dashboard_has_no_inline_event_attributes(self):
        self.assertIsNone(re.search(r"\s+on[a-z]+\s*=", self.html, re.I))
        self.assertIn('<script nonce="{{ csp_nonce }}">', self.html)

    def test_all_declarative_dashboard_actions_have_dispatchers(self):
        actions = set(re.findall(r'data-action="([^"]+)"', self.html))
        changes = set(re.findall(r'data-change-action="([^"]+)"', self.html))
        inputs = set(re.findall(r'data-input-action="([^"]+)"', self.html))
        click_block = self.html.split("document.addEventListener('click'", 1)[1].split("document.addEventListener('change'", 1)[0]
        change_block = self.html.split("document.addEventListener('change'", 1)[1].split("document.addEventListener('input'", 1)[0]
        input_block = self.html.split("document.addEventListener('input'", 1)[1].split("// ==================== PROCESS HISTORY PAGE", 1)[0]
        click_cases = set(re.findall(r"case '([^']+)'", click_block))
        change_cases = set(re.findall(r"case '([^']+)'", change_block))
        input_cases = set(re.findall(r"case '([^']+)'", input_block))
        self.assertLessEqual(actions, click_cases)
        self.assertLessEqual(changes, change_cases)
        self.assertLessEqual(inputs, input_cases)

    def test_dynamic_innerhtml_interpolations_are_escaped_or_typed(self):
        templates = re.findall(
            r"\.innerHTML\s*=\s*[^;`]*?`([\s\S]*?)`",
            self.html,
            re.S,
        )
        self.assertGreaterEqual(len(templates), 7)
        # These IDs are interpolated into URL paths only after integer validation.
        self.assertIn("id=Number.isSafeInteger(Number(id))?Number(id):0;", self.html)
        self.assertNotIn("${id}", self.html)
        self.assertEqual(len(re.findall(r"\$\{Number\(id\)\}", self.html)), 6)
        safe_prefixes = (
            "escHtml(", "Number(", "safeOperation(", "fmtDuration(", "fmtBytes(",
            "i.running?", "i.last_update?", "i.is_up?", "Number(i.speed_mb)>0?",
            "Object.prototype.hasOwnProperty.call(colors,e.level)?",
            "p.is_active?", "proc ? escHtml(", "(d.connections||[]).length",
            "connRows ||", "netRows ||",
        )
        # Aggregated row fragments are built only from escaped text or typed numeric values.
        self.assertIn("const connRows = (d.connections||[]).map(c=>", self.html)
        self.assertIn("escHtml(c.remote_ip)", self.html)
        self.assertIn("escHtml(c.protocol)", self.html)
        self.assertIn("escHtml(fmtTime(c.first_seen))", self.html)
        self.assertIn("escHtml(fmtTime(c.last_seen))", self.html)
        self.assertIn("const netRows = (d.related_network||[]).map(n=>", self.html)
        self.assertIn("escHtml(n.remote_ip)", self.html)
        self.assertIn("escHtml(n.protocol)", self.html)
        expressions = [
            expression.strip()
            for template in templates
            for expression in re.findall(r"\$\{([^{}]+)\}", template)
        ]
        self.assertTrue(expressions)
        for expression in expressions:
            self.assertTrue(
                expression.startswith(safe_prefixes),
                f"Unreviewed HTML interpolation: {expression}",
            )

    def test_alert_and_log_html_escape_untrusted_fields(self):
        self.assertIn("const severity=safeClassToken(a.severity)", self.html)
        self.assertIn("escHtml(a.title||a.type)", self.html)
        self.assertIn("escHtml(a.description||'')", self.html)
        self.assertIn("const level=safeClassToken(l.level)", self.html)
        self.assertIn("escHtml(l.message)", self.html)
        self.assertIn("Object.prototype.hasOwnProperty.call(colors,e.level)?e.level:'default'", self.html)

    def test_normalized_log_level_classes_have_matching_styles(self):
        # safeClassToken() lowercases the level before composing the CSS class.
        for level in ("info", "warning", "error"):
            self.assertRegex(self.css, rf"\.log-level-{level}\s*\{{")
        self.assertIn("const level=safeClassToken(l.level)", self.html)

    def test_html_escape_and_class_allowlist_helpers_exist(self):
        self.assertIn("function escHtml(s)", self.html)
        self.assertIn("function safeClassToken(value)", self.html)
        self.assertIn("function safeOperation(value)", self.html)
        self.assertNotIn("fonts.googleapis.com", self.html)
        self.assertIn('src="https://cdn.socket.io/4.8.4/socket.io.min.js"', self.html)
        self.assertIn('integrity="sha384-fBrXvbDtHoeKWJ/hcA6M+YGueiDW+h45I7V6F2kD1S8bOkrF9rZYPLVkCR6BLR/1"', self.html)
        self.assertIn('integrity="sha384-yEPZ7jP9S0QKiUQ0m3jjsO4ProIW7wvR9gXkI7JOGa2XVsw53Yke2bsdkBbjmmiX"', self.html)
        self.assertIn("bootstrap-icons@1.13.2/font/bootstrap-icons.min.css", self.html)
        self.assertIn('integrity="sha384-nWN3KqaaVcbEsCjLSV+2jMjh62Iny/+mN3srM8TZeM8N6aj7eDl5wwYggjAJ4/sJ"', self.html)
        self.assertIn("chart.js@4.6.1/dist/chart.umd.min.js", self.html)
        self.assertIn('integrity="sha384-Emf5ZVIUiarAdhkgtqK+5/Z5qIvM6QoVrS+qAVtfyZVuD5lIHrac0me485+Antp0"', self.html)


if __name__ == "__main__":
    unittest.main()
