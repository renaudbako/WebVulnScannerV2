"""Dynamic analysis — models and Selenium browser wrapper.

The browser wrapper isolates all Selenium calls so the rest of the dynamic
engine can work with a clean, testable interface.  If Selenium or a driver
is unavailable, every browser-dependent probe degrades gracefully to a
requests-only implementation.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Dynamic finding model
# ---------------------------------------------------------------------------

@dataclass
class DynamicFinding:
    """A vulnerability found through active probing / browser interaction."""
    probe:            str               # name of the probe that found it
    url:              str               # affected URL
    parameter:        str               # form field / URL param / header
    payload:          str               # injected payload
    evidence:         str               # what was observed in the response
    severity:         str               # CRITICAL | HIGH | MEDIUM | LOW | INFO
    cwe:              str
    name:             str
    message:          str
    fix:              str
    request_info:     str  = ""         # short description of the HTTP request
    screenshot_path:  Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "probe":      self.probe,
            "url":        self.url,
            "parameter":  self.parameter,
            "payload":    self.payload,
            "evidence":   self.evidence,
            "severity":   self.severity,
            "cwe":        self.cwe,
            "name":       self.name,
            "message":    self.message,
            "fix":        self.fix,
            "request_info": self.request_info,
        }


@dataclass
class PageInfo:
    """Information about a single page collected by the spider."""
    url:    str
    forms:  List[Dict[str, Any]] = field(default_factory=list)
    params: List[str]            = field(default_factory=list)  # URL query param names
    title:  str = ""
    status: int = 200


# ---------------------------------------------------------------------------
# Selenium browser wrapper
# ---------------------------------------------------------------------------

SELENIUM_AVAILABLE = False
try:
    from selenium import webdriver
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.common.exceptions import (
        WebDriverException, TimeoutException, NoAlertPresentException,
        NoSuchElementException,
    )
    SELENIUM_AVAILABLE = True
except ImportError:
    pass


class Browser:
    """Thin wrapper around a headless Selenium WebDriver."""

    def __init__(
        self,
        driver_name: str = "chrome",
        headless: bool = True,
        timeout: int = 10,
        screenshot_dir: Optional[Path] = None,
    ) -> None:
        if not SELENIUM_AVAILABLE:
            raise RuntimeError(
                "selenium is not installed. Run: pip install selenium"
            )
        self._timeout       = timeout
        self._screenshot_dir = screenshot_dir
        self._driver        = self._init_driver(driver_name, headless)

    # ── setup ─────────────────────────────────────────────────────────────────

    def _init_driver(self, name: str, headless: bool):
        name = name.lower()
        if name == "chrome":
            from selenium.webdriver.chrome.options import Options
            from selenium.webdriver.chrome.service import Service
            opts = Options()
            if headless:
                opts.add_argument("--headless=new")
            opts.add_argument("--no-sandbox")
            opts.add_argument("--disable-dev-shm-usage")
            opts.add_argument("--disable-gpu")
            opts.add_argument("--window-size=1280,800")
            # Capture browser console logs
            opts.set_capability("goog:loggingPrefs", {"browser": "ALL"})
            try:
                return webdriver.Chrome(options=opts)
            except WebDriverException as exc:
                raise RuntimeError(
                    f"ChromeDriver not found or not running: {exc}\n"
                    "Install chromedriver: https://chromedriver.chromium.org/downloads"
                ) from exc

        elif name == "firefox":
            from selenium.webdriver.firefox.options import Options
            opts = Options()
            if headless:
                opts.add_argument("--headless")
            try:
                return webdriver.Firefox(options=opts)
            except WebDriverException as exc:
                raise RuntimeError(
                    f"GeckoDriver not found: {exc}\n"
                    "Install geckodriver: https://github.com/mozilla/geckodriver/releases"
                ) from exc
        else:
            raise ValueError(f"Unsupported browser driver: {name!r} (use 'chrome' or 'firefox')")

    # ── navigation ────────────────────────────────────────────────────────────

    def get(self, url: str) -> bool:
        """Navigate to *url*.  Returns True on success."""
        try:
            self._driver.get(url)
            return True
        except WebDriverException as exc:
            logger.warning("Browser.get(%s) failed: %s", url, exc)
            return False

    def page_source(self) -> str:
        return self._driver.page_source or ""

    def current_url(self) -> str:
        return self._driver.current_url

    def title(self) -> str:
        return self._driver.title

    def execute_js(self, script: str, *args: Any) -> Any:
        try:
            return self._driver.execute_script(script, *args)
        except WebDriverException:
            return None

    # ── alert handling ────────────────────────────────────────────────────────

    def check_alert(self, dismiss: bool = True) -> Optional[str]:
        """Return alert text if a JS alert is present, otherwise None."""
        try:
            alert = self._driver.switch_to.alert
            text = alert.text
            if dismiss:
                alert.dismiss()
            return text
        except Exception:
            return None

    def check_js_variable(self, var: str) -> Any:
        """Return the value of a global JS variable, or None."""
        return self.execute_js(f"return window.{var};")

    # ── form interaction ──────────────────────────────────────────────────────

    def find_forms(self) -> List[Dict[str, Any]]:
        """Return metadata about all forms on the current page."""
        try:
            forms_data = []
            forms = self._driver.find_elements(By.TAG_NAME, "form")
            for form in forms:
                try:
                    action = form.get_attribute("action") or self.current_url()
                    method = (form.get_attribute("method") or "get").upper()
                    inputs = []
                    for inp in form.find_elements(By.CSS_SELECTOR, "input, textarea, select"):
                        inp_type = inp.get_attribute("type") or "text"
                        inp_name = inp.get_attribute("name") or ""
                        if inp_name and inp_type not in ("submit", "button", "image", "reset"):
                            inputs.append({
                                "name":  inp_name,
                                "type":  inp_type,
                                "value": inp.get_attribute("value") or "",
                            })
                    forms_data.append({
                        "action": action,
                        "method": method,
                        "inputs": inputs,
                        "element": form,
                    })
                except Exception:
                    continue
            return forms_data
        except WebDriverException:
            return []

    def fill_and_submit(
        self,
        form: Dict[str, Any],
        field_name: str,
        payload: str,
    ) -> bool:
        """Fill *field_name* with *payload* and submit the form."""
        try:
            form_el = form["element"]
            inputs  = form_el.find_elements(By.CSS_SELECTOR, "input, textarea")
            for inp in inputs:
                name = inp.get_attribute("name") or ""
                if name == field_name:
                    inp.clear()
                    inp.send_keys(payload)
                elif inp.get_attribute("type") not in ("submit", "button", "hidden"):
                    # Fill other fields with benign defaults so form submits
                    inp.send_keys("test")
            form_el.submit()
            time.sleep(1)   # give page time to respond
            return True
        except Exception as exc:
            logger.debug("fill_and_submit failed: %s", exc)
            return False

    # ── cookies / local storage ───────────────────────────────────────────────

    def get_cookies(self) -> List[Dict[str, Any]]:
        try:
            return self._driver.get_cookies()
        except WebDriverException:
            return []

    # ── screenshot ────────────────────────────────────────────────────────────

    def screenshot(self, name: str) -> Optional[str]:
        if not self._screenshot_dir:
            return None
        self._screenshot_dir.mkdir(parents=True, exist_ok=True)
        path = self._screenshot_dir / f"{name}.png"
        try:
            self._driver.save_screenshot(str(path))
            return str(path)
        except WebDriverException:
            return None

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def close(self) -> None:
        try:
            self._driver.quit()
        except Exception:
            pass

    def __enter__(self) -> "Browser":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
