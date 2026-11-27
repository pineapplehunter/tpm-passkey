"""WebDriver supplies button clicks and transports JSON, not an authenticator."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from threading import Thread

from fido2.cose import ES256
from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialUserEntity
from selenium.webdriver import Firefox, FirefoxOptions
from selenium.webdriver.common.by import By
from selenium.webdriver.firefox.service import Service
from selenium.webdriver.support.ui import WebDriverWait


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(Path(sys.argv[1]).read_bytes())

    def log_message(self, *args):
        pass


with ThreadingHTTPServer(("127.0.0.1", 0), Page) as http:
    Thread(target=http.serve_forever, daemon=True).start()
    origin = f"http://localhost:{http.server_port}"
    rp = Fido2Server({"id": "localhost", "name": "Test RP"}, verify_origin=origin.__eq__)
    rp.timeout = 45000
    rp.allowed_algorithms = [p for p in rp.allowed_algorithms if p.alg == ES256.ALGORITHM]
    options = FirefoxOptions()
    options.binary_location = sys.argv[2]
    options.add_argument("-headless")
    options.set_preference("security.webauth.webauthn_enable_softtoken", False)
    options.set_preference("security.webauth.webauthn_enable_usbtoken", True)
    with Firefox(options=options, service=Service(sys.argv[3])) as browser:
        browser.get(origin)

        def ceremony(button, request):
            element = browser.find_element(By.ID, button)
            browser.execute_script(
                "arguments[0].dataset.options = JSON.stringify(arguments[1])",
                element, dict(request)["publicKey"],
            )
            element.click()
            result = WebDriverWait(browser, 50).until(
                lambda b: b.execute_script("return JSON.parse(arguments[0].dataset.result || 'null')", element)
            )
            assert "error" not in result, (button, result)
            return result["response"]

        request, registration = rp.register_begin(
            PublicKeyCredentialUserEntity(id=b"alice", name="alice", display_name="Alice"),
            resident_key_requirement="discouraged", user_verification="discouraged",
            authenticator_attachment="cross-platform",
        )
        registered = rp.register_complete(registration, ceremony("register", request))
        assert not registered.has_extension_data(), "ordinary registration requested no extensions"
        saved = registered.credential_data
        assert isinstance(saved.public_key, ES256)
        request, assertion = rp.authenticate_begin([saved], user_verification="discouraged")
        assert assertion["challenge"] != registration["challenge"]
        rp.authenticate_complete(assertion, [saved], ceremony("login", request))
        print(saved.credential_id.hex())
