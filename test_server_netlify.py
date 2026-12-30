import os
import unittest
from email.message import Message
from unittest.mock import patch

import server


class NetlifyProxyOriginTests(unittest.TestCase):
    def setUp(self):
        self.handler = object.__new__(server.HarborlineHandler)
        self.handler.headers = Message()
        self.handler.headers["Host"] = "harborline-social-publishing.onrender.com"
        self.handler.headers["X-Forwarded-Proto"] = "https"

    def test_accepts_the_backend_origin(self):
        self.handler.headers["Origin"] = "https://harborline-social-publishing.onrender.com"

        with patch.dict(os.environ, {"PUBLIC_BASE_URL": ""}):
            self.handler.check_same_origin()

    def test_accepts_the_configured_netlify_origin(self):
        self.handler.headers["Origin"] = "https://celadon-croissant-850237.netlify.app"

        with patch.dict(os.environ, {
            "PUBLIC_BASE_URL": "https://celadon-croissant-850237.netlify.app/",
        }):
            self.handler.check_same_origin()

    def test_rejects_unconfigured_origins(self):
        self.handler.headers["Origin"] = "https://untrusted.example"

        with patch.dict(os.environ, {
            "PUBLIC_BASE_URL": "https://celadon-croissant-850237.netlify.app",
        }):
            with self.assertRaises(server.AppError) as error:
                self.handler.check_same_origin()

        self.assertEqual(error.exception.status, 403)
