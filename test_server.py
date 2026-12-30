import os
import unittest
from unittest.mock import patch

import server


class SocialPublishTests(unittest.TestCase):
    def setUp(self):
        self.handler = object.__new__(server.HarborlineHandler)

    @patch("server.request_json", return_value=({}, {"x-restli-id": "urn:li:share:test"}))
    def test_linkedin_publishes_as_connected_member(self, request):
        result = self.handler.publish(
            {"provider": "linkedin", "copy": "Fleet update"},
            {"linkedin": {
                "access_token": "test-token",
                "author": "urn:li:person:123",
            }},
        )

        self.assertEqual(result["postId"], "urn:li:share:test")
        payload = request.call_args.kwargs["body"]
        self.assertEqual(payload["author"], "urn:li:person:123")
        self.assertEqual(payload["commentary"], "Fleet update")
        self.assertEqual(payload["lifecycleState"], "PUBLISHED")

    @patch("server.meta_request", return_value=({"id": "page-post"}, {}))
    def test_facebook_publishes_to_selected_page(self, request):
        result = self.handler.publish(
            {"provider": "facebook", "copy": "Fleet update", "accountId": "page-1"},
            {"meta": {"pages": [{
                "id": "page-1",
                "access_token": "page-token",
            }]}},
        )

        self.assertEqual(result["postId"], "page-post")
        self.assertEqual(request.call_args.args[0], "page-1/feed")
        self.assertEqual(request.call_args.kwargs["body"]["message"], "Fleet update")

    @patch("server.meta_request", side_effect=[
        ({"id": "container-1"}, {}),
        ({"id": "instagram-post"}, {}),
    ])
    def test_instagram_creates_and_publishes_image_container(self, request):
        result = self.handler.publish(
            {
                "provider": "instagram",
                "copy": "Fleet update",
                "accountId": "page-1",
                "imageUrl": "https://example.org/fleet.jpg",
            },
            {"meta": {"pages": [{
                "id": "page-1",
                "access_token": "page-token",
                "instagram_id": "instagram-1",
            }]}},
        )

        self.assertEqual(result["postId"], "instagram-post")
        self.assertEqual(request.call_args_list[0].args[0], "instagram-1/media")
        self.assertEqual(request.call_args_list[1].args[0], "instagram-1/media_publish")

    @patch("server.request_json", return_value=({"messages": [{"id": "wamid.test"}]}, {}))
    def test_whatsapp_requires_opt_in_and_uses_approved_template(self, request):
        settings = {
            "WHATSAPP_ACCESS_TOKEN": "test-token",
            "WHATSAPP_PHONE_NUMBER_ID": "12345",
            "WHATSAPP_TEMPLATE_NAME": "approved_marketing",
            "WHATSAPP_TEMPLATE_LANGUAGE": "en_US",
            "META_GRAPH_VERSION": "v27.0",
        }
        session = {}
        payload = {
            "provider": "whatsapp",
            "copy": "Fleet update",
            "recipient": "+14155550123",
            "optIn": True,
        }
        with patch.dict(os.environ, settings):
            result = self.handler.publish(payload, session)
            request_body = request.call_args.kwargs["body"]
            self.assertEqual(result["postId"], "wamid.test")
            self.assertEqual(request_body["template"]["name"], "approved_marketing")
            self.assertEqual(request_body["template"]["components"][0]["parameters"][0]["text"], "Fleet update")

            request.reset_mock()
            payload["optIn"] = False
            with self.assertRaises(server.AppError) as error:
                self.handler.publish(payload, session)
            self.assertEqual(error.exception.status, 400)
            request.assert_not_called()

    def test_instagram_rejects_non_https_media_url(self):
        with self.assertRaises(server.AppError) as error:
            self.handler.publish(
                {
                    "provider": "instagram",
                    "copy": "Fleet update",
                    "accountId": "page-1",
                    "imageUrl": "http://example.org/fleet.jpg",
                },
                {"meta": {"pages": [{
                    "id": "page-1",
                    "access_token": "page-token",
                    "instagram_id": "instagram-1",
                }]}},
            )
        self.assertEqual(error.exception.status, 400)


if __name__ == "__main__":
    unittest.main()
