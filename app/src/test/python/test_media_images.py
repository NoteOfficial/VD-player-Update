import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../main/python")))

import media_images


class MediaImagesTest(unittest.TestCase):
    def test_decode_json_url_double_pass(self):
        raw = r"https:\/\/scontent.xx.fbcdn.net\/v\/t1.jpg?oh=abc\\u0026oe=123&amp;sig=xyz\x26a\u003d1"
        decoded = media_images._decode_json_url(raw)
        self.assertEqual(
            decoded,
            "https://scontent.xx.fbcdn.net/v/t1.jpg?oh=abc&oe=123&sig=xyz&a=1",
        )

    def test_ssrf_blocks_local_and_private_hosts(self):
        for bad in (
            "http://127.0.0.1/secret",
            "http://localhost:8080/api",
            "http://192.168.1.5/video.mp4",
            "http://10.0.0.2/media",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
        ):
            ok, _ = media_images.validate_safe_url(bad)
            self.assertFalse(ok, f"Expected blocked URL: {bad}")

    def test_ssrf_allows_public_https(self):
        ok, _ = media_images.validate_safe_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ")
        self.assertTrue(ok)

    def test_youtube_id_extraction(self):
        self.assertEqual(media_images._extract_youtube_id("https://youtu.be/dQw4w9WgXcQ"), "dQw4w9WgXcQ")
        self.assertEqual(media_images._extract_youtube_id("https://youtube.com/shorts/abcdefghijk"), "abcdefghijk")
        self.assertIsNone(media_images._extract_youtube_id("https://example.com/watch?v=123"))

    def test_extract_meta_images_filters_svg_and_picks_highest_srcset(self):
        html = """
        <meta property="og:image" content="https://cdn.example.com/cover.jpg" />
        <img src="https://cdn.example.com/icon.svg" />
        <img srcset="https://cdn.example.com/sm.jpg 320w, https://cdn.example.com/lg.jpg 1280w" />
        """
        items = media_images._extract_meta_images(html, "https://example.com/post")
        urls = [i["url"] for i in items]
        self.assertIn("https://cdn.example.com/cover.jpg", urls)
        self.assertIn("https://cdn.example.com/lg.jpg", urls)
        self.assertNotIn("https://cdn.example.com/icon.svg", urls)

    def test_dedupe_best_res(self):
        items = [
            {"url": "https://cdn.example.com/photo.jpg?s=small", "width": 320, "height": 320},
            {"url": "https://cdn.example.com/photo.jpg?s=large", "width": 1080, "height": 1080},
        ]
        res = media_images._dedupe_best_res(items)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["width"], 1080)

    def test_infer_referer(self):
        self.assertEqual(media_images._infer_referer("https://video.fbcdn.net/x.mp4"), "https://www.facebook.com/")
        self.assertEqual(media_images._infer_referer("https://p16.tiktokcdn.com/x.jpg"), "https://www.tiktok.com/")


if __name__ == "__main__":
    unittest.main()
