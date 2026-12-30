"""Local media and form properties. No remote services or real accounts."""

import base64
import io
import wave
from datetime import datetime, timezone
from html.parser import HTMLParser
from unittest.mock import patch

from django import forms
from django.contrib.auth.models import AnonymousUser
from django.template.loader import render_to_string
from django.test import RequestFactory, SimpleTestCase
from PIL import Image

from users import challenge_media
from users.login_protection.policy import Issued


def _decode(value, media_type):
    prefix, data = value.split(",", 1)
    if prefix != f"data:{media_type};base64":
        raise ValueError("Unexpected data URL")
    return io.BytesIO(base64.b64decode(data, validate=True))


class MediaTests(SimpleTestCase):
    def test_six_digit_and_picture_variants_are_local_and_bounded(self):
        for mode, answer in [("image", "001234"), ("objects", "012345"), ("objects", "456789")]:
            with self.subTest(mode=mode, answer=answer), patch(
                "socket.getaddrinfo", side_effect=AssertionError("unexpected network lookup")
            ):
                media = challenge_media.render_challenge(answer, mode)
                self.assertEqual(media["mode"], mode)
                self.assertEqual(len(media["choices"]), 10 if mode == "objects" else 0)
                self.assertLess(len(media["image"]) + len(media["audio"]), 300000)
                with Image.open(_decode(media["image"], "image/png")) as picture:
                    self.assertEqual(picture.size, (660, 144))
                    self.assertFalse(picture.info)
                    picture.verify()
                with wave.open(_decode(media["audio"], "audio/wav")) as speech:
                    self.assertEqual(speech.getnchannels(), 1)
                    self.assertEqual(speech.getframerate(), 16000)
                    self.assertEqual(speech.getsampwidth(), 2)
                    self.assertEqual(speech.getnframes(), 6 * 12200)
                    for _ in range(6):
                        self.assertTrue(any(speech.readframes(12200)))

    def test_audio_and_image_describe_the_same_sequence_including_zero(self):
        for mode, words in [
            ("image", ["zero", "one", "two", "three", "four", "five"]),
            ("objects", ["apple", "bell", "boat", "car", "clock", "fish"]),
        ]:
            with patch.object(challenge_media, "_speak", return_value=b"wav") as speak, patch.object(
                challenge_media, "_picture", return_value=b"png"
            ) as picture:
                challenge_media.render_challenge("012345", mode)
                speak.assert_called_once_with(words)
                picture.assert_called_once_with(
                    words if mode == "objects" else "012345", mode == "objects"
                )

    def test_invalid_input_is_rejected_before_rendering(self):
        for value, mode in [
            ("01234", "image"), ("1234567", "objects"), ("1234a6", "image"),
            ("123456", "unknown"), ("１２３４５６", "image"),
        ]:
            with self.subTest(mode=mode, value=value), self.assertRaises(ValueError):
                challenge_media.render_challenge(value, mode)

    def test_readiness_loads_bundled_assets_and_rejects_bad_recording(self):
        challenge_media.check_resources()
        challenge_media._samples.cache_clear()
        with patch.object(challenge_media, "_digests", return_value={"zero.wav": "invalid"}):
            with self.assertRaises(ValueError):
                challenge_media.check_resources()
        challenge_media.check_resources()


class _SyntheticForm(forms.Form):
    login = forms.CharField()
    password = forms.CharField(widget=forms.PasswordInput)


class _Fields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields = {"credentials": set(), "nw-check-request": set()}
        self.current = None
        self.submit_disabled = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.current = attrs.get("id", "credentials")
        if tag == "button" and attrs.get("id") == "submit-id-submit":
            self.submit_disabled = "disabled" in attrs
        if tag in {"input", "select", "button"} and attrs.get("name"):
            form = attrs.get("form", self.current)
            self.fields["credentials" if form == "reauthForm" else form].add(attrs["name"])

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


class ChallengeTemplateTests(SimpleTestCase):
    def render(self, page, challenge=None, enabled=True):
        request = RequestFactory().get("/login/")
        request.user = AnonymousUser()
        return render_to_string(
            "account/" + page + ".html",
            {
                "form": _SyntheticForm(),
                "challenge_enabled": enabled,
                "challenge": challenge,
                "redirect_field_name": "next",
                "redirect_field_value": "/account/",
            },
            request=request,
        )

    def test_unissued_shell_preserves_probe_and_separate_no_script_action(self):
        for page in ("login", "reauthenticate"):
            html = self.render(page)
            self.assertIn('class="nw-login"', html)
            self.assertIn("Start security check", html)
            self.assertNotIn("challenge_handle", html)
            self.assertNotIn("data:audio/", html)
            fields = _Fields()
            fields.feed(html)
            self.assertIs(fields.submit_disabled, True)
            self.assertNotIn("reset_password", html)
            self.assertNotIn("nw-check-request", self.render(page, enabled=False))

    def test_only_challenge_fields_belong_to_refresh_form(self):
        for mode in ("image", "objects"):
            challenge = Issued(
                "form-handle", "form-id", challenge_media.render_challenge("042897", mode),
                datetime(2030, 5, 1, 12, 0, tzinfo=timezone.utc),
            )
            for page in ("login", "reauthenticate"):
                html = self.render(page, challenge)
                fields = _Fields()
                fields.feed(html)
                self.assertEqual(fields.fields["nw-check-request"], {
                    "csrfmiddlewaretoken", "security_action", "challenge_mode",
                    "challenge_form", "challenge_extended", "next",
                })
                required = {"csrfmiddlewaretoken", "password", "challenge_handle", "challenge_form"}
                if page == "login":
                    required.add("login")
                if mode == "objects":
                    required.update("challenge_object_" + str(i) for i in range(6))
                    self.assertNotIn("challenge_answer", fields.fields["credentials"])
                else:
                    required.add("challenge_answer")
                self.assertLessEqual(required, fields.fields["credentials"])
                self.assertNotIn("042897", html.split("data:image/")[0])
                self.assertNotIn('value="042897"', html)
                self.assertIn('role="status"', html)
                self.assertIn('<audio controls', html)
                self.assertIs(fields.submit_disabled, False)
