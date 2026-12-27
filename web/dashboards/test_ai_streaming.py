from io import BytesIO
from unittest import TestCase
from unittest.mock import Mock, patch

from dashboards.ai import contract, streaming
from dashboards.test_ai import answer


def frame(text=None, *, model="router/reply", finish=None, **extra):
    delta = {"content": text, **extra}
    item = {"model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    return b"data: " + contract.dump(item).encode() + b"\r\n\r\n"


DONE = b"data: [DONE]\n\n"


class StreamTests(TestCase):
    def read(self, raw):
        return streaming.read_chat(BytesIO(raw), "router/reply", "test-token", Mock(), Mock())

    def test_fragmented_persian_and_usage(self):
        text = contract.dump(answer())
        raw = (b"\xef\xbb\xbf: ping\r\n\r\n" + frame(role="assistant", reasoning_content="discard")
               + b"".join(frame(t) for t in text) + frame(finish="stop")
               + b'data: {"choices":[],\ndata: "usage":{}}\n\n' + DONE)
        reply = self.read(raw)
        self.assertEqual(reply["model"], "router/reply")
        self.assertEqual(reply["choices"], [{"message": {"content": text}}])
        self.assertEqual(contract.validate(text, contract.SAMPLE), answer())

    def test_reject_incomplete_or_invalid_frames(self):
        for raw in (b"", DONE, frame("partial"), frame("ok", finish="stop"),
                    frame("x") + b"data: [DONE]", frame("x", finish="length") + DONE,
                    frame("x", finish="stop") + frame("again") + DONE,
                    frame("x") + b'data: {"error":"upstream"}\n\n' + DONE,
                    frame("x") + b'data: {"choices":[],"choices":[]}\n\n' + DONE,
                    b"event: error\ndata: rejected\n\n", b"data: \xff\n\n", b"data: invalid\n\n",
                    frame(1) + DONE, frame(role="user") + DONE, frame("text", refusal="reason") + DONE):
            with self.subTest(raw=raw[:60]), self.assertRaises(streaming.Failure):
                self.read(raw)

    def test_reject_changed_id_tools_and_split_secret(self):
        for second in (frame("bad", model="other"), frame(tool_calls=[{"id": 0}]),
                       frame(function_call={"name": "tool"}), frame("token")):
            with self.assertRaises(streaming.Failure) as err:
                self.read(frame("test-") + second + DONE)
            self.assertNotIn("test-token", str(err.exception))

    def test_limits_apply_to_content_frames_and_keepalives(self):
        for raw in (frame("x" * (streaming.MAX_TEXT + 1)), b":" * (streaming.MAX_EVENT + 1)):
            with self.assertRaisesRegex(streaming.Failure, "limit"):
                self.read(raw + DONE)
        with patch.object(streaming, "MAX_STREAM", 16), self.assertRaises(streaming.Failure):
            self.read(b":ping\n\n" * 10 + DONE)

    def test_permissions_rechecked_on_slow_stream(self):
        guard = Mock(side_effect=RuntimeError("Paused"))
        with patch.object(streaming, "monotonic", side_effect=[2, 31]), self.assertRaisesRegex(RuntimeError, "Paused"):
            streaming.read_chat(BytesIO(frame("data") + DONE), "router/reply", "fixture", Mock(), guard)
        guard.assert_called_once()
