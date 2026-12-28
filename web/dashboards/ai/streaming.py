"""Read bounded OpenAI-compatible chat streams without exposing partial output."""
import json
from time import monotonic

from .contract import InvalidOutput, unique_object


class Failure(Exception):
    """Only application-authored messages may reach activity history."""


MAX_STREAM = 8 * 1024 * 1024
MAX_EVENT = 128 * 1024
MAX_TEXT = 16000
MAX_SECONDS = 220  # Below the worker heartbeat timeout and the stale job lease.


def events(response, tick):
    total = size = 0
    fields = []
    first = True
    while True:
        line = response.readline(MAX_EVENT + 1)
        if not line:
            raise Failure("Stream interrupted before completion. Check the gateway.")
        total += len(line)
        size += len(line)
        if total > MAX_STREAM or size > MAX_EVENT:
            raise Failure("AI stream exceeded the size limit.")
        tick()
        if first:
            line = line.removeprefix(b"\xef\xbb\xbf")
            first = False
        line = line.rstrip(b"\r\n")
        if not line:
            if fields:
                yield b"\n".join(fields)
            fields = []
            size = 0
            continue
        field, _, value = line.partition(b":")
        value = value.removeprefix(b" ")
        if field == b"data":
            fields.append(value)
        elif field == b"event" and value.strip() == b"error":
            raise Failure("AI service reported a stream error.")
        # Comments, heartbeat lines, event IDs and retry hints are not content.


def read_chat(response, expected, token, progress, guard):
    """Accept a single assistant choice. Discard reasoning, usage and metadata."""
    last_check = monotonic()

    def tick():
        nonlocal last_check
        current = monotonic()
        if current - last_check >= 25:
            guard()
            progress(3, "Receiving AI stream")
            last_check = current

    pieces = []
    length = 0
    usage = None
    identified = stopped = False
    progress(3, "Receiving AI stream")
    for raw in events(response, tick):
        if raw.strip() == b"[DONE]":
            break
        try:
            event = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        except (RecursionError, ValueError, InvalidOutput):
            raise Failure("Invalid AI stream event.") from None
        if not isinstance(event, dict) or "error" in event:
            raise Failure("AI service reported a stream error.")
        if "model" in event:
            if event["model"] != expected:
                raise Failure("Response model does not match the configured ID.")
            identified = True
        usage = event.get("usage") or usage
        choices = event.get("choices")
        if choices == [] and "usage" in event:
            continue
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise Failure("Unexpected stream choices.")
        choice = choices[0]
        delta = choice.get("delta")
        if (stopped or choice.get("index", 0) != 0 or not isinstance(delta, dict)
                or delta.get("role", "assistant") != "assistant"):
            raise Failure("Unexpected stream choice or role.")
        if delta.get("tool_calls") or delta.get("function_call") or delta.get("refusal"):
            raise Failure("Unexpected tool call or refusal.")
        if choice.get("finish_reason") not in (None, "stop"):
            raise Failure("Model stopped before producing a complete draft.")
        stopped = choice.get("finish_reason") == "stop"
        text = delta.get("content")
        if text is not None:
            if not isinstance(text, str):
                raise Failure("Invalid streamed assistant content.")
            length += len(text)
            if length > MAX_TEXT:
                raise Failure("Streamed content exceeded the length limit.")
            if text:
                pieces.append(text)
    if not identified or not pieces:
        raise Failure("No identified model or assistant text in the stream.")
    content = "".join(pieces)
    if token in content:
        raise Failure("Sensitive data in provider response.")
    guard()
    return {"model": expected, "usage": usage, "choices": [{"message": {"content": content}}]}
