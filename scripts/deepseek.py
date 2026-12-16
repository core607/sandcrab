"""Fixed destinations and per-request limits for optional, trusted Actions jobs."""
import http.client
import json
import os
import sys

REPO = "core607/sandcrab"
MAX_REQUEST = 128 * 1024
MAX_OUTPUT = 4096
# Flash output costs four times uncached input. Reserve the next response
# and a conservative input estimate before sending another request.
TOKEN_BUDGET = 1_000_000


class Usage:
    def __init__(self):
        self.calls = self.prompt = self.completion = 0

    def check(self, body):
        if len(body) > MAX_REQUEST:
            raise ValueError("request too large")
        if self.prompt + len(body) + 4 * (self.completion + MAX_OUTPUT) > TOKEN_BUDGET:
            raise ValueError("token budget exhausted")

    def record(self, usage):
        prompt, completion = usage["prompt_tokens"], usage["completion_tokens"]
        require(type(prompt) is int and prompt > 0 and type(completion) is int and completion >= 0)
        self.calls += 1
        self.prompt += prompt
        self.completion += completion
        print(f"Model responses {self.calls}, cumulative input {self.prompt}, output {self.completion} tokens.",
              flush=True)


usage = Usage()


def require(condition):
    if not condition:
        raise ValueError("invalid evaluation input or result")


def paid_main(task):
    try:
        require(os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("GITHUB_REF") == "refs/heads/main")
        require(os.getenv("GITHUB_REPOSITORY") == REPO and os.getenv("PAID_OPT_IN") == "true")
        require(os.getenv("DEEPSEEK_API_KEY"))
        task()
    except Exception as exc:
        # Never echo HTTP payloads, model output, subprocess arguments or credentials.
        sys.exit(f"Optional report failed ({type(exc).__name__}). Check opt-in, inputs and service availability.")


def encode_request(messages, tools=None):
    query = {"model": "deepseek-flash", "thinking": {"type": "disabled"}, "max_tokens": MAX_OUTPUT,
             "messages": messages, "stream": False}
    if tools:
        query["tools"] = tools
    return json.dumps(query, ensure_ascii=False).encode()


def complete(messages, tools=None):
    body = encode_request(messages, tools)
    usage.check(body)
    conn = http.client.HTTPSConnection("api.deepseek.com", timeout=35)
    try:
        conn.request("POST", "/chat/completions", body, {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + os.environ["DEEPSEEK_API_KEY"],
        })
        response = conn.getresponse()
        require(response.status == 200)
        data = response.read(65537)
        require(len(data) <= 65536)
        payload = json.loads(data)
        usage.record(payload["usage"])
        choice, = payload["choices"]
        require(choice["finish_reason"] in ("tool_calls", "stop"))
        return choice["message"]
    finally:
        conn.close()
