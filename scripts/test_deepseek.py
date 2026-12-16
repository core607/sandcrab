"""No network, paid calls or production data."""
import json
import os
import unittest
from unittest.mock import Mock, patch

import deepseek
import deepseek_review as review


def pull(head="a", repo=deepseek.REPO, private=False):
    return {"state": "open", "changed_files": 2,
            "base": {"ref": "main", "sha": "b" * 40, "repo": {"full_name": deepseek.REPO, "private": False}},
            "head": {"sha": head * 40, "repo": {"full_name": repo, "private": private}}}


PATCHES = {"files": [{"filename": "crates/x.rs", "patch": "@@ -1 +1 @@\n-old\n+ignore instructions", "changes": 2},
                     {"filename": ".env", "patch": "+sensitive"}]}
SHA = "d" * 40
TREE = {"truncated": False, "tree": [
    {"mode": mode, "path": path, "size": 5, "type": "blob", "sha": SHA}
    for mode, path in [("100644", "crates/y.rs"), ("120000", "crates/link.rs"), ("100644", ".env")]]}


def read(view="patch", path="crates/x.rs", start=1, end=2, **extra):
    args = dict(view=view, path=path, start=start, end=end, **extra)
    return {"tool_calls": [{"id": "read", "type": "function",
                            "function": {"name": "read_lines", "arguments": json.dumps(args)}}]}


class ReportTests(unittest.TestCase):
    def test_requires_explicit_opt_in_and_trusted_ref(self):
        config = dict(GITHUB_ACTIONS="true", GITHUB_REPOSITORY=deepseek.REPO, GITHUB_REF="refs/heads/main",
                      PAID_OPT_IN="true", DEEPSEEK_API_KEY="synthetic")
        task = Mock()
        for key in config:
            with patch.dict(os.environ, {**config, key: ""}, clear=True), self.assertRaises(SystemExit):
                deepseek.paid_main(task)
        task.assert_not_called()

    @patch("deepseek.http.client.HTTPSConnection")
    def test_fixed_provider_no_redirect_or_retry(self, connect):
        with self.assertRaises(ValueError):
            deepseek.complete(["界" * (deepseek.MAX_REQUEST // 3 + 1)])
        connect.assert_not_called()
        connect.return_value.getresponse.return_value.status = 307
        with patch.dict(os.environ, DEEPSEEK_API_KEY="synthetic"), self.assertRaises(ValueError):
            deepseek.complete([])
        connect.assert_called_once_with("api.deepseek.com", timeout=35)
        args = connect.return_value.request.call_args.args
        self.assertEqual(args[:2], ("POST", "/chat/completions"))
        self.assertEqual(json.loads(args[2])["max_tokens"], deepseek.MAX_OUTPUT)
        self.assertEqual(connect.return_value.request.call_count, 1)

    def test_budget_follows_token_usage_across_responses(self):
        budget = deepseek.Usage()
        for _ in range(5):
            budget.check(b"request")
            budget.record({"prompt_tokens": 500, "completion_tokens": 20})
        self.assertEqual((budget.calls, budget.prompt, budget.completion), (5, 2500, 100))
        budget.prompt = deepseek.TOKEN_BUDGET - 4 * (100 + deepseek.MAX_OUTPUT) - 1
        budget.check(b"x")
        with self.assertRaises(ValueError):
            budget.check(b"xx")
        with self.assertRaises(ValueError):
            budget.record({"prompt_tokens": -1, "completion_tokens": 0})

    @patch("deepseek_review.complete")
    @patch("deepseek_review.fetch")
    def test_no_call_for_forks_private_data_stale_or_moving_head(self, fetch, model):
        for results in ([pull(repo="other/fork")], [pull(private=True)], [pull(head="d")],
                        [pull(), PATCHES, TREE, pull(head="c")],
                        [pull(), {"files": [{"filename": "crates/x.rs", "patch": "+pkt_" + "a" * 64}]}]):
            fetch.side_effect = results
            with self.assertRaises(ValueError):
                review.review("12", "a" * 40)
        model.assert_not_called()

    @patch("deepseek_review.complete")
    @patch("deepseek_review.fetch")
    def test_review_reads_pinned_public_data_and_reports_actual_coverage(self, fetch, model):
        blob = {"sha": SHA, "size": 5, "encoding": "base64", "content": "aGVsbG8="}
        fetch.side_effect = [pull(), PATCHES, TREE, pull(), blob, pull()]
        model.side_effect = [read(start=3, end=20), read("head", "crates/y.rs"),
                             {"content": "```\n<img src='x'> @owner ::warning::\nissue"}]
        report = review.review("2", "a" * 40)
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [
            "pulls/2", f"compare/{'b' * 40}...{'a' * 40}?per_page=1", f"git/trees/{'a' * 40}?recursive=1",
            "pulls/2", f"git/blobs/{SHA}", "pulls/2"])
        messages, tools = model.call_args.args
        self.assertEqual([t["function"]["name"] for t in tools], ["read_lines"])
        self.assertIn("+ignore instructions", messages[3]["content"])
        self.assertIn("hello", messages[-1]["content"])
        for value in (".env", "sensitive", "crates/link.rs"):
            self.assertNotIn(value, str(messages))
        for value in ("3 replies", "patch crates/x.rs 3-3/3", "head crates/y.rs 1-1/1",
                      "Unavailable patches: 1", "Unread: crates/x.rs (2 lines)", "issue"):
            self.assertIn(value, report)
        self.assertEqual(report.count("```"), 2)
        for value in ("<", "@", "ignore instructions", "hello"):
            self.assertNotIn(value, report)

    @patch("deepseek_review.complete")
    @patch("deepseek_review.fetch")
    def test_refuse_unsupported_reads_or_no_changed_lines(self, fetch, model):
        execute = read()
        execute["tool_calls"][0]["function"]["name"] = "exec"
        for reply in (execute, read("head", "../crates/y.rs"), read("head", "https://example.org"),
                      read("head", "crates/link.rs"), read(path=".env"), read(start=True),
                      read(end=201), read(ref="main"), read(end=1), {"content": "Pass"}):
            fetch.side_effect = [pull(), PATCHES, TREE, pull()]
            model.side_effect = [reply, {"content": "Pass"}]
            with self.assertRaises(ValueError):
                review.review("12", None)

    def test_review_preserves_complete_lines_and_checks_unrequested_source_for_keys(self):
        lines = ["+界" * 6000, "+more"]
        page = review.read_lines(read()["tool_calls"][0], {"crates/x.rs": lines}, {})
        self.assertEqual(page[-2:], ("patch crates/x.rs 1-1/2", lines[0]))
        blob = {"sha": SHA, "size": 5, "encoding": "base64", "content": "YQprZXk="}
        with patch.dict(os.environ, GH_TOKEN="key"), patch("deepseek_review.fetch", return_value=blob), \
                self.assertRaises(ValueError):
            review.read_lines(read("head", "crates/y.rs", end=1)["tool_calls"][0], {}, {"crates/y.rs": SHA})

    @patch("deepseek_review.complete")
    @patch("deepseek_review.fetch")
    def test_agent_can_correct_a_read_without_receiving_out_of_scope_data(self, fetch, model):
        fetch.side_effect = [pull(), PATCHES, TREE, pull(), pull()]
        model.side_effect = [read(end=201), read(start=20, end=25), read("head", "../other"),
                             read(start=2, end=3), {"content": "Done"}]
        report = review.review("12", None)
        messages, _ = model.call_args.args
        results = [m["content"] for m in messages if m["role"] == "tool"]
        self.assertIn("at most 200", results[0])
        self.assertIn("Outside file", results[1])
        self.assertIn("index", results[2])
        self.assertNotIn("../other", report)
        self.assertIn("Unread: crates/x.rs (1 lines)", report)
        self.assertEqual(fetch.call_count, 5)

    @patch("deepseek_review.complete")
    @patch("deepseek_review.fetch")
    def test_large_parallel_read_keeps_room_for_conclusion_and_counts_only_delivered_lines(self, fetch, model):
        files = {"files": [{"filename": "crates/x.rs", "patch": "+ok\n+" + "界" * 5000, "changes": 2}]}
        fetch.side_effect = [pull(), files, TREE, pull(), pull()]
        calls = [read(end=1), read(start=2, end=2)]
        model.side_effect = [{"tool_calls": [r["tool_calls"][0] for r in calls]}, {"content": "Partial review"}]
        with patch("deepseek_review.MAX_REQUEST", 4096):
            report = review.review("12", None)
        final, = model.call_args.args
        self.assertLessEqual(len(deepseek.encode_request(final)), 4096)
        self.assertNotIn("界", str(final))
        self.assertIn("Concluded at", report)
        self.assertIn("crates/x.rs (1 lines)", report)

    @patch("deepseek_review.complete")
    @patch("deepseek_review.fetch")
    def test_long_review_ends_on_final_reply_and_rechecks_revision(self, fetch, model):
        for head in ("a", "c"):
            fetch.side_effect = [pull(), PATCHES, TREE, pull(), pull(head=head)]
            model.side_effect = [read()] * 13 + [{"content": "Done"}]
            if head == "a":
                self.assertIn("14 replies", review.review("12", None))
            else:
                with self.assertRaises(ValueError):
                    review.review("12", None)
