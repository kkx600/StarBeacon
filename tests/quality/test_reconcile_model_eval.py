"""核对评测费用、部分回执与人工复核的边界。这里的账单和答案均为夹具。"""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1] / "acceptance"
sys.path.insert(0, str(HERE))
import reconcile_model_eval as audit


def encoded(data):
    return json.dumps(data, ensure_ascii=False).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ModelReconciliationTests(unittest.TestCase):
    def setUp(self):
        suites = {}
        results = []
        summary = {}
        for i, name in enumerate(audit.SUITES):
            key = f"sample-{i}"
            expected = "insufficient" if name == "assistant_chat" else "valid"
            suites[name] = [{"id": key, "text": "私有输入", "expected": expected}]
            state = ("succeeded", "refused", "uncertain", "succeeded", "succeeded")[i]
            succeeded = state == "succeeded"
            pending = name == "assistant_chat"
            usage = {"input_tokens": 7, "output_tokens": 3, "total_tokens": 10} if succeeded else None
            row = dict(id=key, suite=name, state=state, duration_ms=i * 10, expected=expected,
                       valid_output=succeeded, provider_refusal=state == "refused", usage=usage,
                       request_sha256=digest(key.encode()), evidence_abstention=False, matched=i == 0)
            if succeeded:
                row.update(returned_model="私有部署名称", answer_sha256=digest("私有回答".encode()))
            if pending:
                row.update(needs_review=True, review_answer="私有回答")
            results.append(row)
            summary[name] = dict(count=1, valid_outputs=int(succeeded), matched=int(i == 0),
                                 provider_refusals=int(state == "refused"), evidence_abstentions=0,
                                 pending_review=int(pending), calls_with_usage=int(succeeded),
                                 known_input_tokens=7 if usage else 0, known_output_tokens=3 if usage else 0,
                                 usage_complete=succeeded, latency_p50_ms=i * 10, latency_p95_ms=i * 10)
        self.corpus = encoded(dict(version=1, suites=suites))
        self.report = dict(report_version=2, model="私有模型", api_kind="openai_chat", external_provider=False,
                           model_revision="私有修订", corpus_sha256=digest(self.corpus), results=results, summary=summary)
        self.raw = encoded(self.report)
        self.bill = dict(report_sha256=digest(self.raw), currency="CNY",
                         items=[dict(id=r["id"], request_sha256=r["request_sha256"], line_id=f"私有账单行-{i}",
                                     micros=amount) for i, (r, amount) in enumerate(zip(results, [0, 3, 7, 9, 6]))])

    def reviewed(self):
        result = deepcopy(self.report)
        row = result["results"][-1]
        row.pop("needs_review")
        row.update(review_label="evidence_abstention", matched=True, evidence_abstention=True)
        result["summary"]["assistant_chat"].update(pending_review=0, matched=1, evidence_abstentions=1)
        return result

    def test_missing_charges_and_unanswered_calls_stay_in_denominator(self):
        result = audit.reconcile(self.raw, self.corpus)
        total = result["overall"]
        self.assertEqual((total["count"], total["valid_outputs"], total["matched"]), (5, 3, 1))
        self.assertEqual((total["provider_refusals"], total["states"]["uncertain"], total["pending_review"]), (1, 1, 1))
        self.assertEqual((total["calls_with_usage"], total["known_input_tokens"], total["known_output_tokens"]), (3, 21, 9))
        self.assertEqual((total["latency_p50_ms"], total["latency_p95_ms"]), (20, 40))
        self.assertIsNone(total["total_micros"])
        self.assertIsNone(total["known_micros"])
        self.assertNotIn("per_thousand_micros", total)

    def test_zero_charge_and_missing_charge_are_different(self):
        self.bill["items"].pop()
        result = audit.reconcile(self.raw, self.corpus, bill=encoded(self.bill), denominator="decisions")
        self.assertEqual(result["summary"]["triage"]["total_micros"], 0)
        self.assertIsNone(result["summary"]["assistant_chat"]["total_micros"])
        self.assertEqual(result["overall"]["known_micros"], 19)
        self.assertFalse(result["overall"]["billing_complete"])
        self.assertIsNone(result["overall"]["per_thousand_micros"])
        self.assertIsNone(result["overall"]["total_micros"])

    def test_review_changes_quality_without_losing_charges_or_publishing_answers(self):
        for basis, denominator in (("decisions", 2), ("reviewed", 3)):
            with self.subTest(basis=basis):
                result = audit.reconcile(self.raw, self.corpus, bill=encoded(self.bill),
                                         reviewed=encoded(self.reviewed()), denominator=basis)
                total = result["overall"]
                self.assertEqual(total["total_micros"], 25)
                self.assertEqual((total["evidence_abstentions"], total["matched"], total["pending_review"]), (1, 2, 0))
                self.assertEqual(total["per_thousand_micros"], {"numerator": 25000, "denominator": denominator})
                self.assertIsNone(result["summary"]["rule_generation"]["per_thousand_micros"])
                self.assertNotIn("私有", encoded(result).decode())
                self.assertNotIn("sample-", encoded(result).decode())
        pending = audit.reconcile(self.raw, self.corpus, bill=encoded(self.bill), denominator="decisions")
        self.assertIsNone(pending["overall"]["per_thousand_micros"])

    def test_cross_run_mispriced_and_duplicate_lines_are_rejected(self):
        for change in ({"id": "missing"}, {"micros": True}, {"micros": -1}, {"micros": 1.2}, {"currency": "USD"},
                       {"request_sha256": "0" * 64}, {"line_id": "私有账单行-1"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                bill = deepcopy(self.bill)
                bill["items"][0].update(change)
                audit.reconcile(self.raw, self.corpus, bill=encoded(bill))
        self.bill["items"].append({**self.bill["items"][0], "line_id": "extra"})
        with self.assertRaisesRegex(ValueError, "重复计费"):
            audit.reconcile(self.raw, self.corpus, bill=encoded(self.bill))
        with self.assertRaisesRegex(ValueError, "本轮"):
            audit.reconcile(self.raw + b"\n", self.corpus, bill=encoded(self.bill))

    def test_abstention_is_separate_from_provider_refusal_and_manual_review(self):
        # 自动评分器能够直接确认研判弃答。没有明确结论时不能给出单价。
        self.report["results"][0]["evidence_abstention"] = True
        self.report["summary"]["triage"]["evidence_abstentions"] = 1
        raw = encoded(self.report)
        self.bill["report_sha256"] = digest(raw)
        result = audit.reconcile(raw, self.corpus, bill=encoded(self.bill), denominator="decisions")
        group = result["summary"]["triage"]
        self.assertEqual((group["matched"], group["evidence_abstentions"], group["explicit_decisions"]), (1, 1, 0))
        self.assertIsNone(group["per_thousand_micros"])
        self.assertEqual((result["overall"]["provider_refusals"], result["overall"]["pending_review"]), (1, 1))

    def test_review_cannot_replace_other_results_or_change_measurements(self):
        for edit in ("model_revision", "request_sha256", "review_answer", "review_label", "old_score", "usage"):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                reviewed = self.reviewed()
                if edit == "model_revision":
                    reviewed[edit] = "另一修订"
                elif edit == "old_score":
                    reviewed["results"][0]["matched"] = False
                    reviewed["summary"]["triage"]["matched"] = 0
                elif edit == "usage":
                    reviewed["results"][-1]["usage"].update(input_tokens=2, total_tokens=5)
                    reviewed["summary"]["assistant_chat"]["known_input_tokens"] = 2
                else:
                    reviewed["results"][-1][edit] = "a" * 64
                audit.reconcile(self.raw, self.corpus, reviewed=encoded(reviewed))

    def test_recompute_rejects_missing_duplicate_and_inconsistent_receipts(self):
        for change in ({"id": "sample-1"}, {"expected": "other"}, {"state": "failed"}, {"provider_refusal": True},
                       {"duration_ms": -1}, {"needs_review": True}, {"valid_output": False},
                       {"usage": dict(input_tokens=1, output_tokens=2, total_tokens=4)}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                report = deepcopy(self.report)
                report["results"][0].update(change)
                audit.reconcile(encoded(report), self.corpus)
        with self.assertRaisesRegex(ValueError, "语料"):
            audit.reconcile(self.raw, self.corpus + b"\n")
        self.report["summary"]["triage"]["matched"] = 0
        with self.assertRaisesRegex(ValueError, "重算"):
            audit.reconcile(encoded(self.report), self.corpus)
        self.report["results"].pop()
        with self.assertRaisesRegex(ValueError, "遗漏"):
            audit.reconcile(encoded(self.report), self.corpus)

    def test_no_label_no_completed_review(self):
        reviewed = self.reviewed()
        reviewed["results"][-1].pop("review_label")
        with self.assertRaisesRegex(ValueError, "缺少标注"):
            audit.reconcile(encoded(reviewed), self.corpus)

    def test_command_redacts_private_values_and_reports_missing_latency(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report, corpus = root / "report", root / "corpus"
            corpus.write_bytes(self.corpus)
            self.report["results"][0]["duration_ms"] = None
            report.write_bytes(encoded(self.report))
            cmd = [sys.executable, "-B", str(HERE / "reconcile_model_eval.py"), str(report), "--corpus", str(corpus)]
            result = subprocess.run(cmd, capture_output=True, check=True)
            group = json.loads(result.stdout)["summary"]["triage"]
            self.assertEqual(group["calls_with_latency"], 0)
            self.assertIsNone(group["latency_p50_ms"])
            report.write_bytes(b'{"id":1,"id":2}')
            bad = subprocess.run(cmd, capture_output=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, b"")
            self.assertIn("重复字段", bad.stderr.decode())
