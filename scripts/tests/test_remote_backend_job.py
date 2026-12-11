"""回归同一个后端作业的断线、时间边界及回执归属。"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import remote_acceptance as acceptance
import remote_backend_job as jobs
import remote_validation as validation


class BackendJobTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        self.reports = self.root / "reports"
        self.reports.mkdir()
        self.state = dict(project="sbacc_" + "7" * 16, host="home_dev", workspace_sha256="a" * 64, commit="b" * 40)
        self.state["directory"] = acceptance.PERSISTENT_DIRECTORY + "/" + self.state["project"]
        self.ticket = jobs.make_ticket(self.state, "./source-" + "a" * 64, "sha256:" + "c" * 64)
        self.statefile = self.root / "state.json"
        jobs.atomic_json(self.statefile, self.state)

    def test_lost_start_response_rejoins_one_worker_and_waits_for_delivery(self):
        held = []
        def spawn(args, **options):
            self.assertTrue(options["start_new_session"])
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            held.append(os.dup(options["pass_fds"][0]))
        with patch.object(jobs, "verify_candidate"), patch.object(jobs.subprocess, "Popen", side_effect=spawn) as start:
            try:
                one = jobs.control(self.root, self.ticket, "follow")
                two = jobs.control(self.root, self.ticket, "follow")
                self.assertEqual(one, two)
                self.assertEqual(start.call_count, 1)
                with self.assertRaises(ValueError):
                    jobs.control(self.root, dict(self.ticket, job_id="f" * 32), "follow")
                with self.assertRaises(ValueError):
                    jobs.control(self.root, dict(self.ticket, image_id="sha256:" + "d" * 64), "follow")
                jobs.finish(self.root, one, "failed", "capture")
                self.assertEqual(jobs.control(self.root, self.ticket, "follow")["error"], "capture")
            finally:
                for fd in held:
                    os.close(fd)
            with self.assertRaises(ValueError):
                jobs.control(self.root, dict(self.ticket, job_id="f" * 32), "follow")
            jobs.control(self.root, self.ticket, "ack")
            self.assertTrue(jobs.read(self.root / "backend-job.json")["acknowledged"])
            self.assertEqual(start.call_count, 1)

    def test_real_exit_is_required_after_an_observation_interval(self):
        log = self.reports / "go-integration.jsonl"
        proc = Mock()
        proc.__enter__ = lambda _: proc
        proc.__exit__ = lambda *_: None
        outcomes = iter(("progress", "done"))
        def wait(timeout):
            self.assertEqual(timeout, 3000)
            if next(outcomes) == "progress":
                log.write_text("集成执行中")
                raise subprocess.TimeoutExpired("runner", timeout)
            return 0
        proc.wait.side_effect = wait
        with patch.object(jobs.subprocess, "Popen", return_value=proc):
            self.assertEqual(jobs.baseline_run(["runner"], 3000, self.reports).returncode, 0)
            proc.kill.assert_not_called()
            proc.wait.side_effect = subprocess.TimeoutExpired("runner", 3000)
            with self.assertRaises(subprocess.TimeoutExpired):
                jobs.baseline_run(["runner"], 3000, self.reports)
            proc.kill.assert_called_once()

    def test_reconnect_keeps_job_and_detects_a_changed_checkout(self):
        path = jobs.ticket_path(self.statefile)
        jobs.atomic_json(path, self.ticket)
        args = argparse.Namespace(host="home_dev", backend_build="cached", backend_state=self.statefile)
        git = subprocess.CompletedProcess([], 0, stdout=self.state["commit"])
        with patch.object(validation, "git", return_value=git), patch.object(acceptance, "snapshot_sources", return_value=({}, "d" * 64)), patch.object(validation, "command") as cmd:
            with self.assertRaisesRegex(ValueError, "工作区"):
                validation.backend_checks(args, self.root / "changed", {"steps": []})
            cmd.assert_not_called()
        with patch.object(validation, "git", return_value=git), patch.object(acceptance, "snapshot_sources", return_value=({}, self.state["workspace_sha256"])), patch.object(validation, "command", return_value=False) as cmd:
            result = {"steps": []}
            self.assertFalse(validation.backend_checks(args, self.root / "offline", result))
            self.assertEqual([x.args[2] for x in cmd.call_args_list], ["run"])
            self.assertEqual(result["pending_job"], self.ticket["job_id"])
        def complete(_out, _steps, name, _args):
            if name == "run":
                jobs.atomic_json(path, dict(self.ticket, status="passed"))
            return True
        with patch.object(validation, "git", return_value=git), patch.object(acceptance, "snapshot_sources", return_value=({}, self.state["workspace_sha256"])), patch.object(validation, "command", side_effect=complete) as cmd:
            self.assertTrue(validation.backend_checks(args, self.root / "reconnected", {"steps": []}))
            self.assertEqual([x.args[2] for x in cmd.call_args_list], ["run", "fetch"])

    def test_interrupted_client_records_the_pending_remote_job(self):
        args = argparse.Namespace(host="home_dev", backend_build="cached", backend_state=self.statefile)
        git = subprocess.CompletedProcess([], 0, stdout=self.state["commit"])
        report = {"groups": {"backend": {"steps": [], "status": "not_run"}}}
        jobs.atomic_json(jobs.ticket_path(self.statefile), self.ticket)
        def stop(output, steps, name, arguments):
            return validation.step(output, steps, name, Mock(side_effect=KeyboardInterrupt))
        with patch.object(validation, "git", return_value=git), patch.object(acceptance, "snapshot_sources", return_value=({}, self.state["workspace_sha256"])), patch.object(validation, "command", side_effect=stop):
            with self.assertRaises(KeyboardInterrupt):
                validation.run_selected_groups(args, self.root, report)
        group = report["groups"]["backend"]
        self.assertEqual(group["status"], "interrupted")
        self.assertEqual(group["pending_job"], self.ticket["job_id"])
        self.assertEqual([(row["name"], row["status"]) for row in group["steps"]], [("run", "interrupted")])

    def test_passed_job_requires_all_three_matching_artifacts(self):
        import hashlib
        ticket = dict(self.ticket, status="passed")
        receipt = dict(ticket, artifacts={})
        for phase, name in jobs.ARTIFACTS.items():
            f = self.reports / name
            f.parent.mkdir(exist_ok=True)
            data = json.dumps({**self.state, "status": "passed", "phase": phase}).encode()
            f.write_bytes(data)
            receipt["artifacts"][phase] = hashlib.sha256(data).hexdigest()
        jobs.atomic_json(self.reports / "backend-job.json", receipt)
        jobs.verify_bundle(self.reports, ticket)
        with self.assertRaises(ValueError):
            jobs.verify_bundle(self.reports, dict(ticket, job_id="e" * 32))
        (self.reports / "baseline.json").write_text(json.dumps(dict(self.state, status="passed", phase="旧作业")))
        with self.assertRaisesRegex(ValueError, "阶段结果"):
            jobs.verify_bundle(self.reports, ticket)
        del receipt["artifacts"]["baseline"]
        jobs.atomic_json(self.reports / "backend-job.json", receipt)
        with self.assertRaisesRegex(ValueError, "缺少"):
            jobs.verify_bundle(self.reports, ticket)

    def test_lost_worker_is_reported_and_cannot_reuse_success(self):
        jobs.atomic_json(self.root / "backend-job.json", dict(self.ticket, status="running", phase="capture", artifacts={}, completed=[]))
        record = jobs.control(self.root, self.ticket, "follow")
        self.assertEqual(record["status"], "failed")
        self.assertIn("退出", record["error"])
        with self.assertRaises(ValueError):
            jobs.verify_bundle(self.reports, dict(self.ticket, status="passed"))
        (self.reports / "backend.json").write_text(json.dumps(dict(self.state, status="passed")))
        jobs.verify_bundle(self.reports, dict(self.ticket, status="failed"))
        self.assertFalse((self.reports / "backend.json").exists())
