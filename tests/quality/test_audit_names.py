import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class AuditNameTests(unittest.TestCase):
    def test_every_recorded_action_has_a_chinese_name(self):
        source = (ROOT / "web/platform/src/features/operations/audits.ts").read_text(encoding="utf-8")
        names, groups = source.split("export const actionGroups", 1)
        exact = set(re.findall(r"^  '([a-z0-9_.=]+)': '", names, re.MULTILINE))
        prefixes = tuple(re.findall(r"^  \['([a-z0-9_.]+)', '", groups, re.MULTILINE))
        self.assertGreater(len(exact), 100)
        self.assertGreater(len(prefixes), 10)
        recorded = set()
        for path in (ROOT / "internal").rglob("*.go"):
            if path.name.endswith("_test.go"):
                continue
            for call in re.findall(r'insertOperationAudit(?:Reason)?\(ctx, tx, [^\n]*', path.read_text(encoding="utf-8")):
                # 操作标识是第四个参数；动态拼接时取字面前缀。
                match = re.search(r'\(ctx, tx, (?:model\.Principal\{[^}]*\}|[\w.]+), "([a-z0-9_.]+)"', call)
                if match:
                    recorded.add(match.group(1))
        self.assertGreater(len(recorded), 80)
        missing = sorted(action for action in recorded if action not in exact and not action.startswith(prefixes))
        self.assertEqual([], missing, "审计操作缺少中文名称，请在 audits.ts 登记")


if __name__ == "__main__":
    unittest.main()
