"""防止需求遗漏、虚报验收和 API／页面清单偏移进入发布流程。"""
import copy
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import check_alignment as alignment


class AlignmentTests(unittest.TestCase):
    def setUp(self):
        self.registry = alignment.load(ROOT, "tests/acceptance/requirements.json")
        self.inventory = alignment.load(ROOT, "tests/acceptance/implementation.json")

    def test_missing_duplicate_and_invented_acceptance_rejected(self):
        for mutate in (lambda data: data["requirements"].pop(),
                       lambda data: data["requirements"].append(copy.deepcopy(data["requirements"][0])),
                       lambda data: data["requirements"][0].update(acceptance="passed"),
                       lambda data: data["requirements"][0].update(state="implemented", remaining=["夹具缺口"]),
                       lambda data: data["requirements"][0].update(capabilities=["invented"])):
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                inventory = copy.deepcopy(self.inventory)
                mutate(inventory)
                alignment.validate_inventory(ROOT, self.registry, inventory)

    def test_code_references_require_existing_contained_files(self):
        for value in ("internal/missing.go", "../external.go", "/etc/passwd", "internal//model/model.go"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inventory = copy.deepcopy(self.inventory)
                inventory["capabilities"][0]["code"] = [value]
                alignment.validate_inventory(ROOT, self.registry, inventory)

    def test_missing_and_invalid_release_scopes_are_rejected(self):
        item = self.inventory["requirements"][0]
        item.pop("release_scope")
        with self.assertRaisesRegex(ValueError, f"{item['id']} 的发布范围"):
            alignment.validate_inventory(ROOT, self.registry, self.inventory)
        for scope in (None, "v1.1+", ["v1.0"]):
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, f"{item['id']} 的发布范围"):
                item["release_scope"] = scope
                alignment.validate_inventory(ROOT, self.registry, self.inventory)

    def test_release_scope_matches_v1_decision(self):
        expected = {"SB-RSP-005", "SB-RSP-006", "SB-RSP-007", "SB-OPS-007"}
        matrix = (ROOT / "docs/功能覆盖与验收矩阵.md").read_text()
        for line in matrix.splitlines():
            if not line.startswith("| SB-"):
                continue
            requirement, _, _, _, phase, _ = (cell.strip() for cell in line.split("|")[1:-1])
            if phase.rsplit("／", 1)[-1] in {"P0", "P0–P1"}:
                expected.add(requirement)
        self.assertEqual(len(expected), 54)
        actual = {item["id"] for item in self.inventory["requirements"] if item["release_scope"] == "v1.0"}
        self.assertSetEqual(actual, expected)

    def test_report_renders_release_scope_and_counts_each_state(self):
        cases = (("v1.0", "partial"), ("later", "partial"), ("v1.0", "missing"), ("v1.0", "implemented"))
        registry = {"requirements": self.registry["requirements"][:len(cases)]}
        inventory = {
            **self.inventory,
            "capabilities": [],
            "requirements": [
                {
                    "id": requirement["id"],
                    "release_scope": scope,
                    "state": state,
                    "capabilities": [],
                    "implemented": [] if state == "missing" else ["夹具流程"],
                    "remaining": [] if state == "implemented" else ["夹具缺口"],
                }
                for requirement, (scope, state) in zip(registry["requirements"], cases)
            ],
        }
        endpoints = {"platform": [], "collector": []}
        document = alignment.render(ROOT, registry, inventory, endpoints, endpoints)
        self.assertIn("| 需求 ID／名称 | 范围 | 工程状态 |", document)
        for requirement, (scope, state) in zip(registry["requirements"], cases):
            self.assertIn(f"| {requirement['id']} {requirement['name']} | {scope} | {alignment.STATES[state]} |", document)
        self.assertIn("v1.0 有 **1 项部分实现、1 项待实现**", document)
        self.assertIn("| v1.0 | 3 | 1 | 1 | 1 |", document)
        self.assertIn("| later | 1 | 1 | 0 | 0 |", document)

    def test_undocumented_and_unregistered_api_operations_rejected(self):
        actual = alignment.load(ROOT, "api/openapi/platform.json")
        for mutate in (lambda doc: doc["paths"].pop("/api/v1/models/providers"),
                       lambda doc: doc["paths"].update({"/api/v1/not-implemented": {"post": {}}})):
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                changed = copy.deepcopy(actual)
                mutate(changed)
                alignment.validate_api(ROOT, "platform", changed)

    def test_dangling_and_external_schema_references_rejected(self):
        document = alignment.load(ROOT, "api/openapi/platform.json")
        for ref in ("#/components/schemas/NoSuchSchema", "https://example.invalid/schema"):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                changed = copy.deepcopy(document)
                changed["components"]["schemas"]["ModelConfig"]["properties"]["api_key"] = {"$ref": ref}
                alignment.validate_refs(changed)

    def test_model_page_cannot_be_omitted_from_acceptance(self):
        routes = alignment.load(ROOT, "tests/acceptance/routes.json")
        routes["platform"].remove("/ai/models")
        with self.assertRaises(ValueError):
            alignment.validate_routes(ROOT, routes, self.inventory)

    def test_nested_navigation_cannot_hide_system_routes(self):
        declared = alignment.platform_navigation_routes(ROOT)
        self.assertTrue({"/system", "/system/settings", "/system/settings/users", "/system/audit/logins", "/response/policies", "/ai/mcp"}.issubset(declared))
        routes = alignment.load(ROOT, "tests/acceptance/routes.json")
        routes["platform"].remove("/system/settings")
        with self.assertRaises(ValueError):
            alignment.validate_routes(ROOT, routes, self.inventory)

    def test_platform_root_and_settings_tabs_need_individual_visits(self):
        routes = alignment.load(ROOT, "tests/acceptance/routes.json")
        alignment.validate_routes(ROOT, routes, self.inventory)
        for entry in ("/", "/system/settings", "/system/settings?section=gateway-block",
                      "/system/settings?section=metering-domains"):
            with self.subTest(entry=entry), self.assertRaisesRegex(ValueError, "工程路由未完整列入验收"):
                changed = copy.deepcopy(routes)
                changed["platform"].remove(entry)
                alignment.validate_routes(ROOT, changed, self.inventory)
        routes["platform"].append("/system/settings?section=unknown")
        with self.assertRaisesRegex(ValueError, "未实现"):
            alignment.validate_routes(ROOT, routes, self.inventory)

    def test_invalid_navigation_contract_is_rejected(self):
        original = alignment.load(ROOT, "web/packages/shared/src/navigation.json")
        for mutate in (lambda data: data["screens"].append(copy.deepcopy(data["screens"][0])),
                       lambda data: data["screens"][0].update(path="https://external.invalid"),
                       lambda data: data["screens"][0].update(path="/assets/list"),
                       lambda data: data["screens"][0].update(workspace="missing"),
                       lambda data: data["workspaces"][0].update(group="missing")):
            with self.subTest(mutate=mutate):
                changed = copy.deepcopy(original)
                mutate(changed)
                with mock.patch.object(alignment, "load", return_value=changed), self.assertRaises(ValueError):
                    alignment.platform_navigation_routes(ROOT)


if __name__ == "__main__":
    unittest.main()
