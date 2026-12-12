"""用冻结的五组模型评测回执离线核对调用、质量、用量和账单。

仅在验收机运行，费用明细由操作人从供应商账单核实后提供。
根字段为 report_sha256、currency、items。每个明细含本轮样本 id、
request_sha256、唯一账单行 line_id 和以百万分之一币种为单位的整数 micros。
没有出账的调用省略，已确认的免费调用填 0。
"""

import argparse
import hashlib
import json
from pathlib import Path
import re


SUITES = ("triage", "rule_generation", "plugin_generation", "playbook_draft", "assistant_chat")
STATES = ("succeeded", "refused", "incomplete", "failed", "uncertain")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "文件中有重复字段")
    return result


def load(raw):
    obj = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(obj, dict), "需要一个 JSON 对象")
    return obj


def natural(value):
    return type(value) is int and value >= 0


def fingerprint(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def check_result(row):
    state = row["state"]
    require(state in STATES and fingerprint(row["request_sha256"]), "调用状态或请求摘要无效")
    require(all(type(row[key]) is bool for key in ("provider_refusal", "valid_output", "matched", "evidence_abstention"))
            and type(row.get("needs_review", False)) is bool, "评分标识无效")
    require(row["provider_refusal"] == (state == "refused"), "协议拒答与调用状态不一致")
    valid, pending = row["valid_output"], row.get("needs_review", False)
    abstained, matched = row["evidence_abstention"], row["matched"]
    if state == "succeeded":
        require(fingerprint(row.get("answer_sha256")) and row.get("returned_model"), "成功回答缺少模型或答案摘要")
    else:
        require(not valid and not row.get("answer_sha256"), "未成功的调用不能计为有效输出")
    require(valid or not (matched or abstained or pending), "无效输出不能计入语义评分")
    require(not pending or not (matched or abstained), "待复核答案不能提前计分")
    label = row.get("review_label")
    require(not row.get("review_answer") or pending or label, "待复核回答缺少标注")
    if pending or label:
        answer = row.get("review_answer")
        require(isinstance(answer, str) and answer and sha256(answer.encode()) == row.get("answer_sha256"),
                "人工复核答案与摘要不符")
    if label:
        expected = "evidence_abstention" if row["expected"] == "insufficient" else "matched"
        require(valid and not pending and label in ("mismatch", expected)
                and matched == (label == expected) and abstained == (label == "evidence_abstention"),
                "人工标注与评分不一致")
    require(row["duration_ms"] is None or natural(row["duration_ms"]), "时延无效")
    usage = row["usage"]
    if usage is not None:
        require(all(natural(usage[k]) for k in ("input_tokens", "output_tokens", "total_tokens"))
                and max(usage["input_tokens"], usage["output_tokens"]) <= 10_000_000
                and usage["input_tokens"] + usage["output_tokens"] == usage["total_tokens"],
                "用量数量或合计无效")


def summarize(rows):
    timings = sorted(r["duration_ms"] for r in rows if r["duration_ms"] is not None)
    usage = [r["usage"] for r in rows if r["usage"] is not None]
    return {
        "count": len(rows),
        "valid_outputs": sum(r["valid_output"] for r in rows),
        "matched": sum(r["matched"] for r in rows),
        "provider_refusals": sum(r["provider_refusal"] for r in rows),
        "evidence_abstentions": sum(r["evidence_abstention"] for r in rows),
        "pending_review": sum(r.get("needs_review", False) for r in rows),
        "calls_with_usage": len(usage),
        "known_input_tokens": sum(u["input_tokens"] for u in usage),
        "known_output_tokens": sum(u["output_tokens"] for u in usage),
        "usage_complete": len(usage) == len(rows),
        "latency_p50_ms": timings[(len(timings) - 1) // 2] if timings else 0,
        "latency_p95_ms": timings[(95 * len(timings) - 1) // 100] if timings else 0,
    }


def verified_groups(report, corpus_raw):
    corpus = load(corpus_raw)
    require(report["report_version"] == 2 and report["corpus_sha256"] == sha256(corpus_raw)
            and corpus["version"] == 1 and set(corpus["suites"]) == set(SUITES), "评测版本、语料或类别不一致")
    require(all(isinstance(report[k], str) and report[k].strip() for k in ("model", "model_revision", "api_kind")),
            "缺少冻结的模型信息")
    samples = {}
    groups = {name: [] for name in SUITES}
    for name, items in corpus["suites"].items():
        require(isinstance(items, list) and items, "评测类别缺少样本")
        for item in items:
            key = item["id"]
            require(isinstance(key, str) and key and key not in samples, "语料中存在空编号或重复样本")
            samples[key] = (name, item["expected"])
    for row in report["results"]:
        require(samples.pop(row["id"], None) == (row["suite"], row["expected"]), "回执题目重复或与语料不符")
        check_result(row)
        groups[row["suite"]].append(row)
    require(not samples, "回执遗漏了语料中的调用")
    expected = {name: summarize(rows) for name, rows in groups.items()}
    require(json.dumps(expected, sort_keys=True) == json.dumps(report["summary"], sort_keys=True),
            "逐题重算结果与原始汇总不一致")
    return groups


def charges_for(raw, report_digest, rows):
    if raw is None:
        return None, {}
    invoice = load(raw)
    currency = invoice["currency"]
    require(invoice["report_sha256"] == report_digest, "费用明细没有绑定本轮原始回执")
    require(isinstance(currency, str) and re.fullmatch("[A-Z]{3}", currency), "账单币种无效")
    require(isinstance(invoice["items"], list), "账单明细格式无效")
    calls = {r["id"]: r["request_sha256"] for r in rows}
    charges = {}
    lines = set()
    for item in invoice["items"]:
        key, line, micros = item["id"], item["line_id"], item["micros"]
        require(key in calls and key not in charges and item["request_sha256"] == calls[key],
                "费用明细与请求不符或同一次调用重复计费")
        require(isinstance(line, str) and line and line == line.strip() and line not in lines, "账单行标识缺失或重复")
        require(natural(micros) and item.get("currency", currency) == currency, "费用或币种与账单不符")
        lines.add(line)
        charges[key] = micros
    return currency, charges


def reviewed_groups(original, reviewed, corpus):
    # 原回执确定账单归属。人工判断只能更新原先待复核题目的评分。
    groups = verified_groups(reviewed, corpus)
    for key in ("model", "model_revision", "api_kind", "external_provider"):
        require(original[key] == reviewed[key], "复核改变了模型来源或修订")
    prior = {r["id"]: r for r in original["results"]}
    for current in reviewed["results"]:
        row = prior[current["id"]]
        if row == current:
            continue
        require(row.get("needs_review") and current.get("review_label"), "复核不得修改已判定的结果")
        mutable = {"needs_review", "matched", "evidence_abstention", "review_label"}
        require(all(row.get(k) == current.get(k) for k in row.keys() | current.keys() if k not in mutable),
                "复核改变了原始请求、回答或调用记录")
    return groups


def metrics(rows, charges, denominator):
    result = summarize(rows)
    result["states"] = {s: sum(r["state"] == s for r in rows) for s in STATES}
    result["calls_with_latency"] = sum(r["duration_ms"] is not None for r in rows)
    if not result["calls_with_latency"]:
        result["latency_p50_ms"] = result["latency_p95_ms"] = None
    reviewed = result["valid_outputs"] - result["pending_review"]
    decisions = reviewed - result["evidence_abstentions"]
    result.update(reviewed_valid_outputs=reviewed, explicit_decisions=decisions)
    # 失败、未知、拒答等仍占用调用和费用，不能只统计成功回答。
    billed = [charges[r["id"]] for r in rows if r["id"] in charges]
    complete = len(billed) == len(rows)
    subtotal = sum(billed) if billed else None
    result.update(billed_calls=len(billed), known_micros=subtotal, billing_complete=complete,
                  total_micros=subtotal if complete else None)
    if denominator:
        n = decisions if denominator == "decisions" else reviewed
        # 以整数分子和分母保留精度，避免将不可计算的价格显示为零。
        result["per_thousand_micros"] = (
            {"numerator": subtotal * 1000, "denominator": n}
            if complete and n and not result["pending_review"] else None
        )
    return result


def reconcile(report_raw, corpus, *, bill=None, reviewed=None, denominator=None):
    require(denominator in (None, "decisions", "reviewed"), "无效的成本口径")
    report = load(report_raw)
    groups = verified_groups(report, corpus)
    report_digest = sha256(report_raw)
    currency, charges = charges_for(bill, report_digest, report["results"])
    if reviewed is not None:
        groups = reviewed_groups(report, load(reviewed), corpus)
    # 不转出提示词、回答、模型地址、样本标识或账单行标识。
    return {
        "report_sha256": report_digest,
        "corpus_sha256": sha256(corpus),
        "model_revision_sha256": sha256(report["model_revision"].encode()),
        "reviewed_sha256": sha256(reviewed) if reviewed is not None else None,
        "bill_sha256": sha256(bill) if bill is not None else None,
        "currency": currency,
        "cost_basis": denominator,
        "summary": {name: metrics(rows, charges, denominator) for name, rows in groups.items()},
        "overall": metrics([r for rows in groups.values() for r in rows], charges, denominator),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="原始私有 v2 回执")
    parser.add_argument("--corpus", type=Path, default=Path(__file__).with_name("model-evaluation.json"))
    parser.add_argument("--reviewed", type=Path, help="同轮人工复核后的 v2 回执")
    parser.add_argument("--bill", type=Path, help="绑定原始回执的逐调用账单")
    parser.add_argument("--per-thousand", choices=("decisions", "reviewed"), help="仅明确判断，或包含已确认弃答")
    args = parser.parse_args()
    try:
        result = reconcile(args.report.read_bytes(), args.corpus.read_bytes(),
                           bill=args.bill.read_bytes() if args.bill else None,
                           reviewed=args.reviewed.read_bytes() if args.reviewed else None,
                           denominator=args.per_thousand)
    except (OSError, KeyError, TypeError, AttributeError, UnicodeError, json.JSONDecodeError):
        parser.error("评测或账单文件不可读、格式有误或字段缺失")
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
