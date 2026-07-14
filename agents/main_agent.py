import json
from typing import Any, Callable, Dict, List, Optional

from agents.db_agent import find_similar_official_from_benign_db, call_db_agent
from agents.ml_agent import call_ml_agent
from agents.web_agent import call_web_agent
from decision import make_phishing_message, make_safe_message, evidence_safe_db, evidence_phishing_db, evidence_ml
from utils import _push_log, extract_urls_from_text, get_model_name, get_openai_client, normalize_url



# ============================================================
# 메인 오케스트레이터 (Function Calling 기반)
# - 다중 URL: 입력에서 URL을 여러 개 추출해 순차 처리
# - LLM이 툴(에이전트)을 선택하여 호출
# - 판단 순서: 안전DB -> 위험DB -> ML
# - 피싱 판정 시: 안전DB 유사 공식 URL -> 없으면 web_search로 공식 URL 1개 시도
# - 반환: {"response": str, "risk_level": "low|medium|high", "logs": list}
#
# [로그 출력 지원]
# - UI에서 단계별 진행 상황을 보여주기 위해 logs를 누적
# - log_callback이 제공되면 logs가 갱신될 때마다 콜백 호출(실시간 패널 업데이트용)
# ============================================================


# Function Calling용 툴 정의
TOOLS = [
	{
		"type": "function",
		"function": {
			"name": "call_db_agent",
			"description": "URL의 도메인을 안전 DB와 위험 DB에서 조회",
			"parameters": {
				"type": "object",
				"properties": {
					"url": {"type": "string", "description": "검사할 URL"}
				},
				"required": ["url"]
			}
		}
	},
	{
		"type": "function",
		"function": {
			"name": "call_ml_agent",
			"description": "ML 모델로 피싱 확률 예측 (DB 미확인 시)",
			"parameters": {
				"type": "object",
				"properties": {
					"url": {"type": "string", "description": "검사할 URL"}
				},
				"required": ["url"]
			}
		}
	},
	{
		"type": "function",
		"function": {
			"name": "call_web_agent",
			"description": "피싱 URL의 공식 URL을 웹검색",
			"parameters": {
				"type": "object",
				"properties": {
					"url": {"type": "string", "description": "피싱 의심 URL"}
				},
				"required": ["url"]
			}
		}
	},
]


def _call_tool(name, args, logs, log_callback):
	url = args.get("url", "")
	
	if name == "call_db_agent":
		_push_log(logs, {"step": "DB 에이전트 호출", "url": url}, log_callback)
		res = call_db_agent(url)
		_push_log(logs, {"step": "DB 결과", "url": url, "result": res}, log_callback)
		return res
	
	if name == "call_ml_agent":
		_push_log(logs, {"step": "ML 에이전트 호출", "url": url}, log_callback)
		res = call_ml_agent(url)
		_push_log(logs, {"step": "ML 결과", "url": url, "result": res}, log_callback)
		return res
	
	if name == "call_web_agent":
		_push_log(logs, {"step": "Web 에이전트 호출", "url": url}, log_callback)
		official = call_web_agent(url, logs=logs, log_callback=log_callback)
		return {"official_url": official}
	
	return {"error": "unknown tool"}


def _make_response(url, db_res, ml_res, web_res):
	status = db_res.get("status", "unknown")
	
	if status == "safe_db":
		ev = evidence_safe_db(db_res.get("matched_domain", "-"))
		return {"risk_level": "low", "text": make_safe_message(ev, url)}
	
	if status == "phishing_db":
		ev = evidence_phishing_db(db_res.get("matched_domain", "-"))
		official = db_res.get("official_url") or web_res.get("official_url")
		sim = db_res.get("similarity")
		return {"risk_level": "high", "text": make_phishing_message(ev, url, official, sim)}
	
	prob = float(ml_res.get("phishing_probability", 0))
	thr = float(ml_res.get("threshold", 0.8))
	is_phish = ml_res.get("is_phishing", False)
	ev = evidence_ml(is_phish, prob, thr)
	
	if is_phish:
		official = web_res.get("official_url")
		if not official:
			cand = find_similar_official_from_benign_db(url)
			official = cand.get("official_url")
		return {"risk_level": "high", "text": make_phishing_message(ev, url, official)}
	
	return {"risk_level": "low", "text": make_safe_message(ev, url)}


def _classify_one(url, logs, log_callback, idx, total):
	norm = normalize_url(url)
	client = get_openai_client()
	model = get_model_name()

	_push_log(logs, {"step": "입력 URL", "message": f"[{idx}/{total}] {norm}"}, log_callback)

	db_res, ml_res, web_res = {}, {}, {}

	prompt = f"""피싱 URL 탐지를 수행합니다.
1. call_db_agent로 DB 조회
2. unknown이면 call_ml_agent로 ML 예측
3. 피싱이면 call_web_agent로 공식 URL 검색

분석 URL: {norm}
완료되면 "done"이라고 답하세요."""

	messages = [{"role": "user", "content": prompt}]

	for _ in range(5):
		resp = client.chat.completions.create(
			model=model,
			messages=messages,
			tools=TOOLS,
			tool_choice="auto"
		)
		
		msg = resp.choices[0].message
		messages.append(msg)
		
		if not msg.tool_calls:
			break
		
		for tc in msg.tool_calls:
			fn_name = tc.function.name
			fn_args = json.loads(tc.function.arguments)
			
			_push_log(logs, {"step": "에이전트 호출", "agent": fn_name, "args": fn_args}, log_callback)
			result = _call_tool(fn_name, fn_args, logs, log_callback)
			
			if fn_name == "call_db_agent":
				db_res = result
			elif fn_name == "call_ml_agent":
				ml_res = result
			elif fn_name == "call_web_agent":
				web_res = result
			
			messages.append({
				"role": "tool",
				"tool_call_id": tc.id,
				"content": json.dumps(result, ensure_ascii=False)
			})

	final = _make_response(norm, db_res, ml_res, web_res)
	
	log_msg = "피싱 URL로 판정되었습니다." if final["risk_level"] == "high" else "안전한 URL로 판정되었습니다."
	_push_log(logs, {"step": "판정", "url": norm, "risk_level": final["risk_level"], "message": log_msg}, log_callback)
	
	return {"label": 1 if final["risk_level"] == "high" else 0, **final}


def run_orchestrator(user_input, log_callback=None):
	logs = []

	_push_log(logs, {"step": "입력", "message": "입력을 수신했습니다."}, log_callback)

	urls = extract_urls_from_text(user_input, max_urls=10)
	_push_log(logs, {"step": "URL 추출", "message": f"추출된 URL 개수: {len(urls)}", "urls": urls}, log_callback)

	if not urls:
		_push_log(logs, {"step": "일반 질의", "message": "URL이 없어 일반 질의로 처리합니다."}, log_callback)
		client = get_openai_client()
		model = get_model_name()
		resp = client.responses.create(
			model=model,
			instructions="You are a helpful assistant. Answer in Korean unless the user asks otherwise.",
			input=user_input
		)
		_push_log(logs, {"step": "완료", "message": "일반 응답 완료", "risk_level": "medium"}, log_callback)
		return {"response": (resp.output_text or "").strip(), "risk_level": "medium", "logs": logs}

	results = []
	for i, u in enumerate(urls, 1):
		results.append(_classify_one(u, logs, log_callback, i, len(urls)))

	overall = "high" if any(r["risk_level"] == "high" for r in results) else "low"
	_push_log(logs, {"step": "종합", "message": f"종합 위험도: {overall}", "risk_level": overall}, log_callback)

	if len(results) == 1:
		blocks = [results[0]['text']]
	else:
		blocks = [f"**URL {i}**\n{r['text']}" for i, r in enumerate(results, 1)]

	_push_log(logs, {"step": "완료", "message": "전체 분석 완료", "risk_level": overall}, log_callback)
	return {"response": "\n\n---\n\n".join(blocks), "risk_level": overall, "logs": logs}