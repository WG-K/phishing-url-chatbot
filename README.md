# 피싱 URL 판별 챗봇 (Function Calling 파이프라인)

구성:
- Streamlit UI → 메인 오케스트레이터(LLM, Function Calling) → 하위 에이전트(DB/ML/Web)
- DB: benign_domains.db(안전), phishing_domains.db(위험)
- ML: phishing_LightGBM.pkl

## 실행
```bash
streamlit run main.py
```

## 환경변수
`.env`를 만들고 `.env.example` 참고

- `BENIGN_DB_PATH` : 안전 도메인 DB (SQLite)
- `PHISHING_DB_PATH` : 위험 도메인 DB (SQLite)
- `MODEL_PATH` : 학습된 모델(.pkl)

## 변경점
- PCM.py에서 관리하던 공통 유틸들을 utils.py로 통일
- web검색을 별도의 agent로 구현

## 참고
- `data/benign_domains.db`는 용량 제한(GitHub 웹 업로드 25MB)으로 저장소에 포함하지 않았습니다. 로컬에서 직접 생성하거나 별도로 요청해 주세요.
