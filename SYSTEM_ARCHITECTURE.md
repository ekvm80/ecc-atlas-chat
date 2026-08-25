# ECC Atlas Chat 시스템 아키텍처 및 상세 구축 보고서

## 1. 개요 및 목적
ECC Atlas Chat은 `ECC Research Atlas` 볼트 내 축적된 약 1,011개의 핵심 연구 문서(개념, 논문 카드, 실험 데이터, 합성 보고서 등)를 기반으로 동작하는 **Source-Grounded(출처 기반) 질의응답 챗봇 시스템**입니다.

* **웹 접근 주소**: https://ekvm80.github.io/ecc-atlas-chat/
* **백엔드 프록시**: https://ecc-atlas-chat.bylee80.workers.dev
* **핵심 목표**:
  1. 외부 공개 호스팅(GitHub Pages)에서도 원본 지식 자산(Vault)을 보호하기 위한 **E2E 암호화 번들 배포**.
  2. 서버 유지비용이 거의 들지 않는 **서버리스(GitHub Pages + Cloudflare Workers 무료 티어) 하이브리드 아키텍처**.
  3. 모든 답변에 Atlas 내부 파일 경로를 인용(`[n]`)하여 환각(Hallucination) 방지.

---

## 2. 전체 시스템 구조 (Architecture)

```
[1. 로컬 빌드 환경]
  ECC_Research_Atlas/ (1,011개 MD 파일)
         │
         ▼ (tools/build_bundle.py 실행)
  - 750자 기준 청크 분할 (7,057개 청크 생성)
  - BM25 전문 검색 역색인 생성
  - 무작위 AES-256-GCM 대칭키로 번들 암호화 ──▶ bundle.enc (2.76MB)
  - PIN 검증용 PBKDF2 해시 생성 ──────────────▶ secrets/pin_verify.json

[2. Cloudflare Worker (백엔드)]
  - 환경변수 및 보안 시크릿 보관:
    * BUNDLE_KEY_B64: 실제 번들 복호화 대칭키
    * PIN_VERIFY: PIN 번호 검증용 PBKDF2 솔트/해시
    * TOKEN_SECRET: 12시간 유효 HMAC 토큰 발급용 키
    * GEMINI_API_KEY: Google Gemini 호출 키
  - 주요 API 엔드포인트:
    * POST /unlock: 4자리 PIN 검증 -> Rate Limit 체크 -> KEK로 래핑된 BUNDLE_KEY 및 JWT 토큰 반환
    * POST /expand: 한글/자연어 질의를 영어 검색 키워드로 확장
    * POST /ask: 검색된 컨텍스트 기반 LLM 답변 생성 (SSE 스트리밍)

[3. 브라우저 클라이언트 (GitHub Pages Frontend)]
  - 사용자가 4자리 PIN 입력
  - /unlock 호출로 래핑된 키 수신 후 브라우저 WebCrypto 메모리에서 BUNDLE_KEY 복호화
  - bundle.enc 다운로드 후 브라우저 메모리 상에서 복호화 (서버/디스크 저장 없음)
  - 질문 입력 시:
    ① /expand로 키워드 추출 + 브라우저 로컬 BM25 엔진으로 관련 상위 청크 검색
    ② 상위 청크들을 /ask로 전달 -> LLM 스트리밍 답변 및 출처 문서 링크 렌더링
```

---

## 3. 보안 및 암호화 모델

1. **오프라인 무차별 대입(Brute-force) 방어**:
   * 4자리 PIN 번호 자체는 단순하지만, `bundle.enc`를 복호화하는 실제 키(`BUNDLE_KEY`)는 256비트 무작위 암호화 키입니다.
   * `BUNDLE_KEY`는 Cloudflare Worker 시크릿에만 안전하게 격리 보관되며, GitHub 저장소에는 절대 올라가지 않습니다.
2. **속도 제한(Rate Limiting)**:
   * Worker 수준에서 IP당 1시간에 6회까지만 PIN 잠금 해제를 시도할 수 있도록 제한하여 온라인 자동 대입 공격을 차단합니다.
   * 일일 질문 횟수도 IP당 25회로 제어하여 API 오남용을 방지합니다.
3. **민감 정보 제외 원칙**:
   * 인물 정보(`01_people`), 원본 논문 PDF(`originals/`), 전문 추출 텍스트(`full_text/`, `extracted_text/`)는 빌드 대상에서 원천 제외되었습니다.

---

## 4. 고가용성 및 LLM 폴백(Fallback) 설계

* **기본 LLM**: Google `gemini-3.1-flash-lite` (안정적인 응답을 위해 `thinkingBudget: 0` 강제 적용)
* **이중화 폴백 (Workers AI)**:
  Cloudflare Worker가 실행되는 엣지 데이터센터 위치(예: HKG)에 따라 Gemini API의 지역 제한(Geo-block, 400)이나 무료 쿼터 초과(429)가 발생할 경우, Cloudflare 내부의 **Workers AI (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`)**로 1초 내에 자동 전환되어 중단 없는 답변을 제공합니다.

---

## 5. 관리자 유지보수 가이드

### A. 아틀라스 문서 수정 후 번들 재빌드 & 배포
Atlas 볼트에 새 문서가 추가되거나 내용이 수정된 경우:

```bash
cd ~/Documents/Research_Knowledge/ECC_Atlas_Chat
# 1. 가상환경 Python으로 빌드 실행
.venv/bin/python tools/build_bundle.py

# 2. 갱신된 번들과 메타데이터를 GitHub에 푸시
git add bundle.enc bundle_meta.json
git commit -m "chore: rebuild atlas knowledge bundle"
git push origin main
```

### B. 접근 PIN 번호 변경 방법
1. `~/Documents/Research_Knowledge/ECC_Atlas_Chat/secrets/pin.txt` 파일을 열어 원하는 4자리 숫자로 변경합니다.
2. 터미널에서 다음 파이썬 코드를 실행하여 Worker 시크릿을 갱신합니다:
```bash
cd ~/Documents/Research_Knowledge/ECC_Atlas_Chat
python3 -c "
import hashlib, json, os
pin = open('secrets/pin.txt').read().strip()
salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac('sha256', pin.encode(), salt, 20000)
pv = {'salt': salt.hex(), 'iters': 20000, 'hash': dk.hex()}
open('secrets/pin_verify.json', 'w').write(json.dumps(pv))
"
printf '%s' "$(cat secrets/pin_verify.json)" | npx wrangler secret put PIN_VERIFY
```
