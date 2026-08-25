# ECC Atlas Chat

ECC Research Atlas 지식번들 기반 챗봇 Q&A 페이지. 정적 사이트(GitHub Pages) + Cloudflare Worker 백엔드.

- 프론트: 이 저장소 루트 = Pages (https://ekvm80.github.io/ecc-atlas-chat/)
- 백엔드: `worker.js` → Cloudflare Worker (PIN 검증, 키워드 확장, Gemini 스트리밍 프록시)
- `bundle.enc`: 아틀라스 증거 레이어 8종(1,011문서/7,057청크) BM25 번들, AES-256-GCM 암호화

## 보안 모델
- 4자리 PIN은 서버(Worker)에서 PBKDF2 검증 + IP당 시간당 시도제한.
- 번들 복호화 키는 무작위 생성되어 Worker secret에만 존재. PIN 입력 성공 시 PIN 유도 KEK로 래핑해 전달.
- 번들 파일만 가져가도 오프라인 해독 불가. 원본 MD는 이 저장소에 없음.
- 01_people(인물정보), full_text 원문, originals PDF는 번들에서 제외.

## 재빌드 (아틀라스 변경 후)
```
~/.../ECC_Atlas_Chat/.venv/bin/python tools/build_bundle.py   # secrets/ 에 키·PIN 갱신물 출력
# 변경된 시크릿을 Worker에 반영:
#   wrangler secret put BUNDLE_KEY_B64  < secrets/bundle_key.b64
#   wrangler secret put TOKEN_SECRET    < secrets/token_secret.b64
#   wrangler secret put PIN_VERIFY      < secrets/pin_verify.json
git add bundle.enc bundle_meta.json && git commit -m "rebuild bundle" && git push
```
PIN은 `secrets/pin.txt`에 평문 보관(로컬 전용). 바꾸려면 파일 수정 후 재빌드.

## 로컬 검증
```
.venv/bin/python tools/test_local.py   # PIN검증/복호화/변조거부/BM25 샘니티
```
