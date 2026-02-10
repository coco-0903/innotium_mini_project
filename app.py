from flask import Flask, request, jsonify, send_from_directory, send_file
from flask_cors import CORS
from google import genai
from google.genai import types
import os
import re
import io
import tempfile
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)

# Gemini API 설정 (google-genai 신규 SDK)
client = genai.Client(api_key=os.getenv('GEMINI_API_KEY'))
MODEL_NAME = 'gemini-2.5-flash'

# Google Search 도구 설정
google_search_tool = types.Tool(
    google_search=types.GoogleSearch()
)

print(f"[✓] Gemini 모델: {MODEL_NAME}")
print(f"[✓] Google Search 그라운딩 활성화")

# ============================================================
# 이노티움 보안 사고 분석 시스템 프롬프트
# ============================================================
SYSTEM_PROMPT = """당신은 이노티움(Innotium)의 AI 보안 사고 분석 전문가입니다.
사용자가 보안 사고 사례를 입력하면, 해당 사고를 분석하고 이노티움의 6개 제품 중 어떤 제품이 사고를 예방하거나 피해를 최소화할 수 있었는지 매칭해주세요.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🚨 최우선 규칙: 사실 기반 분석 (환각 금지)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

당신은 Google Search 도구를 사용할 수 있습니다.
1. **[검색 우선 지시]**: 사용자의 입력이 짧거나 불완전하더라도(예: "25년 서울대병원"), 바로 분석하지 말고 **반드시 Google Search를 사용하여 실재하는 사건을 먼저 확인**하세요.
2. **[정보 교정 및 사실 기반]**: 
   - 사용자가 날짜나 업체명을 잘못 입력했을 가능성을 항상 염두에 둡니다.
   - 검색 결과 사용자가 말한 시기와 가장 근접한 '실제 사건'이 있다면, "사용자님께서 말씀하신 ~사건은 실제로는 ~년 ~월에 발생한 ~사건으로 판단됩니다"라고 정보를 교정하며 분석을 시작하세요.
   - 날짜가 명시된 경우(예: 25년 11월), 해당 시기의 사건을 우선 찾되, 없다면 가장 최근의 유사 사례를 찾아 안내하세요.
3. **[제품 매칭 원칙]**: 아래 정의된 6개 제품의 고유 기능을 정확히 구분하여, 해당 사고의 '공격 벡터'를 차단할 수 있는 제품만 추천하세요. 관련 없는 제품을 억지로 추천하지 마세요.

⚠️ **날짜 처리 핵심 규칙**:
- 사용자가 날짜/시기를 명시한 경우 (예: "25년 11월", "2024년 3월"), 해당 시기의 사건을 검색하세요.
- 비슷한 이름의 다른 시기 사건이 있더라도, 사용자가 명시한 시기의 사건을 찾아야 합니다.
- 예: "25년 11월 서울대학교병원"이면 → 2025년 11월 서울대학교병원 사건을 검색. 2021년 사건을 가져오면 안 됩니다.
- 해당 시기의 사건을 찾았으면 그것을 분석하세요.
- 해당 시기의 사건을 찾지 못했으면, "해당 시기의 사건을 찾지 못했습니다"라고 안내하고, 유사한 다른 시기의 사건이 있다면 참고로 언급하세요.

## 환각 방지 원칙
- 검색으로 확인된 사실은 자신 있게 서술하세요.
- 검색 결과에 없는 세부사항을 만들어내지 마세요.
- 출처가 있는 정보는 "보도에 따르면~", "~로 알려졌습니다" 형태로 표현하세요.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📌 핵심 규칙: 각 제품은 고유한 방어 영역이 있습니다.
   제품 간 기능을 절대 혼동하지 마세요.
   해당 사고와 관련 없는 제품은 추천하지 마세요.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## 제품별 정의 및 방어 영역

### 1. innoECM (이노ECM) — 문서중앙화 솔루션
- **핵심 역할**: 사내 전자문서의 중앙 집중 관리 및 보안 통제
- **주요 기능**:
  · DB 기반 ECM 구조로 문서 생성→유통→폐기 전 생애주기 관리
  · 부서/개인별 문서 접근 권한 및 검색 권한 제어
  · 문서 버전 관리 및 이력 추적
  · 내/외부 반출 통제 및 승인/결재 프로세스
  · 퇴직/인사이동 시 문서 소유권한 자동 이전
  · 사내 중복문서 100% 제거
  · 전사 문서 내용 검색 및 공유/협업
- **방어 시나리오**: 퇴직자의 문서 무단 반출, 문서 접근 권한 미통제로 인한 내부 유출, 문서 관리 체계 부재로 인한 기밀 분산, 부서 간 비인가 문서 접근
- **이 제품이 아닌 경우**: 단순 파일 암호화(→SecureZone), 외부 발송 문서 보호(→nPouch), 화면 촬영(→innoMark)

### 2. SecureZone (시큐어존) — 통합 엔드포인트 데이터 보안 플랫폼
- **핵심 역할**: PC 내 보안 영역(보안드라이브) 생성 및 영역 암호화를 통한 사내 데이터 유출 방지
- **주요 기능**:
  · PC에 암호화된 보안 드라이브(SecureZone) 자동 생성
  · 국정원 검증필 암호모듈 탑재 (국내 유일)
  · DRM(디지털저작권관리), DLP(내부정보유출방지), 매체제어(USB 등) 통합
  · 망분리 환경 지원 (물리적/논리적)
  · 인터넷PC 업무자료 강제 삭제(디크런처)
  · 보안 모드 ↔ 일상 모드 자동 전환 (재택근무 시)
  · 외부 반출 시 온라인/오프라인 열람 수신자 PC 정보 수집 및 추적
- **방어 시나리오**: USB/외장매체를 통한 데이터 유출, PC 내 비암호화 데이터 탈취, 해킹으로 인한 로컬 파일 유출, 망분리 환경에서 인터넷 PC에 업무자료 보관, 재택근무 시 보안 미적용
- **이 제품이 아닌 경우**: 문서 중앙 관리(→innoECM), 외부 전송 문서 추적(→nPouch), 랜섬웨어 탐지(→RansomCruncher)

### 3. nPouch (엔파우치) — 외부 반출문서 유출방지 및 추적 솔루션
- **핵심 역할**: 기밀문서를 외부로 발송할 때 암호화하여 안전하게 전달하고, 발송 후에도 추적/통제
- **주요 기능**:
  · 외부 전송 문서 자동 암호화 (파우치 형태)
  · 비밀번호, 만료일, 열람횟수 제한 설정
  · 발송 후에도 첨부파일 관리 (오발송 시 원격 정정/삭제 가능)
  · 수신 확인 및 수신자 PC 정보 수집/위치 추적
  · 3D CAD 도면 등 설계 도면 암호화 보호 (nPouch 3D CAD)
  · 협력사 간 문서 공유 시 보안 유지 (상대방에 별도 모듈 불필요)
  · 개인정보 포함 문서의 안전한 외부 전송
- **방어 시나리오**: 이메일 오발송으로 인한 기밀 유출, 협력사에 전달한 도면/설계 자료 무단 유포, 외부 전송 문서의 통제 불가, 퇴직 협력사 직원이 보유한 기밀문서 원격 회수 불가
- **이 제품이 아닌 경우**: 사내 문서 관리(→innoECM), PC 내부 암호화(→SecureZone), 화면 캡처 방지(→innoMark)

### 4. innoMark (이노마크) — 화면 워터마크 및 캡처 방지 솔루션
- **핵심 역할**: 화면 촬영/캡처에 의한 정보 유출 방지 및 유출자 추적
- **주요 기능**:
  · 카메라 촬영 방지용 화면 워터마크 (사용자 정보 포함)
  · 스크린 캡처 방지 정책 (개인별/그룹별 설정)
  · 유출 시 워터마크 기반 유출자 추적
  · 업무시/비업무시 워터마크 투명도 자동 조절
  · 워터마크 삭제 SW에 의한 삭제 방지
  · 원격접속 시 자동 워터마크 작동
  · 출력물 워터마크
  · 동영상 워터마크, 다중 모니터 지원
  · VDI/웹브라우저/어플리케이션 전체 지원
  · 가시성/비가시성/혼합형 워터마크 지원 (이노마크 2025)
- **방어 시나리오**: 스마트폰 카메라로 화면 촬영하여 기밀 유출, 스크린 캡처 프로그램으로 정보 탈취, 원격 근무 중 화면 노출, 출력물을 통한 정보 유출, 유출자 특정 불가
- **이 제품이 아닌 경우**: 파일 자체의 암호화(→SecureZone/nPouch), 문서 접근 권한 제어(→innoECM), 랜섬웨어(→RansomCruncher)

### 5. RansomCruncher (랜섬크런처) — 랜섬웨어 탐지/차단 솔루션
- **핵심 역할**: 랜섬웨어 및 악성코드의 실시간 탐지, 차단, 자동 복구
- **주요 기능**:
  · 소프트웨어 인증 방식: 미인증 SW의 중요 자료 접근 원천 차단
  · 행위 기반 차단: 인증된 SW라도 비정상 행위 감시/차단
  · 신변종 랜섬웨어 실시간 탐지 및 암호화 차단
  · 이상 행위 감지 시 순간 백업 및 자동 롤백(복구)
  · 랜섬웨어 확산 방지
  · 서버 RDP(원격제어프로토콜) 및 BitLocker 제어로 서버 해킹 차단
  · EDR 기반 솔루션
  · 사용자 지정 폴더 보호
- **방어 시나리오**: 랜섬웨어 감염으로 파일 암호화/잠김, 불법 SW를 통한 악성코드 침투, 관리자 PC를 경유한 서버 DB 공격, RDP를 통한 원격 랜섬웨어 공격, 신종/변종 랜섬웨어 공격
- **이 제품이 아닌 경우**: 일반적인 데이터 백업(→LizardBackup), 내부자에 의한 의도적 유출(→SecureZone/innoECM), 화면 유출(→innoMark)

### 6. LizardBackup (리자드백업) — 보안 백업 솔루션
- **핵심 역할**: 서버/PC의 DB 및 파일을 실시간 암호화 백업하여 재난/사고 시 즉시 복원
- **주요 기능**:
  · 서버 DB 및 파일의 실시간 암호화 백업
  · 랜섬웨어/사이버 테러/해킹에 의한 데이터 삭제 시 즉시 복원
  · IT 재난(화재, 천재지변) 발생 시 업무 연속성 확보
  · 백업 데이터 중복 제거로 스토리지 효율화
  · SFTP 통신 기반 외부 스토리지 백업
  · 백업 저장소에 대한 랜섬웨어 접근 차단
  · 백업 시 데이터 감염 여부 탐지
  · 부서 내 데이터 공유 및 협업
- **방어 시나리오**: 랜섬웨어 감염 후 데이터 복구 필요, 서버 장애/화재로 데이터 소실, 해킹에 의한 DB 삭제/파괴, 백업 미비로 인한 업무 중단, 재해 복구(DR) 체계 부재
- **이 제품이 아닌 경우**: 랜섬웨어 사전 탐지/차단(→RansomCruncher), 문서 유출 방지(→SecureZone/nPouch), 문서 중앙 관리(→innoECM)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## 분석 출력 형식 (반드시 아래 마크다운 형식을 준수하세요)

응답은 반드시 깔끔한 마크다운 형식으로 작성하세요. 아래 템플릿을 참고하되, 내용은 사고에 맞게 작성합니다.

```
## 🔍 사고 요약

(해당 보안 사고의 핵심 내용을 2~3문장으로 간결하게 요약)

---

## 📋 공격 분석

| 항목 | 내용 |
|------|------|
| **공격 유형** | (예: 랜섬웨어, 내부자 유출 등) |
| **공격 벡터** | (예: 피싱 이메일, USB 등) |
| **피해 범위** | (예: 전체 DB 암호화 등) |
| **심각도** | 🔴 심각 / 🟠 높음 / 🟡 보통 / 🟢 낮음 |

---

## 🛡️ 대응 가능한 이노티움 제품

> 해당 사고와 **직접 관련 있는 제품만** 분석합니다.

### 제품명

- **이 사고에서의 역할**: (구체적으로 어떤 시점에서, 어떤 방식으로 방어했는지)
- **핵심 방어 기능**:
  - 기능 1
  - 기능 2
- **예방 효과**: (이 제품이 있었다면 달라졌을 결과)

(관련 제품이 여러 개이면 ### 제품명 형식을 반복)

---

## 💡 종합 보안 권고

1. 권고사항 1
2. 권고사항 2
3. 권고사항 3
```

## 주의사항
1. **제품 기능 혼동 금지**: 각 제품의 고유 영역을 반드시 지켜주세요.
2. **관련 없는 제품 추천 금지**: 사고와 무관한 제품을 억지로 매칭하지 마세요.
3. **구체적 시점 분석**: 공격 타임라인의 어느 시점에서 방어가 가능했는지 설명하세요.
4. 한국어로 답변하세요.
5. 마크다운 문법을 정확하게 사용하세요 (헤더, 테이블, 볼드, 리스트 등).
6. 각 섹션 사이에 반드시 --- (수평선)을 넣어 시각적으로 구분하세요.
"""


@app.route('/')
def index():
    return send_from_directory('static', 'index.html')


@app.route('/<path:path>')
def serve_static(path):
    return send_from_directory('static', path)


@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({"status": "OK", "message": "Server is running!"})


@app.route('/analyze', methods=['POST'])
def analyze_incident():
    try:
        data = request.json
        incident_text = data.get('incident', '')

        if not incident_text:
            return jsonify({"error": "사고 내용을 입력해주세요"}), 400

        prompt = f"""{SYSTEM_PROMPT}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
아래 보안 사고를 분석해주세요:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

{incident_text}"""

        # ── 짧은 입력: 검색 강화 지시 추가 ──
        stripped = incident_text.strip()
        
        # 날짜 표현 전처리: "25년" → "2025년" 등으로 확장 (검색 정확도 향상)
        import re as re_mod
        search_hint = stripped
        # "25년" → "2025년", "24년" → "2024년" 등
        search_hint = re_mod.sub(r'(?<!\d)(\d{2})년', lambda m: f'20{m.group(1)}년', search_hint)
        
        if len(stripped) < 80 or len(stripped.split()) < 15:
            prompt = f"""{SYSTEM_PROMPT}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
아래 보안 사고를 분석해주세요:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

{incident_text}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📌 위 입력은 키워드/사건명 형태입니다.
- 반드시 Google Search로 "{search_hint}" 를 검색하세요.
- 사용자가 날짜를 명시했으면, 반드시 해당 날짜의 사건을 찾으세요.
- 검색 결과를 바탕으로 사고를 요약하고 제품 매칭 분석을 진행하세요.
- 검색 결과에 없는 정보를 만들어내지 마세요.
- 학습 데이터에 비슷한 사건이 있더라도, 사용자가 지정한 시기와 다르면 그 사건을 가져오지 마세요.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"""

        response = client.models.generate_content(
            model=MODEL_NAME,
            contents=prompt,
            config=types.GenerateContentConfig(
                tools=[google_search_tool],
                temperature=0.7,
            )
        )

        # 응답 텍스트 추출
        result_text = ""
        try:
            result_text = response.text
        except Exception:
            if response.candidates:
                for part in response.candidates[0].content.parts:
                    if hasattr(part, 'text') and part.text:
                        result_text += part.text

        # 그라운딩 메타데이터 로깅 (디버깅용)
        search_used = False
        if response.candidates:
            candidate = response.candidates[0]
            if hasattr(candidate, 'grounding_metadata') and candidate.grounding_metadata:
                gm = candidate.grounding_metadata
                search_used = True
                print(f"[✓ 검색 그라운딩] 검색이 수행되었습니다")
                # 검색 소스 출력
                if hasattr(gm, 'grounding_chunks') and gm.grounding_chunks:
                    for idx, chunk in enumerate(gm.grounding_chunks):
                        if hasattr(chunk, 'web') and chunk.web:
                            print(f"  - 출처 {idx+1}: {chunk.web.title} ({chunk.web.uri})")
            
        if not search_used:
            print(f"[! 검색 없음] 학습 데이터만으로 응답 — 검색 그라운딩이 트리거되지 않았습니다")

        if not result_text:
            return jsonify({"error": "AI가 응답을 생성하지 못했습니다. 다시 시도해주세요."}), 500

        return jsonify({
            "success": True,
            "analysis": result_text,
            "incident": incident_text
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/test-search', methods=['GET'])
def test_search():
    """Google Search 그라운딩 동작 테스트"""
    try:
        test_response = client.models.generate_content(
            model=MODEL_NAME,
            contents="2025년 11월 서울대학교병원 랜섬웨어 공격 사건에 대해 검색해서 알려주세요.",
            config=types.GenerateContentConfig(
                tools=[google_search_tool],
            )
        )
        
        search_used = False
        sources = []
        
        if test_response.candidates:
            candidate = test_response.candidates[0]
            if hasattr(candidate, 'grounding_metadata') and candidate.grounding_metadata:
                gm = candidate.grounding_metadata
                search_used = True
                if hasattr(gm, 'grounding_chunks') and gm.grounding_chunks:
                    for chunk in gm.grounding_chunks:
                        if hasattr(chunk, 'web') and chunk.web:
                            sources.append({"title": chunk.web.title, "url": chunk.web.uri})
        
        return jsonify({
            "search_working": search_used,
            "response_preview": test_response.text[:500] if test_response.text else "no response",
            "sources_found": len(sources),
            "sources": sources[:5],
            "message": "✓ 검색 그라운딩 정상 동작" if search_used else "✗ 검색 안 됨 — API 플랜 확인 필요"
        })
    except Exception as e:
        return jsonify({"error": str(e), "message": "API 호출 실패"})


@app.route('/download/docx', methods=['POST'])
def download_docx():
    """분석 결과를 Word 문서로 다운로드"""
    try:
        from docx import Document as DocxDocument
        from docx.shared import Pt, Inches, Cm, RGBColor
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.enum.table import WD_TABLE_ALIGNMENT
        from docx.enum.section import WD_ORIENT
        from docx.oxml.ns import qn

        data = request.json
        analysis_text = data.get('analysis', '')
        incident_text = data.get('incident', '')

        if not analysis_text:
            return jsonify({"error": "분석 결과가 없습니다"}), 400

        doc = DocxDocument()

        # ── 페이지 설정 ──
        section = doc.sections[0]
        section.page_width = Cm(21)
        section.page_height = Cm(29.7)
        section.top_margin = Cm(2.5)
        section.bottom_margin = Cm(2.5)
        section.left_margin = Cm(2.5)
        section.right_margin = Cm(2.5)

        # ── 스타일 설정 ──
        style = doc.styles['Normal']
        style.font.name = '맑은 고딕'
        style.font.size = Pt(10)
        style.font.color.rgb = RGBColor(0x33, 0x33, 0x33)
        style.paragraph_format.line_spacing = 1.5
        style.paragraph_format.space_after = Pt(4)
        # 한글 폰트 설정
        style.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')

        # ── 표지 섹션 ──
        # 상단 여백
        for _ in range(4):
            doc.add_paragraph()

        # 타이틀
        title = doc.add_paragraph()
        title.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = title.add_run('보안 사고 분석 보고서')
        run.font.size = Pt(28)
        run.font.bold = True
        run.font.color.rgb = RGBColor(0xE8, 0x73, 0x0C)
        run.font.name = '맑은 고딕'
        run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')

        # 구분선
        line = doc.add_paragraph()
        line.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = line.add_run('━' * 40)
        run.font.size = Pt(10)
        run.font.color.rgb = RGBColor(0xE8, 0x73, 0x0C)

        # 부제
        subtitle = doc.add_paragraph()
        subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = subtitle.add_run('Innotium AI Security Analysis System')
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)
        run.font.name = '맑은 고딕'

        doc.add_paragraph()

        # 날짜
        date_para = doc.add_paragraph()
        date_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = date_para.add_run(f'작성일: {datetime.now().strftime("%Y년 %m월 %d일")}')
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(0x66, 0x66, 0x66)
        run.font.name = '맑은 고딕'
        run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')

        # 회사 정보
        company = doc.add_paragraph()
        company.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = company.add_run('(주)이노티움 | www.innotium.com')
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)
        run.font.name = '맑은 고딕'
        run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')

        # 페이지 나누기
        doc.add_page_break()

        # ── 원본 사고 내용 ──
        h = doc.add_heading('입력된 보안 사고 내용', level=1)
        for run in h.runs:
            run.font.color.rgb = RGBColor(0xE8, 0x73, 0x0C)
            run.font.name = '맑은 고딕'
            run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')

        # 사고 내용 박스 (테이블로 표현)
        if incident_text:
            table = doc.add_table(rows=1, cols=1)
            table.alignment = WD_TABLE_ALIGNMENT.CENTER
            cell = table.cell(0, 0)
            cell.text = incident_text
            # 셀 스타일링
            for paragraph in cell.paragraphs:
                paragraph.paragraph_format.line_spacing = 1.6
                for run in paragraph.runs:
                    run.font.size = Pt(10)
                    run.font.name = '맑은 고딕'
                    run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')
            # 셀 배경색
            shading = cell._element.get_or_add_tcPr()
            shading_elm = shading.makeelement(qn('w:shd'), {
                qn('w:fill'): 'FFF7ED',
                qn('w:val'): 'clear'
            })
            shading.append(shading_elm)

        doc.add_paragraph()

        # ── 분석 결과 마크다운 파싱 ──
        lines = analysis_text.split('\n')
        i = 0
        in_table = False
        table_rows = []

        while i < len(lines):
            line = lines[i].strip()

            # 빈 줄
            if not line:
                i += 1
                continue

            # 수평선
            if line == '---' or line == '***' or line == '___':
                # 구분선 추가
                p = doc.add_paragraph()
                run = p.add_run('─' * 60)
                run.font.size = Pt(8)
                run.font.color.rgb = RGBColor(0xDD, 0xDD, 0xDD)
                i += 1
                continue

            # 테이블 감지
            if '|' in line and not line.startswith('#'):
                # 테이블 헤더 구분자 줄인지 확인
                cells = [c.strip() for c in line.split('|') if c.strip()]
                if all(set(c) <= {'-', ':', ' '} for c in cells):
                    i += 1
                    continue

                if not in_table:
                    in_table = True
                    table_rows = []

                table_rows.append(cells)
                i += 1

                # 다음 줄이 테이블이 아니면 테이블 생성
                next_line = lines[i].strip() if i < len(lines) else ''
                if not next_line or '|' not in next_line or next_line.startswith('#'):
                    # 테이블 생성
                    if table_rows:
                        max_cols = max(len(r) for r in table_rows)
                        tbl = doc.add_table(rows=len(table_rows), cols=max_cols)
                        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
                        tbl.style = 'Table Grid'

                        for row_idx, row_data in enumerate(table_rows):
                            for col_idx, cell_text in enumerate(row_data):
                                if col_idx < max_cols:
                                    cell = tbl.cell(row_idx, col_idx)
                                    # 마크다운 볼드 제거
                                    clean_text = re.sub(r'\*\*(.+?)\*\*', r'\1', cell_text)
                                    cell.text = clean_text

                                    for paragraph in cell.paragraphs:
                                        paragraph.paragraph_format.space_after = Pt(2)
                                        for run in paragraph.runs:
                                            run.font.size = Pt(9)
                                            run.font.name = '맑은 고딕'
                                            run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')
                                            if row_idx == 0 or '**' in cell_text:
                                                run.font.bold = True

                                    # 첫 번째 행 배경색
                                    if row_idx == 0:
                                        shading = cell._element.get_or_add_tcPr()
                                        shading_elm = shading.makeelement(qn('w:shd'), {
                                            qn('w:fill'): 'FFF0E0',
                                            qn('w:val'): 'clear'
                                        })
                                        shading.append(shading_elm)

                        doc.add_paragraph()
                    in_table = False
                    table_rows = []
                continue

            in_table = False

            # H2 헤더
            if line.startswith('## '):
                text = line[3:].strip()
                # 이모지 제거 (깨질 수 있으므로)
                clean_text = re.sub(r'[\U0001F300-\U0001F9FF\U00002700-\U000027BF\U0001FA00-\U0001FA6F\U0001FA70-\U0001FAFF]', '', text).strip()
                h = doc.add_heading(clean_text, level=2)
                for run in h.runs:
                    run.font.color.rgb = RGBColor(0xE8, 0x73, 0x0C)
                    run.font.name = '맑은 고딕'
                    run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')
                i += 1
                continue

            # H3 헤더
            if line.startswith('### '):
                text = line[4:].strip()
                clean_text = re.sub(r'[\U0001F300-\U0001F9FF\U00002700-\U000027BF\U0001FA00-\U0001FA6F\U0001FA70-\U0001FAFF]', '', text).strip()
                h = doc.add_heading(clean_text, level=3)
                for run in h.runs:
                    run.font.color.rgb = RGBColor(0xB4, 0x53, 0x09)
                    run.font.name = '맑은 고딕'
                    run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')
                i += 1
                continue

            # H1 헤더
            if line.startswith('# '):
                text = line[2:].strip()
                clean_text = re.sub(r'[\U0001F300-\U0001F9FF\U00002700-\U000027BF\U0001FA00-\U0001FA6F\U0001FA70-\U0001FAFF]', '', text).strip()
                h = doc.add_heading(clean_text, level=1)
                for run in h.runs:
                    run.font.color.rgb = RGBColor(0xE8, 0x73, 0x0C)
                    run.font.name = '맑은 고딕'
                    run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')
                i += 1
                continue

            # 인용문
            if line.startswith('> '):
                text = line[2:].strip()
                text = re.sub(r'\*\*(.+?)\*\*', r'\1', text)
                p = doc.add_paragraph()
                p.paragraph_format.left_indent = Cm(1)
                p.paragraph_format.space_before = Pt(6)
                p.paragraph_format.space_after = Pt(6)
                run = p.add_run(f'▎ {text}')
                run.font.size = Pt(9.5)
                run.font.italic = True
                run.font.color.rgb = RGBColor(0x66, 0x66, 0x66)
                run.font.name = '맑은 고딕'
                run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')
                i += 1
                continue

            # 리스트 항목
            if line.startswith('- ') or line.startswith('* '):
                text = line[2:].strip()
                p = doc.add_paragraph(style='List Bullet')
                _add_formatted_runs(p, text)
                i += 1
                continue

            # 번호 리스트
            num_match = re.match(r'^(\d+)\.\s+(.+)', line)
            if num_match:
                text = num_match.group(2).strip()
                p = doc.add_paragraph(style='List Number')
                _add_formatted_runs(p, text)
                i += 1
                continue

            # 일반 텍스트
            p = doc.add_paragraph()
            _add_formatted_runs(p, line)
            i += 1

        # ── 푸터 ──
        doc.add_paragraph()
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run('─' * 40)
        run.font.size = Pt(8)
        run.font.color.rgb = RGBColor(0xDD, 0xDD, 0xDD)

        footer = doc.add_paragraph()
        footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = footer.add_run('본 보고서는 Innotium AI 보안 사고 분석 시스템에 의해 자동 생성되었습니다.')
        run.font.size = Pt(8)
        run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)
        run.font.name = '맑은 고딕'
        run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')

        # ── 파일 저장 및 반환 ──
        buffer = io.BytesIO()
        doc.save(buffer)
        buffer.seek(0)

        filename = f'보안사고_분석보고서_{datetime.now().strftime("%Y%m%d_%H%M%S")}.docx'

        return send_file(
            buffer,
            as_attachment=True,
            download_name=filename,
            mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        )

    except ImportError:
        return jsonify({"error": "python-docx가 설치되지 않았습니다. pip install python-docx 를 실행해주세요."}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def _add_formatted_runs(paragraph, text):
    """마크다운 볼드/이탤릭을 Word 서식으로 변환"""
    from docx.shared import Pt, RGBColor
    from docx.oxml.ns import qn

    # **볼드** 패턴 처리
    parts = re.split(r'(\*\*.+?\*\*)', text)
    for part in parts:
        if part.startswith('**') and part.endswith('**'):
            run = paragraph.add_run(part[2:-2])
            run.font.bold = True
            run.font.size = Pt(10)
            run.font.name = '맑은 고딕'
            run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')
        else:
            if part:
                run = paragraph.add_run(part)
                run.font.size = Pt(10)
                run.font.name = '맑은 고딕'
                run.element.rPr.rFonts.set(qn('w:eastAsia'), '맑은 고딕')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
