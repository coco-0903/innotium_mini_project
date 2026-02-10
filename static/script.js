// ============================================
// Innotium AI 보안 사고 분석 시스템 - Script
// ============================================

// Marked.js 설정
if (typeof marked !== 'undefined') {
    marked.setOptions({
        breaks: true,
        gfm: true,
    });
}

// 마지막 분석 결과 저장 (다운로드용)
let lastAnalysis = '';
let lastIncident = '';

async function analyzeIncident() {
    const incidentInput = document.getElementById('incidentInput');
    const analyzeBtn = document.getElementById('analyzeBtn');
    const loadingSection = document.getElementById('loadingSection');
    const resultSection = document.getElementById('resultSection');
    const analysisResult = document.getElementById('analysisResult');

    const incident = incidentInput.value.trim();

    if (!incident) {
        shakeElement(incidentInput);
        return;
    }

    // UI 업데이트
    analyzeBtn.disabled = true;
    loadingSection.style.display = 'block';
    resultSection.style.display = 'none';

    // 스크롤 이동
    loadingSection.scrollIntoView({ behavior: 'smooth', block: 'center' });

    try {
        const response = await fetch('/analyze', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ incident: incident })
        });

        const data = await response.json();

        if (data.success) {
            // 결과 저장
            lastAnalysis = data.analysis;
            lastIncident = incident;

            // Markdown 렌더링
            analysisResult.innerHTML = renderMarkdown(data.analysis);
            resultSection.style.display = 'block';

            // 결과로 스크롤
            setTimeout(() => {
                resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }, 100);
        } else {
            showError('분석 중 오류가 발생했습니다: ' + (data.error || '알 수 없는 오류'));
        }
    } catch (error) {
        showError('서버 연결 오류: ' + error.message);
    } finally {
        analyzeBtn.disabled = false;
        loadingSection.style.display = 'none';
    }
}

// Markdown 렌더링 함수
function renderMarkdown(text) {
    if (typeof marked !== 'undefined') {
        return marked.parse(text);
    }
    // marked가 로드되지 않은 경우 기본 처리
    return basicMarkdownRender(text);
}

// marked 로드 실패 시 기본 마크다운 렌더링
function basicMarkdownRender(text) {
    return text
        // 헤더
        .replace(/^### (.+)$/gm, '<h3>$1</h3>')
        .replace(/^## (.+)$/gm, '<h2>$1</h2>')
        .replace(/^# (.+)$/gm, '<h1>$1</h1>')
        // 볼드/이탤릭
        .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
        .replace(/\*(.+?)\*/g, '<em>$1</em>')
        // 코드
        .replace(/`(.+?)`/g, '<code>$1</code>')
        // 리스트
        .replace(/^- (.+)$/gm, '<li>$1</li>')
        .replace(/(<li>.*<\/li>\n?)+/g, '<ul>$&</ul>')
        // 수평선
        .replace(/^---$/gm, '<hr>')
        // 줄바꿈
        .replace(/\n\n/g, '</p><p>')
        .replace(/\n/g, '<br>');
}

// 새 분석 버튼
function resetAnalysis() {
    const resultSection = document.getElementById('resultSection');
    const incidentInput = document.getElementById('incidentInput');
    
    resultSection.style.display = 'none';
    incidentInput.value = '';
    incidentInput.focus();
    
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// 흔들기 애니메이션
function shakeElement(element) {
    element.style.animation = 'none';
    element.offsetHeight; // reflow
    element.style.animation = 'shake 0.4s ease';
    element.style.borderColor = 'rgba(239, 68, 68, 0.5)';
    setTimeout(() => {
        element.style.borderColor = '';
        element.style.animation = '';
    }, 1000);
}

// 에러 표시
function showError(message) {
    const resultSection = document.getElementById('resultSection');
    const analysisResult = document.getElementById('analysisResult');
    
    analysisResult.innerHTML = `
        <div style="text-align: center; padding: 24px;">
            <div style="font-size: 2rem; margin-bottom: 12px;">⚠️</div>
            <p style="color: #EF4444; font-weight: 500; margin-bottom: 8px;">${message}</p>
            <p style="color: var(--text-muted); font-size: 0.85rem;">다시 시도해 주세요</p>
        </div>
    `;
    resultSection.style.display = 'block';
}

// ── Word 문서 다운로드 ──
async function downloadDocx() {
    if (!lastAnalysis) return;

    const btn = document.querySelector('.btn-download--docx');
    const originalHTML = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="download-spinner"></span> 생성 중...';

    try {
        const response = await fetch('/download/docx', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                analysis: lastAnalysis,
                incident: lastIncident
            })
        });

        if (!response.ok) {
            const err = await response.json();
            throw new Error(err.error || '다운로드 실패');
        }

        // Blob으로 다운로드
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        const now = new Date();
        const dateStr = `${now.getFullYear()}${String(now.getMonth()+1).padStart(2,'0')}${String(now.getDate()).padStart(2,'0')}`;
        a.download = `보안사고_분석보고서_${dateStr}.docx`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
    } catch (error) {
        alert('Word 다운로드 오류: ' + error.message);
    } finally {
        btn.disabled = false;
        btn.innerHTML = originalHTML;
    }
}

// ── 마크다운 텍스트 다운로드 ──
function downloadMarkdown() {
    if (!lastAnalysis) return;

    const header = `# 보안 사고 분석 보고서\n`;
    const date = `> 작성일: ${new Date().toLocaleDateString('ko-KR')}\n`;
    const separator = `\n---\n\n`;
    const incidentSection = `## 입력된 보안 사고\n\n${lastIncident}\n`;
    const analysisSection = `\n---\n\n${lastAnalysis}`;
    const footer = `\n\n---\n\n*본 보고서는 Innotium AI 보안 사고 분석 시스템에 의해 자동 생성되었습니다.*`;

    const content = header + date + separator + incidentSection + analysisSection + footer;

    const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const now = new Date();
    const dateStr = `${now.getFullYear()}${String(now.getMonth()+1).padStart(2,'0')}${String(now.getDate()).padStart(2,'0')}`;
    a.download = `보안사고_분석보고서_${dateStr}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.URL.revokeObjectURL(url);
}

// 키보드 단축키
document.getElementById('incidentInput').addEventListener('keydown', function (e) {
    if (e.ctrlKey && e.key === 'Enter') {
        e.preventDefault();
        analyzeIncident();
    }
});

// shake 애니메이션 CSS 동적 추가
const style = document.createElement('style');
style.textContent = `
    @keyframes shake {
        0%, 100% { transform: translateX(0); }
        20% { transform: translateX(-6px); }
        40% { transform: translateX(6px); }
        60% { transform: translateX(-4px); }
        80% { transform: translateX(4px); }
    }
`;
document.head.appendChild(style);
