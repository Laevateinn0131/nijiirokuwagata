import streamlit as st
import re
import json
from datetime import datetime
from urllib.parse import urlparse
import random

# Gemini APIのインポート（オプション）
try:
    import google.generativeai as genai
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False

# ページ設定
st.set_page_config(
    page_title="統合セキュリティチェッカー",
    page_icon="🔒",
    layout="wide"
)

# カスタムCSS
st.markdown("""
<style>
    .main-header {
        text-align: center;
        padding: 2rem 0;
        background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
        color: white;
        border-radius: 10px;
        margin-bottom: 2rem;
    }
    .risk-high {
        background-color: #fee2e2;
        border-left: 5px solid #dc2626;
        padding: 1rem;
        border-radius: 5px;
        margin: 1rem 0;
    }
    .risk-medium {
        background-color: #fef3c7;
        border-left: 5px solid #f59e0b;
        padding: 1rem;
        border-radius: 5px;
        margin: 1rem 0;
    }
    .risk-low {
        background-color: #d1fae5;
        border-left: 5px solid #10b981;
        padding: 1rem;
        border-radius: 5px;
        margin: 1rem 0;
    }
    .threat-item {
        background-color: #f9fafb;
        padding: 0.5rem;
        margin: 0.3rem 0;
        border-radius: 3px;
        border-left: 3px solid #6366f1;
    }
</style>
""", unsafe_allow_html=True)

# セッション状態の初期化
if 'threat_database' not in st.session_state:
    st.session_state.threat_database = {
        "dangerous_domains": [
            "paypal-secure-login.com",
            "amazon-verify.net",
            "apple-support-id.com",
            "microsoft-security.net",
            "google-verify-account.com"
        ],
        "suspicious_keywords": [
            "verify account", "urgent action", "suspended",
            "confirm identity", "アカウント確認", "緊急",
            "本人確認", "パスワード更新", "セキュリティ警告",
            "一時停止", "24時間以内", "今すぐ"
        ],
        "dangerous_patterns": [
            r"http://[^/]*\.(tk|ml|ga|cf|gq)",
            r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",
            r"https?://[^/]*-[^/]*(login|signin|verify)",
        ]
    }

if 'reported_sites' not in st.session_state:
    st.session_state.reported_sites = []

if 'check_history' not in st.session_state:
    st.session_state.check_history = []

if 'quiz_index' not in st.session_state:
    st.session_state.quiz_index = 0
    
if 'score' not in st.session_state:
    st.session_state.score = 0
    
if 'answered' not in st.session_state:
    st.session_state.answered = False

# クイズサンプルデータ
quiz_samples = [
    {
        "subject": "【重要】あなたのアカウントが一時停止されました",
        "content": "お客様のアカウントに不審なアクセスが検出されました。以下のリンクから確認してください。\n→ http://security-update-login.com",
        "is_phishing": True,
        "explanation": "正規のドメインではなく、不審なURLを使用しています。"
    },
    {
        "subject": "【Amazon】ご注文ありがとうございます",
        "content": "ご注文いただいた商品は10月12日に発送されます。ご利用ありがとうございます。",
        "is_phishing": False,
        "explanation": "内容は自然で、URLも含まれていません。正規の連絡の可能性が高いです。"
    },
    {
        "subject": "【Apple ID】アカウント情報の確認が必要です",
        "content": "セキュリティのため、以下のURLから24時間以内に情報を更新してください。\n→ http://apple.login-check.xyz",
        "is_phishing": True,
        "explanation": "URLが公式のAppleドメインではありません。典型的なフィッシングサイトの形式です。"
    },
    {
        "subject": "【楽天】ポイント還元のお知らせ",
        "content": "キャンペーンにより、300ポイントを付与しました。楽天市場をご利用いただきありがとうございます。",
        "is_phishing": False,
        "explanation": "不自然なURLや情報要求がなく、自然な表現です。"
    },
]

# 関数定義
def analyze_url_local(url):
    """ローカルデータベースでURL解析"""
    results = {
        "url": url,
        "risk_level": "安全",
        "risk_score": 10,
        "warnings": [],
        "details": []
    }
    
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        
        if not domain:
            results["risk_level"] = "エラー"
            results["risk_score"] = 0
            results["warnings"].append("❌ 有効なURLではありません")
            return results
        
        # 危険ドメインチェック
        if any(d in domain for d in st.session_state.threat_database["dangerous_domains"]):
            results["risk_level"] = "危険"
            results["risk_score"] = 95
            results["warnings"].append("⚠️ 既知の詐欺サイトです！直ちにアクセスを中止してください")
        
        # パターンマッチング
        for pattern in st.session_state.threat_database["dangerous_patterns"]:
            if re.search(pattern, url):
                if results["risk_level"] == "安全":
                    results["risk_level"] = "注意"
                    results["risk_score"] = 60
                results["warnings"].append("⚠️ 疑わしいURLパターンを検出")
                break
        
        # HTTPSチェック
        if parsed.scheme == "http":
            results["warnings"].append("⚠️ HTTPSではありません（通信が暗号化されていません）")
            if results["risk_level"] == "安全":
                results["risk_level"] = "注意"
                results["risk_score"] = 40
        
        # 短縮URLチェック
        short_domains = ["bit.ly", "tinyurl.com", "t.co", "goo.gl"]
        if any(s in domain for s in short_domains):
            results["warnings"].append("ℹ️ 短縮URLです。実際のリンク先を確認してください")
        
        # 詳細情報
        results["details"].append(f"ドメイン: {domain}")
        results["details"].append(f"プロトコル: {parsed.scheme}")
        results["details"].append(f"パス: {parsed.path or '/'}")
        
    except Exception as e:
        results["risk_level"] = "エラー"
        results["risk_score"] = 0
        results["warnings"].append(f"❌ URL解析エラー: {str(e)}")
    
    return results

def analyze_email_local(content):
    """ローカルデータベースでメール解析"""
    results = {
        "risk_level": "安全",
        "risk_score": 10,
        "warnings": [],
        "details": []
    }
    
    # キーワードチェック
    found_keywords = []
    for keyword in st.session_state.threat_database["suspicious_keywords"]:
        if keyword.lower() in content.lower():
            found_keywords.append(keyword)
    
    if found_keywords:
        results["risk_level"] = "注意"
        results["risk_score"] = 50
        results["warnings"].append(f"⚠️ 疑わしいキーワード検出: {', '.join(found_keywords[:3])}")
    
    # URLチェック
    urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', content)
    if urls:
        results["details"].append(f"検出されたURL数: {len(urls)}")
        dangerous_urls = []
        for url in urls[:5]:
            url_result = analyze_url_local(url)
            if url_result["risk_level"] == "危険":
                results["risk_level"] = "危険"
                results["risk_score"] = 90
                dangerous_urls.append(url)
            elif url_result["risk_level"] == "注意" and results["risk_level"] != "危険":
                results["risk_level"] = "注意"
                results["risk_score"] = max(results["risk_score"], 60)
        
        if dangerous_urls:
            results["warnings"].append(f"🚨 危険なURL発見: {len(dangerous_urls)}件")
    
    # 緊急性チェック
    urgent_words = ["今すぐ", "直ちに", "24時間以内", "immediately", "urgent"]
    if any(word in content.lower() for word in urgent_words):
        results["warnings"].append("⚠️ 緊急性を煽る表現が含まれています")
        results["risk_score"] = min(results["risk_score"] + 20, 100)
    
    return results

def analyze_with_gemini(prompt, api_key):
    """Gemini AIで分析"""
    if not GEMINI_AVAILABLE:
        return None
    
    try:
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-1.5-flash')
        
        response = model.generate_content(
            prompt,
            generation_config=genai.types.GenerationConfig(
                temperature=0.2,
                max_output_tokens=1000,
            )
        )
        
        json_match = re.search(r'\{[\s\S]*\}', response.text)
        if json_match:
            return json.loads(json_match.group())
        return None
    except Exception as e:
        st.error(f"❌ AI分析エラー: {str(e)}")
        return None

def display_result(result):
    """結果表示"""
    if result['risk_level'] == '危険':
        st.markdown(f'<div class="risk-high"><h3>🚨 高リスク ({result["risk_score"]}/100)</h3></div>', unsafe_allow_html=True)
    elif result['risk_level'] == '注意':
        st.markdown(f'<div class="risk-medium"><h3>⚠️ 中リスク ({result["risk_score"]}/100)</h3></div>', unsafe_allow_html=True)
    else:
        st.markdown(f'<div class="risk-low"><h3>✅ 低リスク ({result["risk_score"]}/100)</h3></div>', unsafe_allow_html=True)
    
    st.progress(result['risk_score'] / 100)
    
    col_a, col_b = st.columns(2)
    with col_a:
        st.subheader("⚠️ 警告")
        if result['warnings']:
            for warning in result['warnings']:
                st.warning(warning)
        else:
            st.success("特に問題は検出されませんでした")
    
    with col_b:
        st.subheader("📋 詳細情報")
        for detail in result['details']:
            st.text(detail)

# ヘッダー
st.markdown("""
<div class="main-header">
    <h1>🔒 統合セキュリティチェッカー</h1>
    <p>詐欺・フィッシング対策のための包括的なセキュリティツール</p>
</div>
""", unsafe_allow_html=True)

# サイドバー
with st.sidebar:
    st.header("⚙️ 設定")
    
    if not GEMINI_AVAILABLE:
        st.warning("⚠️ Gemini APIを使用するには: pip install google-generativeai")
    
    api_key = st.text_input(
        "Gemini APIキー（オプション）",
        type="password",
        help="AI分析を使用する場合は入力してください"
    )
    
    st.markdown("---")
    st.markdown("""
    ### 📝 主な機能
    - 🔍 URLセキュリティチェック
    - 📧 メール内容分析
    - 🎣 フィッシングクイズ
    - 📢 詐欺サイト通報
    - ⚠️ 脅威情報データベース
    
    ### 📞 相談先
    - 消費者ホットライン: 188
    - 警察相談専用電話: #9110
    """)

# メインタブ
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "🔍 URLチェック", 
    "📧 メールチェック", 
    "🎣 クイズで学ぶ",
    "📢 通報・共有", 
    "⚠️ 脅威情報"
])

# タブ1: URLチェック
with tab1:
    st.header("🔍 URL安全性チェック")
    
    url_input = st.text_input("チェックするURLを入力", placeholder="https://example.com")
    
    col1, col2 = st.columns(2)
    with col1:
        local_check = st.button("🔍 ローカル分析", type="primary", use_container_width=True)
    with col2:
        ai_check = st.button("🤖 AI分析", use_container_width=True, disabled=not api_key)
    
    if local_check and url_input:
        with st.spinner("🔍 分析中..."):
            result = analyze_url_local(url_input)
            st.markdown("---")
            display_result(result)
    
    if ai_check and url_input and api_key:
        with st.spinner("🤖 AIが分析中..."):
            prompt = f"""以下のURLがフィッシング詐欺サイトである可能性を分析してください。
URL: {url_input}

以下の形式でJSON形式で回答してください：
{{
  "risk_level": "high/medium/low",
  "risk_score": 0-100の数値,
  "indicators": ["疑わしい点のリスト"],
  "recommendation": "ユーザーへの推奨アクション",
  "summary": "分析結果の簡潔な要約"
}}"""
            ai_result = analyze_with_gemini(prompt, api_key)
            
            if ai_result:
                st.markdown("---")
                st.subheader("🤖 AI分析結果")
                st.info(ai_result.get('summary', '分析結果'))
                
                if ai_result.get('indicators'):
                    st.subheader("🔍 検出された疑わしい点")
                    for indicator in ai_result['indicators']:
                        st.markdown(f"- {indicator}")

# タブ2: メールチェック
with tab2:
    st.header("📧 メール内容チェック")
    
    email_input = st.text_area(
        "メール本文を入力",
        placeholder="メールの内容を貼り付けてください",
        height=200
    )
    
    col1, col2 = st.columns(2)
    with col1:
        email_local = st.button("🔍 ローカル分析（メール）", type="primary", use_container_width=True)
    with col2:
        email_ai = st.button("🤖 AI分析（メール）", use_container_width=True, disabled=not api_key)
    
    if email_local and email_input:
        with st.spinner("🔍 分析中..."):
            result = analyze_email_local(email_input)
            st.markdown("---")
            display_result(result)
    
    if email_ai and email_input and api_key:
        with st.spinner("🤖 AIが分析中..."):
            prompt = f"""以下のメール内容がフィッシング詐欺である可能性を分析してください。
メール内容:
{email_input}

以下の形式でJSON形式で回答してください：
{{
  "risk_level": "high/medium/low",
  "risk_score": 0-100の数値,
  "indicators": ["疑わしい点のリスト"],
  "recommendation": "ユーザーへの推奨アクション",
  "summary": "分析結果の簡潔な要約"
}}"""
            ai_result = analyze_with_gemini(prompt, api_key)
            
            if ai_result:
                st.markdown("---")
                st.subheader("🤖 AI分析結果")
                st.info(ai_result.get('summary', '分析結果'))

# タブ3: クイズ
with tab3:
    st.header("🎣 フィッシングメールを見抜け！クイズ")
    
    if st.session_state.quiz_index < len(quiz_samples):
        quiz = quiz_samples[st.session_state.quiz_index]
        
        st.subheader(f"✉️ 件名: {quiz['subject']}")
        st.code(quiz['content'], language='text')
        
        if not st.session_state.answered:
            col1, col2 = st.columns(2)
            with col1:
                if st.button("🚨 フィッシングメールだと思う"):
                    st.session_state.answered = True
                    if quiz["is_phishing"]:
                        st.success("✅ 正解です！")
                        st.session_state.score += 1
                    else:
                        st.error("❌ 不正解")
                    st.info(f"💡 解説: {quiz['explanation']}")
            
            with col2:
                if st.button("✅ 安全なメールだと思う"):
                    st.session_state.answered = True
                    if not quiz["is_phishing"]:
                        st.success("✅ 正解です！")
                        st.session_state.score += 1
                    else:
                        st.error("❌ 不正解")
                    st.info(f"💡 解説: {quiz['explanation']}")
        else:
            st.info(f"💡 解説: {quiz['explanation']}")
            if st.button("➡️ 次へ"):
                st.session_state.quiz_index += 1
                st.session_state.answered = False
                st.rerun()
    else:
        st.success(f"🎉 クイズ終了！スコア: {st.session_state.score} / {len(quiz_samples)}")
        if st.button("🔄 もう一度挑戦"):
            st.session_state.quiz_index = 0
            st.session_state.score = 0
            st.session_state.answered = False
            st.rerun()

# タブ4: 通報
with tab4:
    st.header("📢 怪しいサイト・メールを通報")
    
    with st.form("report_form"):
        report_url = st.text_input("URL", placeholder="https://suspicious-site.com")
        report_detail = st.text_area("詳細情報", placeholder="詐欺の疑いがある理由を説明してください")
        submitted = st.form_submit_button("📢 通報する", type="primary")
        
        if submitted and report_url:
            report = {
                "url": report_url,
                "detail": report_detail,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            st.session_state.reported_sites.append(report)
            
            # ドメインをデータベースに追加
            domain = urlparse(report_url).netloc
            if domain and domain not in st.session_state.threat_database["dangerous_domains"]:
                st.session_state.threat_database["dangerous_domains"].append(domain)
            
            st.success("✅ 通報ありがとうございます！")
    
    st.markdown("---")
    st.subheader("📋 最近の通報")
    
    if st.session_state.reported_sites:
        for report in reversed(st.session_state.reported_sites[-5:]):
            with st.expander(f"🚨 {report['url'][:50]}... ({report['timestamp']})"):
                st.text(f"URL: {report['url']}")
                st.text(f"詳細: {report['detail']}")
    else:
        st.info("まだ通報はありません")

# タブ5: 脅威情報
with tab5:
    st.header("⚠️ 脅威情報データベース")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("🚫 危険なドメイン")
        for domain in st.session_state.threat_database["dangerous_domains"]:
            st.markdown(f'<div class="threat-item">{domain}</div>', unsafe_allow_html=True)
    
    with col2:
        st.subheader("🔍 疑わしいキーワード")
        for keyword in st.session_state.threat_database["suspicious_keywords"][:10]:
            st.markdown(f'<div class="threat-item">{keyword}</div>', unsafe_allow_html=True)

# フッター
st.markdown("---")
st.markdown("""
<div style="text-align: center; color: #666; padding: 1rem;">
    <p>⚠️ このツールは補助的なものです。最終的な判断は慎重に行ってください。</p>
    <p>💡 ローカル分析は無料、AI分析にはGemini APIキーが必要です</p>
</div>
""", unsafe_allow_html=True)