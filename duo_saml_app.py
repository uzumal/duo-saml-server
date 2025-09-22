#!/usr/bin/env python3
"""
Duo SAML認証テスト用アプリケーション（エンコーディング修正版）
Streamlit + python3-saml + SQLite
"""

import streamlit as st
import sqlite3
import json
import base64
import xml.etree.ElementTree as ET
from urllib.parse import urlparse, parse_qs, quote_plus
import requests
import os
import ssl
import subprocess
from datetime import datetime, timezone, timedelta
import logging
from typing import Dict, Optional, Tuple
import secrets
import hashlib
import uuid
import urllib.parse

# SAMLライブラリ
try:
    from onelogin.saml2.auth import OneLogin_Saml2_Auth
    from onelogin.saml2.settings import OneLogin_Saml2_Settings
    from onelogin.saml2.utils import OneLogin_Saml2_Utils
except ImportError:
    st.error("python3-saml ライブラリが必要です: pip install python3-saml")
    st.stop()

# 簡潔なログ設定（現在のディレクトリベース）
import os
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
logging.basicConfig(
    level=logging.WARNING,  # WARNING以上のみ出力
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(CURRENT_DIR, 'debug.log'))
    ]
)
logger = logging.getLogger(__name__)

# SAML Response Handler
from saml_response_handler import start_saml_server

# 定数（現在のディレクトリベース）
DB_PATH = os.path.join(CURRENT_DIR, "duo_saml.db")
CERT_DIR = os.path.join(CURRENT_DIR, "certs")
BASE_URL = "https://10.71.147.172:8443"
ACS_PORT = 8443  # Streamlitと同じポートに変更
ADMIN_PASSWORD = "admin123"

# SSL証明書パス（ACSサーバー用）
ACS_CERT_FILE = os.path.join(CERT_DIR, "server.crt")
ACS_KEY_FILE = os.path.join(CERT_DIR, "server.key")

class DatabaseManager:
    """SQLite データベース管理"""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.init_db()

    def init_db(self):
        """データベース初期化"""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)

        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS saml_config (
                id INTEGER PRIMARY KEY,
                entity_id TEXT NOT NULL,
                sso_url TEXT NOT NULL,
                slo_url TEXT,
                x509_cert TEXT NOT NULL,
                sp_entity_id TEXT NOT NULL,
                sp_acs_url TEXT NOT NULL,
                sp_sls_url TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """)

            conn.execute("""
            CREATE TABLE IF NOT EXISTS auth_sessions (
                id INTEGER PRIMARY KEY,
                session_id TEXT UNIQUE NOT NULL,
                user_email TEXT,
                user_attributes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP
            )
            """)

    def save_saml_config(self, config: Dict) -> bool:
        """SAML設定保存"""
        try:
            logger.info(f"SAML設定保存開始: {config.keys()}")
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("DELETE FROM saml_config")
                conn.execute("""
                INSERT INTO saml_config
                (entity_id, sso_url, slo_url, x509_cert, sp_entity_id, sp_acs_url, sp_sls_url)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    config['entity_id'],
                    config['sso_url'],
                    config.get('slo_url', ''),
                    config['x509_cert'],
                    config['sp_entity_id'],
                    config['sp_acs_url'],
                    config.get('sp_sls_url', '')
                ))
                logger.info("SAML設定保存完了")
                return True
        except Exception as e:
            logger.error(f"設定保存エラー: {e}")
            return False

    def load_saml_config(self) -> Optional[Dict]:
        """SAML設定読み込み"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute("SELECT * FROM saml_config ORDER BY id DESC LIMIT 1")
                row = cursor.fetchone()

                if row:
                    config = {
                        'entity_id': row[1],
                        'sso_url': row[2],
                        'slo_url': row[3],
                        'x509_cert': row[4],
                        'sp_entity_id': row[5],
                        'sp_acs_url': row[6],
                        'sp_sls_url': row[7]
                    }
                    logger.info(f"SAML設定読み込み完了: {config.keys()}")
                    return config
                logger.warning("SAML設定が見つかりません")
                return None
        except Exception as e:
            logger.error(f"設定読み込みエラー: {e}")
            return None

    def save_auth_session(self, session_id: str, user_email: str, user_attributes: Dict):
        """認証セッション保存"""
        try:
            logger.info(f"認証セッション保存: {session_id}, {user_email}")
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                INSERT OR REPLACE INTO auth_sessions
                (session_id, user_email, user_attributes, expires_at)
                VALUES (?, ?, ?, datetime('now', '+1 hour'))
                """, (session_id, user_email, json.dumps(user_attributes)))
        except Exception as e:
            logger.error(f"セッション保存エラー: {e}")

class CertificateManager:
    """SSL証明書管理"""

    def __init__(self, cert_dir: str):
        self.cert_dir = cert_dir
        self.cert_file = os.path.join(cert_dir, "server.crt")
        self.key_file = os.path.join(cert_dir, "server.key")

    def generate_self_signed_cert(self) -> bool:
        """自己署名証明書生成"""
        try:
            logger.info("自己署名証明書生成開始")
            os.makedirs(self.cert_dir, exist_ok=True)

            cmd = [
                "openssl", "req", "-x509", "-newkey", "rsa:4096",
                "-keyout", self.key_file,
                "-out", self.cert_file,
                "-days", "365", "-nodes",
                "-subj", "/C=JP/ST=Tokyo/L=Tokyo/O=DuoTest/CN=10.71.147.172"
            ]

            result = subprocess.run(cmd, capture_output=True, text=True)

            if result.returncode == 0:
                logger.info("自己署名証明書生成成功")
                return True
            else:
                logger.error(f"証明書生成失敗: {result.stderr}")
                return False

        except Exception as e:
            logger.error(f"証明書生成エラー: {e}")
            return False

    def cert_exists(self) -> bool:
        """証明書存在確認"""
        exists = os.path.exists(self.cert_file) and os.path.exists(self.key_file)
        logger.info(f"証明書存在確認: {exists}")
        return exists

import time

def check_saml_authentication():
    """サーバーからのSAML認証結果をチェック（強化版）"""
    # URLパラメータで認証成功をチェック
    query_params = st.query_params
    if 'auth_success' in query_params:
        user_email = query_params.get('user', 'unknown@example.com')
        
        # セッションに認証情報を設定
        st.session_state.authenticated = True
        st.session_state.user_info = {
            "Email": user_email,
            "Name": user_email.split('@')[0],
            "AuthMethod": "Duo SAML",
            "LoginTime": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "Attributes": {"AuthSource": "URL Parameter"}
        }
        
        logger.info(f"URLパラメータから認証成功を検出: {user_email}")
        
        # URLパラメータをクリア
        st.query_params.clear()
        st.rerun()
    
    # SAML Response Handlerからの結果チェック
    if 'saml_handler' in st.session_state:
        latest_response = st.session_state.saml_handler.get_latest_response(clear=True)
        
        if latest_response and latest_response['success']:
            # 認証成功時の処理
            st.session_state.authenticated = True
            st.session_state.user_info = {
                "Email": latest_response['user_email'],
                "Name": latest_response['user_name'] or latest_response['user_email'].split('@')[0],
                "AuthMethod": "Duo SAML",
                "LoginTime": latest_response['timestamp'],
                "Attributes": latest_response['attributes']
            }
            
            # 認証フラグをリセット
            if 'auth_redirect_started' in st.session_state:
                del st.session_state.auth_redirect_started
            
            logger.info(f"SAML認証成功: {latest_response['user_email']}")
            
            # 成功メッセージを表示
            st.success("🎉 認証が成功しました！")
            st.balloons()  # お祝いアニメーション
            
            # ページを更新して認証後の画面を表示
            time.sleep(1)
            st.rerun()
            
        elif latest_response and not latest_response['success']:
            # 認証失敗時の処理
            st.error(f"😫 認証に失敗しました: {latest_response['errors']}")
            logger.warning(f"SAML認証失敗: {latest_response['errors']}")
            
            # 失敗フラグをリセット
            if 'auth_redirect_started' in st.session_state:
                del st.session_state.auth_redirect_started
                
    # JavaScriptでのメッセージリスナーとlocalStorageチェック
    st.markdown("""
    <script>
    // localStorageから認証結果をチェック
    function checkAuthResult() {
        try {
            const authResult = localStorage.getItem('saml_auth_result');
            if (authResult) {
                console.log('localStorageから認証結果を発見:', authResult);
                localStorage.removeItem('saml_auth_result');
                
                // 認証成功を検知したらページをリロード
                setTimeout(() => {
                    // URLパラメータで認証成功を通知
                    const url = new URL(window.location);
                    url.searchParams.set('auth_success', 'true');
                    window.location.href = url.toString();
                }, 500);
            }
        } catch (e) {
            console.log('localStorageチェックエラー:', e);
        }
    }
    
    // メッセージリスナー
    window.addEventListener('message', function(event) {
        console.log('メッセージ受信:', event.data);
        if (event.data && event.data.type === 'saml_auth_success') {
            console.log('認証成功メッセージを受信:', event.data);
            
            // 認証情報をlocalStorageに保存
            try {
                localStorage.setItem('saml_auth_result', JSON.stringify(event.data));
            } catch (e) {
                console.log('localStorage保存失敗:', e);
            }
            
            // ページをリロード
            setTimeout(() => {
                const url = new URL(window.location);
                url.searchParams.set('auth_success', 'true');
                window.location.href = url.toString();
            }, 500);
        }
    });
    
    // ページ読み込み時にlocalStorageをチェック
    checkAuthResult();
    
    // 定期的にlocalStorageをチェック（5秒間隔）
    setInterval(checkAuthResult, 5000);
    </script>
    """, unsafe_allow_html=True)

def init_session_state():
    """セッション状態初期化"""
    if 'authenticated' not in st.session_state:
        st.session_state.authenticated = False
    if 'user_info' not in st.session_state:
        st.session_state.user_info = {}
    if 'admin_logged_in' not in st.session_state:
        st.session_state.admin_logged_in = False

def admin_login():
    """管理者ログイン"""
    st.sidebar.header("管理者ログイン")

    if st.session_state.admin_logged_in:
        st.sidebar.success("管理者としてログイン中")
        if st.sidebar.button("ログアウト"):
            st.session_state.admin_logged_in = False
            st.rerun()
        return True

    password = st.sidebar.text_input("パスワード", type="password")
    if st.sidebar.button("ログイン"):
        if password == ADMIN_PASSWORD:
            st.session_state.admin_logged_in = True
            logger.info("管理者ログイン成功")
            st.rerun()
        else:
            logger.warning("管理者ログイン失敗")
            st.sidebar.error("パスワードが間違っています")

    return False

def admin_page():
    """管理者ページ"""
    st.title("Duo SAML 管理者ページ")

    # SAMLManagerをインポート
    from saml_manager import SAMLManager
    
    db_manager = DatabaseManager(DB_PATH)
    saml_manager = SAMLManager(db_manager)

    # 既存設定読み込み
    existing_config = db_manager.load_saml_config()

    st.header("SAML Identity Provider 設定")

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Duo IdP 設定")
        entity_id = st.text_input(
            "Entity ID",
            value=existing_config.get('entity_id', '') if existing_config else '',
            help="DuoのEntity ID（例: https://sso-xxxxx.sso.duosecurity.com）"
        )

        sso_url = st.text_input(
            "Single Sign-On URL",
            value=existing_config.get('sso_url', '') if existing_config else '',
            help="DuoのSSO URL"
        )

        x509_cert = st.text_area(
            "X.509 Certificate",
            value=existing_config.get('x509_cert', '') if existing_config else '',
            height=200,
            help="Duoの公開鍵証明書（BEGIN/END CERTIFICATE行は除く）"
        )

    with col2:
        st.subheader("Service Provider 設定")
        sp_entity_id = st.text_input(
            "SP Entity ID",
            value=existing_config.get('sp_entity_id', f"{BASE_URL}/metadata") if existing_config else f"{BASE_URL}/metadata",
            help="このアプリケーションのEntity ID"
        )

        sp_acs_url = st.text_input(
            "Assertion Consumer Service URL",
            value="https://10.71.147.172:8445/acs",  # ポート8445を維持
            help="SAML Responseを受信するURL"
        )

    if st.button("設定保存", type="primary"):
        if all([entity_id, sso_url, x509_cert, sp_entity_id, sp_acs_url]):
            config = {
                'entity_id': entity_id,
                'sso_url': sso_url,
                'x509_cert': x509_cert,
                'sp_entity_id': sp_entity_id,
                'sp_acs_url': sp_acs_url
            }

            logger.info(f"設定保存試行: {config.keys()}")
            logger.info(f"ACS URL確認: {sp_acs_url}")
            if db_manager.save_saml_config(config):
                st.success("設定を保存しました！")
                st.rerun()
            else:
                st.error("設定の保存に失敗しました")
        else:
            st.error("すべての必須項目を入力してください")
    
    # デバッグ用: 設定リセットボタン
    st.header("🔧 デバッグツール")
    col1, col2 = st.columns(2)
    
    with col1:
        if st.button("🗑️ SAML設定をリセット", type="secondary"):
            try:
                import sqlite3
                with sqlite3.connect(DB_PATH) as conn:
                    conn.execute("DELETE FROM saml_config")
                st.success("設定をリセットしました")
                st.rerun()
            except Exception as e:
                st.error(f"リセット失敗: {e}")
    
    with col2:
        if st.button("🔍 現在の設定を表示", type="secondary"):
            current_config = db_manager.load_saml_config()
            if current_config:
                st.json(current_config)
            else:
                st.info("設定がありません")

    # メタデータ表示
    if existing_config:
        st.header("Service Provider メタデータ")
        metadata = saml_manager.generate_sp_metadata()

        col1, col2 = st.columns([3, 1])
        with col1:
            st.code(metadata, language="xml")
        with col2:
            st.download_button(
                "メタデータダウンロード",
                metadata,
                file_name="sp_metadata.xml",
                mime="application/xml"
            )

        st.info("このメタデータをDuo管理画面にアップロードしてください")

def user_page():
    """ユーザーページ（詳細ログ付き）"""
    st.title("Duo SAML 認証テスト")

    # SAMLManagerをインポート
    from saml_manager import SAMLManager
    
    db_manager = DatabaseManager(DB_PATH)
    saml_manager = SAMLManager(db_manager)

    # 設定確認
    config = db_manager.load_saml_config()
    if not config:
        st.error("SAML設定が見つかりません。管理者ページで設定を行ってください。")
        logger.error("ユーザーページアクセス: SAML設定なし")
        return

    logger.info("ユーザーページアクセス: SAML設定あり")

    # 認証状態表示
    if st.session_state.authenticated:
        st.success("認証済み")

        col1, col2 = st.columns(2)
        with col1:
            st.subheader("ユーザー情報")
            for key, value in st.session_state.user_info.items():
                st.write(f"**{key}:** {value}")

        with col2:
            st.subheader("セッション情報")
            st.write(f"**ログイン時刻:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        if st.button("ログアウト"):
            logger.info("ユーザーログアウト")
            st.session_state.authenticated = False
            st.session_state.user_info = {}
            st.rerun()

    else:
        st.info("Duo SAML認証を開始してください")

        if st.button("Duo認証開始", type="primary"):
            try:
                logger.info("=== Duo認証開始ボタンクリック ===")
                
                # 圧縮方式を使用（成功確認済み）
                redirect_url, request_id = saml_manager.create_auth_request_alternative()
                
                # 簡潔なデバッグ情報表示
                st.write("**認証情報:**")
                st.write(f"**Request ID:** {request_id}")
                st.write(f"**URL長さ:** {len(redirect_url)} 文字")
                
                # 手動リンク（同一タブ）を目立つように表示
                st.markdown(f"""
                <div style="text-align: center; margin: 30px 0; padding: 20px; 
                            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                            border-radius: 15px; color: white;">
                    <h2>🚀 Duo認証に進んでください</h2>
                    <p>以下のボタンをクリックしてDuo認証を完了してください。</p>
                    <a href="{redirect_url}" 
                       style="display: inline-block; padding: 15px 30px; 
                              background-color: #4CAF50; color: white; 
                              text-decoration: none; border-radius: 10px; 
                              font-weight: bold; font-size: 18px;
                              box-shadow: 0 4px 8px rgba(0,0,0,0.3);
                              margin: 10px;">
                        🔐 Duo認証を開始
                    </a>
                </div>
                """, unsafe_allow_html=True)

                st.info("ℹ️ 認証完了後、ブラウザの「戻る」ボタンでこのページに戻ってください。")
                logger.info(f"手動リンク表示: {redirect_url[:100]}...")

            except Exception as e:
                error_msg = f"認証リクエスト生成エラー: {e}"
                st.error(error_msg)
                logger.error(error_msg)

        # 複数方式のテストボタン（デバッグ用）
        with st.expander("デバッグ: 異なるエンコーディング方式でのテスト"):
            col1, col2, col3 = st.columns(3)
            
            with col1:
                if st.button("シンプル方式", type="secondary"):
                    try:
                        redirect_url, request_id = saml_manager.create_auth_request_simple()
                        st.write(f"**シンプル方式URL (長さ: {len(redirect_url)}):**")
                        st.markdown(f'<a href="{redirect_url}" style="padding: 5px 10px; background-color: #ff6b6b; color: white; text-decoration: none; border-radius: 3px;">シンプル方式で認証</a>', unsafe_allow_html=True)
                    except Exception as e:
                        st.error(f"シンプル方式エラー: {e}")

            with col2:
                if st.button("圧縮方式", type="secondary"):
                    try:
                        redirect_url, request_id = saml_manager.create_auth_request_alternative()
                        st.write(f"**圧縮方式URL (長さ: {len(redirect_url)}):**")
                        st.markdown(f'<a href="{redirect_url}" style="padding: 5px 10px; background-color: #4ecdc4; color: white; text-decoration: none; border-radius: 3px;">圧縮方式で認証</a>', unsafe_allow_html=True)
                    except Exception as e:
                        st.error(f"圧縮方式エラー: {e}")

            with col3:
                if st.button("Deflate方式", type="secondary"):
                    try:
                        redirect_url, request_id = saml_manager.create_auth_request_deflate_only()
                        st.write(f"**Deflate方式URL (長さ: {len(redirect_url)}):**")
                        st.markdown(f'<a href="{redirect_url}" style="padding: 5px 10px; background-color: #45b7d1; color: white; text-decoration: none; border-radius: 3px;">Deflate方式で認証</a>', unsafe_allow_html=True)
                    except Exception as e:
                        st.error(f"Deflate方式エラー: {e}")
            
            st.write("- **シンプル方式**: Base64エンコードのみ（URLエンコードなし）")
            st.write("- **圧縮方式**: Deflateヘッダー除去 + Base64 + URLエンコード")
            st.write("- **Deflate方式**: 標準Deflate圧縮 + Base64 + URLエンコード")

def test_page():
    """テストページ"""
    st.title("SAML設定テスト")

    db_manager = DatabaseManager(DB_PATH)
    config = db_manager.load_saml_config()

    if not config:
        st.error("SAML設定が見つかりません。管理者ページで設定を行ってください。")
        return

    st.header("設定検証テスト")

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("基本設定確認")
        st.write("**Entity ID:**", config['entity_id'])
        st.write("**SSO URL:**", config['sso_url'])
        st.write("**SP Entity ID:**", config['sp_entity_id'])
        st.write("**ACS URL:**", config['sp_acs_url'])

        if st.button("接続テスト実行"):
            try:
                from duo_config_validator import DuoConfigValidator
                validator = DuoConfigValidator()
                sso_result = validator.validate_duo_sso_url(config['sso_url'])

                if sso_result['valid']:
                    st.success("URL形式正常")
                else:
                    st.error("URL形式エラー")

                if sso_result['reachable']:
                    st.success("接続可能")
                else:
                    st.error("接続不可")

                if sso_result['ssl_valid']:
                    st.success("SSL証明書正常")
                else:
                    st.error("SSL証明書エラー")

                for error in sso_result['errors']:
                    st.warning(f"警告: {error}")

            except Exception as e:
                st.error(f"接続テストエラー: {e}")

    with col2:
        st.subheader("証明書検証")

        if st.button("X.509証明書検証"):
            try:
                from duo_config_validator import DuoConfigValidator
                validator = DuoConfigValidator()
                cert_result = validator.validate_x509_certificate(config['x509_cert'])

                if cert_result['valid']:
                    st.success("証明書形式正常")
                else:
                    st.error("証明書形式エラー")

                if cert_result['expired']:
                    st.error("証明書期限切れ")
                elif cert_result['expired'] is False:
                    st.success("証明書有効期限内")

                if cert_result['issuer']:
                    st.info(f"発行者: {cert_result['issuer']}")

                for error in cert_result['errors']:
                    st.warning(f"警告: {error}")

            except Exception as e:
                st.error(f"証明書検証エラー: {e}")

def main():
    """メイン関数"""
    st.set_page_config(
        page_title="Duo SAML Test",
        page_icon="🔐",
        layout="wide"
    )

    logger.info("アプリケーション開始")
    init_session_state()
    
    # Streamlit ACS処理を最初にチェック
    try:
        from streamlit_acs_handler import handle_acs_request
        if handle_acs_request():
            # ACS処理が成功した場合はここで終了
            return
    except Exception as e:
        logger.error(f"Streamlit ACS処理エラー: {e}")

    # データベースマネージャー初期化
    db_manager = DatabaseManager(DB_PATH)
    
    # Flask ACSブリッジサーバーを起動
    if 'flask_bridge' not in st.session_state:
        try:
            from flask_acs_bridge import start_flask_acs_bridge
            st.session_state.flask_bridge = start_flask_acs_bridge(db_manager)
            logger.info("Flask ACSブリッジサーバーを起動しました")
        except Exception as e:
            logger.error(f"Flask ACSブリッジ起動エラー: {e}")

    # サイドバーナビゲーション
    st.sidebar.title("Duo SAML Test")
    st.sidebar.info(f"ACSエンドポイント: https://10.71.147.172:8445/acs")
    
    # 認証状態チェック
    check_saml_authentication()

    is_admin = admin_login()

    if is_admin:
        page = st.sidebar.selectbox(
            "ページ選択",
            ["ユーザーページ", "管理者ページ", "テストページ"]
        )
    else:
        page = "ユーザーページ"

    # 証明書確認
    cert_manager = CertificateManager(CERT_DIR)
    if not cert_manager.cert_exists():
        if cert_manager.generate_self_signed_cert():
            st.sidebar.success("SSL証明書を生成しました")
        else:
            st.sidebar.warning("SSL証明書生成に失敗しました")
    
    # ACSサーバーは無効化（Flaskブリッジで処理）
    st.sidebar.success("✅ ACS: Flaskブリッジ処理")
    st.sidebar.info(f"🔗 ACS URL: https://10.71.147.172:8445/acs")

    # ページ表示
    if page == "管理者ページ" and is_admin:
        admin_page()
    elif page == "テストページ" and is_admin:
        test_page()
    else:
        user_page()

    # フッター
    st.sidebar.markdown("---")
    st.sidebar.markdown("**Duo SAML Test Application**")
    st.sidebar.markdown("Streamlit + python3-saml")

if __name__ == "__main__":
    main()