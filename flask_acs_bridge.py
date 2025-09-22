#!/usr/bin/env python3
"""
Streamlitと同じポート上でFlask ACSエンドポイントを提供
"""

import threading
import time
import logging
from flask import Flask, request, redirect
import xml.etree.ElementTree as ET
import base64
from datetime import datetime
import urllib.parse

logger = logging.getLogger(__name__)

class StreamlitFlaskBridge:
    """Streamlitと併用するFlaskサーバー"""
    
    def __init__(self, db_manager):
        self.db_manager = db_manager
        self.app = self.create_flask_app()
        
    def create_flask_app(self):
        """Flask ACSエンドポイント作成"""
        app = Flask(__name__)
        app.config['SECRET_KEY'] = 'duo-saml-bridge-key'
        
        @app.route('/acs', methods=['POST', 'GET'])
        def acs_endpoint():
            """ACSエンドポイント - Streamlitにリダイレクト"""
            if request.method == 'GET':
                # GETアクセス時はStreamlitにリダイレクト
                return redirect('https://10.71.147.172:8443')
            
            try:
                logger.info("Flask ACS: SAML Response受信")
                
                # SAML Response取得
                saml_response = request.form.get('SAMLResponse')
                if not saml_response:
                    logger.error("SAMLResponse パラメータが見つかりません")
                    return redirect('https://10.71.147.172:8443?error=no_saml_response')
                
                # SAML Responseを簡単に解析
                try:
                    saml_xml = base64.b64decode(saml_response).decode('utf-8')
                    root = ET.fromstring(saml_xml)
                    
                    # 名前空間定義
                    ns = {
                        'samlp': 'urn:oasis:names:tc:SAML:2.0:protocol',
                        'saml': 'urn:oasis:names:tc:SAML:2.0:assertion'
                    }
                    
                    # 認証成功確認
                    status = root.find('.//samlp:StatusCode', ns)
                    if status is not None and 'Success' in status.get('Value', ''):
                        # NameID（メールアドレス）抽出
                        name_id = root.find('.//saml:NameID', ns)
                        user_email = name_id.text if name_id is not None else 'unknown@example.com'
                        
                        logger.info(f"Flask ACS認証成功: {user_email}")
                        
                        # StreamlitにURLパラメータでリダイレクト
                        encoded_email = urllib.parse.quote(user_email)
                        return redirect(f'https://10.71.147.172:8443?auth_success=true&user={encoded_email}')
                    
                    else:
                        logger.warning("SAML認証失敗")
                        return redirect('https://10.71.147.172:8443?error=saml_auth_failed')
                        
                except Exception as e:
                    logger.error(f"SAML Response解析エラー: {e}")
                    return redirect('https://10.71.147.172:8443?error=saml_parse_error')
                    
            except Exception as e:
                logger.error(f"Flask ACS処理エラー: {e}")
                return redirect('https://10.71.147.172:8443?error=acs_error')
        
        return app
    
    def start_server(self, port=8445):  # 8443と競合しないポートを使用
        """Flaskサーバー開始"""
        def run_server():
            try:
                import os  # ここでインポート
                logger.info(f"Flask ACSブリッジサーバー開始: ポート {port}")
                
                # 証明書パスをサーバー上の実際のパスで指定
                cert_file = '/home/taktakeu/duo_saml/certs/server.crt'
                key_file = '/home/taktakeu/duo_saml/certs/server.key'
                
                if not os.path.exists(cert_file):
                    logger.error(f"証明書ファイルが見つかりません: {cert_file}")
                    # 現在のディレクトリの証明書も試してみる
                    current_dir = os.path.dirname(os.path.abspath(__file__))
                    cert_file = os.path.join(current_dir, 'certs', 'server.crt')
                    key_file = os.path.join(current_dir, 'certs', 'server.key')
                    
                    if not os.path.exists(cert_file):
                        logger.error(f"代替証明書ファイルも見つかりません: {cert_file}")
                        return
                
                logger.info(f"使用する証明書: {cert_file}")
                logger.info(f"使用する秘密鍵: {key_file}")
                
                self.app.run(
                    host='0.0.0.0',
                    port=port,
                    debug=False,
                    use_reloader=False,
                    ssl_context=(cert_file, key_file)
                )
            except Exception as e:
                logger.error(f"Flask ACSブリッジサーバー開始エラー: {e}")
        
        # バックグラウンドスレッドでサーバー開始
        server_thread = threading.Thread(target=run_server, daemon=True)
        server_thread.start()
        return server_thread

def start_flask_acs_bridge(db_manager):
    """簡単なFlask ACSブリッジ開始デバッグ版"""
    # 証明書ファイルの存在確認
    import os
    cert_paths_to_try = [
        '/home/taktakeu/duo_saml/certs/server.crt',
        os.path.join(os.path.dirname(__file__), 'certs', 'server.crt'),
        os.path.join(os.getcwd(), 'certs', 'server.crt')
    ]
    
    logger.info("=== 証明書ファイルの検索 ===")
    for cert_path in cert_paths_to_try:
        logger.info(f"チェック: {cert_path} - {'OK' if os.path.exists(cert_path) else 'NOT FOUND'}")
    
    logger.info(f"現在のディレクトリ: {os.getcwd()}")
    logger.info(f"スクリプトのディレクトリ: {os.path.dirname(__file__)}")
    
    bridge = StreamlitFlaskBridge(db_manager)
    thread = bridge.start_server(8445)
    time.sleep(2)  # サーバー起動待機
    return bridge
