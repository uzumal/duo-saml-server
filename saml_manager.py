# saml_manager.py - SAML認証管理（Duo対応版）

import base64
import urllib.parse
import zlib
from datetime import datetime, timezone
import secrets
import uuid
import logging
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)

class SAMLManager:
    """SAML認証管理（Duo対応版）"""

    def __init__(self, db_manager):
        self.db_manager = db_manager

    def get_saml_settings(self) -> Optional[Dict]:
        """SAML設定取得"""
        config = self.db_manager.load_saml_config()
        if not config:
            logger.error("SAML設定が見つかりません")
            return None

        settings = {
            "sp": {
                "entityId": config['sp_entity_id'],
                "assertionConsumerService": {
                    "url": config['sp_acs_url'],
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                },
                "singleLogoutService": {
                    "url": config.get('sp_sls_url', ''),
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                },
                "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
            },
            "idp": {
                "entityId": config['entity_id'],
                "singleSignOnService": {
                    "url": config['sso_url'],
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                },
                "singleLogoutService": {
                    "url": config.get('slo_url', ''),
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                },
                "x509cert": config['x509_cert']
            }
        }
        
        logger.info("SAML設定取得完了")
        return settings

    def generate_sp_metadata(self) -> str:
        """Service Provider メタデータ生成"""
        config = self.db_manager.load_saml_config()
        if not config:
            logger.error("メタデータ生成失敗: SAML設定なし")
            return ""

        metadata_template = f"""<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                     entityID="{config['sp_entity_id']}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true"
                      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:AssertionConsumerService
        Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        Location="{config['sp_acs_url']}"
        index="1" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"""

        logger.info("SPメタデータ生成完了")
        return metadata_template

    def create_auth_request(self) -> Tuple[str, str]:
        """SAML認証リクエスト生成（Duo標準対応版）"""
        logger.info("SAML AuthnRequest生成開始 - Duo標準対応版")
        
        settings = self.get_saml_settings()
        if not settings:
            raise Exception("SAML設定が見つかりません")

        # リクエストID生成
        request_id = f"_{uuid.uuid4().hex}"
        logger.info(f"Request ID生成: {request_id}")

        # タイムスタンプ生成
        issue_instant = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
        logger.info(f"IssueInstant: {issue_instant}")

        # 標準的なAuthNRequest（XMLヘッダー付き）
        auth_request = f"""<?xml version="1.0" encoding="UTF-8"?>
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{request_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{settings['idp']['singleSignOnService']['url']}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="{settings['sp']['assertionConsumerService']['url']}">
<saml:Issuer>{settings['sp']['entityId']}</saml:Issuer>
</samlp:AuthnRequest>"""

        logger.debug(f"生成されたAuthnRequest XML: {auth_request}")

        try:
            # 方法1: 標準Base64エンコード（Deflate圧縮なし）
            auth_request_bytes = auth_request.encode('utf-8')
            encoded_request = base64.b64encode(auth_request_bytes).decode('ascii')
            
            logger.debug(f"Base64エンコード完了 (長さ: {len(encoded_request)})")
            
            # 方法2: Deflate圧縮 + Base64（SAML標準の別パターン）
            compressed = zlib.compress(auth_request_bytes)[2:-4]  # Deflate形式（zlib形式からヘッダ・トレーラを除去）
            encoded_compressed = base64.b64encode(compressed).decode('ascii')
            
            logger.debug(f"圧縮+Base64エンコード完了 (長さ: {len(encoded_compressed)})")
            
            # Duoは通常、圧縮なしの標準Base64を期待
            final_encoded = encoded_request
            
            # URLエンコード（最小限に）
            url_encoded_request = urllib.parse.quote(final_encoded, safe='')
            
            logger.debug(f"URLエンコード完了 (長さ: {len(url_encoded_request)})")
            
        except Exception as e:
            logger.error(f"エンコーディングエラー: {e}")
            raise

        # リダイレクトURL生成
        redirect_url = f"{settings['idp']['singleSignOnService']['url']}?SAMLRequest={url_encoded_request}"
        
        logger.info(f"リダイレクトURL生成完了 (長さ: {len(redirect_url)})")
        logger.debug(f"完全なリダイレクトURL: {redirect_url}")
        
        return redirect_url, request_id

    def create_auth_request_alternative(self) -> Tuple[str, str]:
        """代替のSAML認証リクエスト生成（圧縮版）"""
        logger.info("SAML AuthnRequest生成 - 圧縮版")
        
        settings = self.get_saml_settings()
        if not settings:
            raise Exception("SAML設定が見つかりません")

        request_id = f"_{uuid.uuid4().hex}"
        issue_instant = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')

        # 最小限のAuthNRequest
        auth_request = f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{request_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{settings["idp"]["singleSignOnService"]["url"]}" AssertionConsumerServiceURL="{settings["sp"]["assertionConsumerService"]["url"]}"><saml:Issuer>{settings["sp"]["entityId"]}</saml:Issuer></samlp:AuthnRequest>'

        try:
            # Deflate圧縮 + Base64（一部のSAML実装で使用）
            auth_request_bytes = auth_request.encode('utf-8')
            compressed = zlib.compress(auth_request_bytes)[2:-4]  # Deflate形式
            encoded_request = base64.b64encode(compressed).decode('ascii')
            
            # URLエンコード
            url_encoded_request = urllib.parse.quote(encoded_request, safe='')
            
        except Exception as e:
            logger.error(f"圧縮エンコーディングエラー: {e}")
            raise

        # リダイレクトURL生成
        redirect_url = f"{settings['idp']['singleSignOnService']['url']}?SAMLRequest={url_encoded_request}"
        
        logger.info("圧縮版リダイレクトURL生成完了")
        return redirect_url, request_id

    def create_auth_request_simple(self) -> Tuple[str, str]:
        """最もシンプルなSAML認証リクエスト生成（URLエンコードなし）"""
        logger.info("シンプルSAML AuthnRequest生成")
        
        settings = self.get_saml_settings()
        if not settings:
            raise Exception("SAML設定が見つかりません")

        request_id = f"_{uuid.uuid4().hex}"
        issue_instant = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')

        # 最小限のAuthNRequest（XMLヘッダーなし、改行なし）
        auth_request = f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{request_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{settings["idp"]["singleSignOnService"]["url"]}" AssertionConsumerServiceURL="{settings["sp"]["assertionConsumerService"]["url"]}"><saml:Issuer>{settings["sp"]["entityId"]}</saml:Issuer></samlp:AuthnRequest>'

        logger.debug(f"シンプルAuthRequest: {auth_request}")

        try:
            # 標準Base64エンコードのみ（URLエンコードなし）
            auth_request_bytes = auth_request.encode('utf-8')
            encoded_request = base64.b64encode(auth_request_bytes).decode('ascii')
            
            logger.debug(f"シンプルBase64エンコード完了 (長さ: {len(encoded_request)})")
            
        except Exception as e:
            logger.error(f"シンプルエンコーディングエラー: {e}")
            raise

        # リダイレクトURL生成（URLエンコードなし）
        redirect_url = f"{settings['idp']['singleSignOnService']['url']}?SAMLRequest={encoded_request}"
        
        logger.info(f"シンプルリダイレクトURL生成完了")
        return redirect_url, request_id

    def create_auth_request_deflate_only(self) -> Tuple[str, str]:
        """Deflate圧縮のみのSAML認証リクエスト生成"""
        logger.info("Deflate圧縮のみSAML AuthnRequest生成")
        
        settings = self.get_saml_settings()
        if not settings:
            raise Exception("SAML設定が見つかりません")

        request_id = f"_{uuid.uuid4().hex}"
        issue_instant = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')

        # 最小限のAuthNRequest
        auth_request = f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{request_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{settings["idp"]["singleSignOnService"]["url"]}" AssertionConsumerServiceURL="{settings["sp"]["assertionConsumerService"]["url"]}"><saml:Issuer>{settings["sp"]["entityId"]}</saml:Issuer></samlp:AuthnRequest>'

        try:
            # Deflate圧縮のみ（Base64なし）
            auth_request_bytes = auth_request.encode('utf-8')
            compressed = zlib.compress(auth_request_bytes)
            
            # Base64エンコード
            encoded_request = base64.b64encode(compressed).decode('ascii')
            
            # URLエンコード
            url_encoded_request = urllib.parse.quote(encoded_request, safe='')
            
            logger.debug(f"Deflate+Base64エンコード完了 (長さ: {len(url_encoded_request)})")
            
        except Exception as e:
            logger.error(f"Deflateエンコーディングエラー: {e}")
            raise

        # リダイレクトURL生成
        redirect_url = f"{settings['idp']['singleSignOnService']['url']}?SAMLRequest={url_encoded_request}"
        
        logger.info(f"DeflateリダイレクトURL生成完了")
        return redirect_url, request_id

    @staticmethod
    def safe_base64_decode(encoded_str: str) -> str:
        """Base64デコード（パディング自動調整）"""
        # URLデコード
        decoded_str = encoded_str.replace('%2B', '+').replace('%2F', '/').replace('%3D', '=')
        
        # パディング調整
        padding_needed = (4 - len(decoded_str) % 4) % 4
        if padding_needed:
            decoded_str += '=' * padding_needed
        
        # Base64デコード
        return base64.b64decode(decoded_str).decode('utf-8')