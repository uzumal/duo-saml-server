# duo_config_validator.py - Duo設定検証ツール

import requests
import ssl
import socket
from urllib.parse import urlparse
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Dict, Any

class DuoConfigValidator:
    """Duo設定検証クラス"""

    @staticmethod
    def validate_duo_sso_url(sso_url: str) -> Dict[str, Any]:
        """Duo SSO URL検証"""
        result = {
            'valid': False,
            'reachable': False,
            'ssl_valid': False,
            'duo_service': False,
            'errors': []
        }

        try:
            # URL形式検証
            parsed = urlparse(sso_url)
            if not all([parsed.scheme, parsed.netloc]):
                result['errors'].append("無効なURL形式です")
                return result

            if parsed.scheme != 'https':
                result['errors'].append("HTTPS URLである必要があります")
                return result

            result['valid'] = True

            # 接続テスト
            try:
                response = requests.get(sso_url, timeout=10, verify=True)
                result['reachable'] = True
                result['ssl_valid'] = True
                
                # Duoサービス確認（レスポンスヘッダーやコンテンツで判定）
                if 'duosecurity' in sso_url or 'duo' in response.headers.get('Server', '').lower():
                    result['duo_service'] = True

            except requests.exceptions.SSLError as e:
                result['errors'].append(f"SSL証明書エラー: {e}")
            except requests.exceptions.ConnectionError as e:
                result['errors'].append(f"接続エラー: {e}")
            except requests.exceptions.Timeout:
                result['errors'].append("接続タイムアウト")
            except Exception as e:
                result['errors'].append(f"接続テストエラー: {e}")
                
        except Exception as e:
            result['errors'].append(f"URL検証エラー: {e}")

        return result

    @staticmethod
    def validate_x509_certificate(cert_pem: str) -> Dict[str, Any]:
        """X.509証明書検証"""
        result = {
            'valid': False,
            'format_valid': False,
            'expired': None,
            'issuer': None,
            'subject': None,
            'errors': []
        }

        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend

            # PEM形式の正規化
            if not cert_pem.strip().startswith('-----BEGIN CERTIFICATE-----'):
                cert_pem = f"-----BEGIN CERTIFICATE-----\n{cert_pem}\n-----END CERTIFICATE-----"

            # 証明書パース
            cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
            result['format_valid'] = True

            # 有効期限確認
            now = datetime.utcnow()
            result['expired'] = now > cert.not_valid_after

            # 発行者・件名情報
            result['issuer'] = cert.issuer.rfc4514_string()
            result['subject'] = cert.subject.rfc4514_string()

            result['valid'] = True

        except ImportError:
            result['errors'].append("cryptographyライブラリが必要です: pip install cryptography")
        except Exception as e:
            result['errors'].append(f"証明書解析エラー: {e}")

        return result

    @staticmethod
    def test_saml_metadata_exchange(sp_metadata_url: str, idp_metadata_url: str) -> Dict[str, Any]:
        """SAMLメタデータ交換テスト"""
        result = {
            'sp_metadata_valid': False,
            'idp_metadata_valid': False,
            'compatible': False,
            'errors': []
        }

        try:
            # SP メタデータ取得・検証
            sp_response = requests.get(sp_metadata_url, timeout=10)
            if sp_response.status_code == 200:
                sp_root = ET.fromstring(sp_response.content)
                if sp_root.tag.endswith('EntityDescriptor'):
                    result['sp_metadata_valid'] = True

            # IdP メタデータ取得・検証
            idp_response = requests.get(idp_metadata_url, timeout=10)
            if idp_response.status_code == 200:
                idp_root = ET.fromstring(idp_response.content)
                if idp_root.tag.endswith('EntityDescriptor'):
                    result['idp_metadata_valid'] = True

            # 互換性チェック（基本的な確認のみ）
            if result['sp_metadata_valid'] and result['idp_metadata_valid']:
                result['compatible'] = True
                
        except Exception as e:
            result['errors'].append(f"メタデータ交換テストエラー: {e}")

        return result

    @staticmethod
    def validate_saml_endpoints(config: Dict[str, str]) -> Dict[str, Any]:
        """SAMLエンドポイント検証"""
        result = {
            'sso_url_valid': False,
            'acs_url_valid': False,
            'entity_id_valid': False,
            'errors': []
        }

        try:
            # SSO URL検証
            sso_parsed = urlparse(config.get('sso_url', ''))
            if sso_parsed.scheme == 'https' and sso_parsed.netloc:
                result['sso_url_valid'] = True
            else:
                result['errors'].append("SSO URLが無効です")

            # ACS URL検証
            acs_parsed = urlparse(config.get('sp_acs_url', ''))
            if acs_parsed.scheme == 'https' and acs_parsed.netloc:
                result['acs_url_valid'] = True
            else:
                result['errors'].append("ACS URLが無効です")

            # Entity ID検証
            entity_id = config.get('entity_id', '')
            if entity_id and (entity_id.startswith('https://') or entity_id.startswith('http://')):
                result['entity_id_valid'] = True
            else:
                result['errors'].append("Entity IDが無効です")
                
        except Exception as e:
            result['errors'].append(f"エンドポイント検証エラー: {e}")

        return result

    @staticmethod
    def test_network_connectivity() -> Dict[str, Any]:
        """ネットワーク接続テスト"""
        result = {
            'internet_access': False,
            'dns_resolution': False,
            'https_access': False,
            'errors': []
        }

        try:
            # DNS解決テスト
            import socket
            socket.gethostbyname('google.com')
            result['dns_resolution'] = True

            # HTTPS接続テスト
            response = requests.get('https://www.google.com', timeout=5)
            if response.status_code == 200:
                result['https_access'] = True
                result['internet_access'] = True

        except socket.gaierror:
            result['errors'].append("DNS解決に失敗しました")
        except requests.exceptions.ConnectionError:
            result['errors'].append("インターネット接続に失敗しました")
        except requests.exceptions.Timeout:
            result['errors'].append("接続タイムアウトが発生しました")
        except Exception as e:
            result['errors'].append(f"ネットワーク接続テストエラー: {e}")

        return result

    @staticmethod
    def validate_proxy_settings() -> Dict[str, Any]:
        """プロキシ設定検証"""
        result = {
            'proxy_configured': False,
            'proxy_working': False,
            'proxy_url': None,
            'errors': []
        }

        try:
            import os

            # プロキシ環境変数確認
            http_proxy = os.environ.get('HTTP_PROXY') or os.environ.get('http_proxy')
            https_proxy = os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy')

            if http_proxy or https_proxy:
                result['proxy_configured'] = True
                result['proxy_url'] = https_proxy or http_proxy
                
                # プロキシ経由でのテスト接続
                proxies = {}
                if http_proxy:
                    proxies['http'] = http_proxy
                if https_proxy:
                    proxies['https'] = https_proxy

                response = requests.get('https://www.google.com', 
                                      proxies=proxies, timeout=10)
                if response.status_code == 200:
                    result['proxy_working'] = True

        except Exception as e:
            result['errors'].append(f"プロキシ設定検証エラー: {e}")

        return result
