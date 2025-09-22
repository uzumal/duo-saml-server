# 実行方法

## 現在のサーバー環境での実行

```bash
cd /home/taktakeu/duo_saml
source duo_saml_env/bin/activate
streamlit run duo_saml_app.py --server.port 8443 --server.enableCORS false --server.sslCertFile certs/server.crt --server.sslKeyFile certs/server.key
```

## アクセスURL

- **Streamlit UI**: https://10.71.147.172:8443
- **ACS エンドポイント**: https://10.71.147.172:8444/acs

## 設定手順

1. 管理者ログイン（パスワード: `admin123`）
2. 管理者ページでDuo IdP設定を入力
3. SPメタデータをダウンロードしてDuoに設定
4. ユーザーページで認証テスト

パス関連のエラーは修正済みです。
