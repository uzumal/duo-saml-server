#!/bin/bash
# Duo SAML サーバー起動スクリプト

set -e

# 作業ディレクトリに移動
cd /home/taktakeu/duo_saml

# 仮想環境をアクティベート
source duo_saml_env/bin/activate

# ログディレクトリ作成
mkdir -p logs

# Streamlitサーバー起動（ログ出力付き）
exec streamlit run duo_saml_app.py \
    --server.port 8443 \
    --server.enableXsrfProtection=false \
    --server.sslCertFile certs/server.crt \
    --server.sslKeyFile certs/server.key \
    --server.headless true \
    --logger.level info \
    2>&1 | tee logs/duo-saml-$(date +%Y%m%d).log
