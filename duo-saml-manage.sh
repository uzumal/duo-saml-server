#!/bin/bash
# Duo SAML サーバー管理スクリプト

SERVICE_NAME="duo-saml"
SERVICE_FILE="/etc/systemd/system/duo-saml.service"
WORK_DIR="/home/taktakeu/duo_saml"

function show_status() {
    echo "=== Duo SAML サーバー状態 ==="
    systemctl status $SERVICE_NAME --no-pager
    echo
    echo "=== ポート使用状況 ==="
    netstat -tlnp | grep -E "(8443|8445)"
    echo
    echo "=== 最新ログ（直近10行）==="
    journalctl -u $SERVICE_NAME -n 10 --no-pager
}

function start_service() {
    echo "Duo SAMLサーバーを開始しています..."
    sudo systemctl start $SERVICE_NAME
    sleep 3
    show_status
}

function stop_service() {
    echo "Duo SAMLサーバーを停止しています..."
    sudo systemctl stop $SERVICE_NAME
    echo "停止完了"
}

function restart_service() {
    echo "Duo SAMLサーバーを再起動しています..."
    sudo systemctl restart $SERVICE_NAME
    sleep 3
    show_status
}

function install_service() {
    echo "=== Duo SAML サービス設定 ==="
    
    # サービスファイルのコピー
    if [ -f "$WORK_DIR/duo-saml.service" ]; then
        sudo cp $WORK_DIR/duo-saml.service $SERVICE_FILE
        echo "✅ サービスファイルをコピーしました"
    else
        echo "❌ サービスファイルが見つかりません: $WORK_DIR/duo-saml.service"
        exit 1
    fi
    
    # 実行権限設定
    if [ -f "$WORK_DIR/start-duo-saml.sh" ]; then
        chmod +x $WORK_DIR/start-duo-saml.sh
        echo "✅ 起動スクリプトに実行権限を付与しました"
    fi
    
    # ログローテーション設定
    if [ -f "$WORK_DIR/duo-saml-logrotate" ]; then
        sudo cp $WORK_DIR/duo-saml-logrotate /etc/logrotate.d/duo-saml
        echo "✅ ログローテーション設定をインストールしました"
    fi
    
    # systemd設定の再読み込み
    sudo systemctl daemon-reload
    echo "✅ systemd設定を再読み込みしました"
    
    # サービス有効化
    sudo systemctl enable $SERVICE_NAME
    echo "✅ サービスを有効化しました（起動時自動開始）"
    
    echo
    echo "=== インストール完了 ==="
    echo "サービスを開始するには: $0 start"
    echo "状態確認するには: $0 status"
}

function show_logs() {
    echo "=== Duo SAML サーバーログ ==="
    journalctl -u $SERVICE_NAME -f
}

function show_help() {
    echo "Duo SAML サーバー管理スクリプト"
    echo
    echo "使用方法: $0 [コマンド]"
    echo
    echo "コマンド:"
    echo "  install  - サービスをシステムにインストール"
    echo "  start    - サーバーを開始"
    echo "  stop     - サーバーを停止" 
    echo "  restart  - サーバーを再起動"
    echo "  status   - サーバー状態を表示"
    echo "  logs     - リアルタイムログを表示"
    echo "  help     - このヘルプを表示"
    echo
    echo "例:"
    echo "  $0 install  # 初回セットアップ"
    echo "  $0 start    # サーバー開始"
    echo "  $0 status   # 状態確認"
}

case "${1:-help}" in
    install) install_service ;;
    start) start_service ;;
    stop) stop_service ;;
    restart) restart_service ;;
    status) show_status ;;
    logs) show_logs ;;
    help|*) show_help ;;
esac
