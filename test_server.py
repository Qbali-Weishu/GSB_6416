#!/usr/bin/env python3
"""
可切换配置的本地HTTPS测试服务器
支持安全配置和弱配置两种模式
"""

import argparse
import http.server
import ssl
import socketserver


# 安全配置的加密套件（现代安全套件）
SECURE_CIPHERS = [
    'ECDHE-ECDSA-AES128-GCM-SHA256',
    'ECDHE-RSA-AES128-GCM-SHA256',
    'ECDHE-ECDSA-AES256-GCM-SHA384',
    'ECDHE-RSA-AES256-GCM-SHA384',
    'ECDHE-ECDSA-CHACHA20-POLY1305',
    'ECDHE-RSA-CHACHA20-POLY1305',
    'DHE-RSA-AES128-GCM-SHA256',
    'DHE-RSA-AES256-GCM-SHA384',
]


# 弱配置的加密套件（包含ADH匿名套件）
WEAK_CIPHERS = [
    # 匿名Diffie-Hellman - 无认证，易受中间人攻击
    'ADH-AES128-SHA',
    'ADH-AES256-SHA',
    'ADH-AES128-SHA256',
    'ADH-AES256-SHA256',
    'ADH-CAMELLIA128-SHA',
    'ADH-CAMELLIA256-SHA',
    # 安全套件（用于兼容性）
    'ECDHE-RSA-AES128-GCM-SHA256',
]


class SimpleHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
    """简单的HTTP请求处理器"""
    
    def do_GET(self):
        """处理GET请求"""
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(b"<html><body><h1>SSL Test Server</h1></body></html>")
    
    def log_message(self, format, *args):
        """禁用默认日志"""
        pass


def create_ssl_context(certfile, keyfile, ciphers, allow_anon=False):
    """创建SSL上下文"""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    
    # 加载证书（除非使用匿名套件）
    if not allow_anon:
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
    
    # 设置加密套件
    cipher_string = ':'.join(ciphers)
    try:
        context.set_ciphers(cipher_string)
    except ssl.SSLError as e:
        print(f"警告: 设置加密套件失败: {e}")
        print("将使用默认加密套件")
    
    # 启用旧TLS版本用于测试
    context.options &= ~ssl.OP_NO_TLSv1
    context.options &= ~ssl.OP_NO_TLSv1_1
    
    return context


def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='可切换配置的HTTPS测试服务器')
    parser.add_argument(
        '--mode',
        type=str,
        choices=['secure', 'weak'],
        default='secure',
        help='服务器模式: secure (安全配置) 或 weak (弱配置)'
    )
    parser.add_argument(
        '--port',
        type=int,
        default=8443,
        help='监听端口 (默认: 8443)'
    )
    parser.add_argument(
        '--cert',
        type=str,
        default='server.crt',
        help='证书文件路径 (默认: server.crt)'
    )
    parser.add_argument(
        '--key',
        type=str,
        default='server.key',
        help='私钥文件路径 (默认: server.key)'
    )
    parser.add_argument(
        '--expired-cert',
        type=str,
        default='server_expired.crt',
        help='过期证书文件路径 (用于弱配置)'
    )
    parser.add_argument(
        '--expired-key',
        type=str,
        default='server_expired.key',
        help='过期证书私钥路径 (用于弱配置)'
    )
    
    args = parser.parse_args()
    
    # 根据模式选择加密套件和证书
    if args.mode == 'secure':
        ciphers = SECURE_CIPHERS
        certfile = args.cert
        keyfile = args.key
        mode_desc = "安全配置"
        allow_anon = False
    else:
        ciphers = WEAK_CIPHERS
        # 尝试使用过期证书，如果不存在则使用普通证书
        try:
            with open(args.expired_cert, 'r'):
                certfile = args.expired_cert
                keyfile = args.expired_key
                mode_desc = "弱配置 (过期证书 + 匿名套件)"
        except FileNotFoundError:
            certfile = args.cert
            keyfile = args.key
            mode_desc = "弱配置 (匿名套件)"
        allow_anon = False
    
    print("=" * 60)
    print("HTTPS测试服务器")
    print("=" * 60)
    print(f"模式: {mode_desc}")
    print(f"端口: {args.port}")
    print(f"证书: {certfile}")
    print(f"私钥: {keyfile}")
    print("-" * 60)
    print("启用的加密套件:")
    for cipher in ciphers:
        print(f"  - {cipher}")
    print("-" * 60)
    print(f"服务器正在运行: https://localhost:{args.port}")
    print("按 Ctrl+C 停止服务器")
    print("=" * 60)
    
    # 创建SSL上下文
    try:
        context = create_ssl_context(certfile, keyfile, ciphers, allow_anon)
    except Exception as e:
        print(f"创建SSL上下文失败: {e}")
        print("请确保证书文件存在，或运行 generate_cert.py 生成证书")
        return
    
    # 创建HTTP服务器
    with socketserver.TCPServer(('0.0.0.0', args.port), SimpleHTTPRequestHandler) as httpd:
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n服务器已停止")


if __name__ == "__main__":
    main()
