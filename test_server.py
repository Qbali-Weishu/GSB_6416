#!/usr/bin/env python3
"""
可切换配置的本地HTTPS测试服务器
支持安全配置和弱配置两种模式
"""

import argparse
import http.server
import os
import ssl
import socketserver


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


WEAK_CIPHERS = [
    'ADH-AES128-SHA',
    'ADH-AES256-SHA',
    'ADH-AES128-SHA256',
    'ADH-AES256-SHA256',
    'ADH-CAMELLIA128-SHA',
    'ADH-CAMELLIA256-SHA',
    'ADH-SEED-SHA',
    'DES-CBC-SHA',
    'DES-CBC3-SHA',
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


def check_file_exists(filepath, description):
    """检查文件是否存在"""
    return os.path.exists(filepath)


def get_actual_ciphers(context):
    """获取SSL上下文中实际生效的加密套件列表"""
    try:
        ciphers = context.get_ciphers()
        return [c['name'] for c in ciphers]
    except Exception:
        return []


def create_ssl_context(certfile, keyfile, ciphers):
    """创建SSL上下文"""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    
    context.load_cert_chain(certfile=certfile, keyfile=keyfile)
    
    cipher_string = ':'.join(ciphers)
    try:
        context.set_ciphers(cipher_string)
    except ssl.SSLError as e:
        print(f"警告: 设置加密套件失败: {e}")
        print("将使用默认加密套件")
    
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
    
    if args.mode == 'secure':
        ciphers = SECURE_CIPHERS
        if not check_file_exists(args.cert, "证书文件") or not check_file_exists(args.key, "私钥文件"):
            print(f"错误: 证书文件不存在")
            print("请运行 generate_cert.py 生成证书:")
            print("  python generate_cert.py")
            return
        certfile = args.cert
        keyfile = args.key
        mode_desc = "安全配置"
    else:
        ciphers = WEAK_CIPHERS
        if check_file_exists(args.expired_cert, "过期证书文件") and check_file_exists(args.expired_key, "过期证书私钥文件"):
            certfile = args.expired_cert
            keyfile = args.expired_key
            mode_desc = "弱配置 (过期证书 + 弱加密套件)"
        else:
            print("=" * 60)
            print("⚠️  警告: 过期证书文件不存在")
            print("⚠️  将回退到普通证书进行弱配置测试")
            print("⚠️  如需测试证书过期风险，请运行:")
            print("     python generate_cert.py --expired --key server_expired.key --cert server_expired.crt")
            print("=" * 60)
            
            if not check_file_exists(args.cert, "证书文件") or not check_file_exists(args.key, "私钥文件"):
                print(f"错误: 普通证书文件也不存在")
                print("请运行 generate_cert.py 生成证书:")
                print("  python generate_cert.py")
                return
            certfile = args.cert
            keyfile = args.key
            mode_desc = "弱配置 (弱加密套件，使用普通证书)"
    
    print("=" * 60)
    print("HTTPS测试服务器")
    print("=" * 60)
    print(f"模式: {mode_desc}")
    print(f"端口: {args.port}")
    print(f"证书: {certfile}")
    print(f"私钥: {keyfile}")
    print("-" * 60)
    print("请求的加密套件:")
    for cipher in ciphers:
        print(f"  - {cipher}")
    
    try:
        context = create_ssl_context(certfile, keyfile, ciphers)
    except Exception as e:
        print(f"错误: 创建SSL上下文失败: {e}")
        return
    
    actual_ciphers = get_actual_ciphers(context)
    print("-" * 60)
    print("实际生效的加密套件:")
    if actual_ciphers:
        for cipher in actual_ciphers[:15]:
            print(f"  - {cipher}")
        if len(actual_ciphers) > 15:
            print(f"  ... 还有 {len(actual_ciphers) - 15} 个套件")
    else:
        print("  (无法获取实际套件列表)")
    
    print("-" * 60)
    print(f"服务器正在运行: https://localhost:{args.port}")
    print("按 Ctrl+C 停止服务器")
    print("=" * 60)
    
    with socketserver.TCPServer(('0.0.0.0', args.port), SimpleHTTPRequestHandler) as httpd:
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n服务器已停止")


if __name__ == "__main__":
    main()
