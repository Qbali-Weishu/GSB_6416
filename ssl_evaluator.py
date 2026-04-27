#!/usr/bin/env python3
"""
SSL安全评估工具
用于检测Web服务的SSL/TLS配置安全性
"""

import argparse
import json
import socket
import ssl
import sys
from datetime import datetime
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID


def load_eval_params():
    """加载eval-params.json中的参数定义"""
    try:
        with open('eval-params.json', 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return {"params": []}


def parse_args():
    """解析命令行参数"""
    parser = argparse.ArgumentParser(description='SSL安全评估工具')
    
    # 从eval-params.json加载参数定义
    eval_params = load_eval_params()
    
    for param in eval_params.get('params', []):
        keyword = param['keyword']
        dest = keyword.lstrip('-').replace('-', '_')
        default = param.get('default')
        help_text = param['desc']
        required = param.get('must', False)
        
        if keyword == '--port':
            parser.add_argument(
                keyword,
                type=int,
                default=int(default) if default else None,
                help=help_text,
                required=required
            )
        elif keyword == '--timeout':
            parser.add_argument(
                keyword,
                type=float,
                default=float(default) if default else None,
                help=help_text,
                required=required
            )
        else:
            parser.add_argument(
                keyword,
                type=str,
                default=default,
                help=help_text,
                required=required
            )
    
    return parser.parse_args()


def get_certificate_chain(host, port, timeout):
    """获取证书链信息"""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    cert_chain = []
    
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssl_sock:
                # 获取证书
                cert_bin = ssl_sock.getpeercert(binary_form=True)
                if cert_bin:
                    cert = x509.load_der_x509_certificate(cert_bin, default_backend())
                    
                    # 提取证书信息
                    cert_info = {
                        'subject': extract_name(cert.subject),
                        'issuer': extract_name(cert.issuer),
                        'not_before': cert.not_valid_before.isoformat(),
                        'not_after': cert.not_valid_after.isoformat(),
                        'serial_number': hex(cert.serial_number),
                        'version': cert.version.name,
                        'is_expired': cert.not_valid_after < datetime.now()
                    }
                    cert_chain.append(cert_info)
    except Exception as e:
        print(f"获取证书链时出错: {e}")
    
    return cert_chain


def extract_name(name):
    """从X509名称中提取可读信息"""
    result = {}
    oid_mappings = {
        NameOID.COMMON_NAME: 'common_name',
        NameOID.ORGANIZATION_NAME: 'organization',
        NameOID.ORGANIZATIONAL_UNIT_NAME: 'organizational_unit',
        NameOID.LOCALITY_NAME: 'locality',
        NameOID.STATE_OR_PROVINCE_NAME: 'state_province',
        NameOID.COUNTRY_NAME: 'country'
    }
    
    for oid, attr_name in oid_mappings.items():
        try:
            attrs = name.get_attributes_for_oid(oid)
            if attrs:
                result[attr_name] = attrs[0].value
        except Exception:
            pass
    
    return result


def load_weak_ciphers(file_path):
    """加载弱加密套件列表"""
    weak_ciphers = []
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    weak_ciphers.append(line)
    except FileNotFoundError:
        print(f"警告: 弱加密套件文件 {file_path} 未找到，将使用默认列表")
        # 默认弱加密套件列表
        weak_ciphers = [
            'RC4-MD5',
            'RC4-SHA',
            'EXPORT-RC4-MD5',
            'EXPORT-RC2-CBC-MD5',
            'EXPORT-DES-CBC-SHA',
            'DES-CBC-SHA',
            'DES-CBC3-SHA',
            'NULL-MD5',
            'NULL-SHA',
            'NULL-SHA256',
            'AECDH-NULL-SHA',
            'AECDH-RC4-SHA',
            'AECDH-DES-CBC3-SHA',
            'ADH-RC4-MD5',
            'ADH-DES-CBC-SHA',
            'ADH-DES-CBC3-SHA',
            'EXP-ADH-RC4-MD5',
            'EXP-ADH-DES-CBC-SHA',
        ]
    return weak_ciphers


def test_cipher(host, port, cipher, timeout):
    """测试特定加密套件是否被服务器接受"""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    try:
        # 设置只使用的加密套件
        context.set_ciphers(cipher)
        
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssl_sock:
                # 获取协商后的加密套件
                negotiated_cipher = ssl_sock.cipher()
                if negotiated_cipher and negotiated_cipher[0] == cipher:
                    return True
    except ssl.SSLError:
        return False
    except Exception:
        return False
    
    return False


def test_weak_ciphers(host, port, weak_ciphers, timeout):
    """测试弱加密套件"""
    accepted_ciphers = []
    
    for cipher in weak_ciphers:
        if test_cipher(host, port, cipher, timeout):
            accepted_ciphers.append(cipher)
    
    return accepted_ciphers


def calculate_score(cert_chain, accepted_weak_ciphers):
    """计算安全评分"""
    score = 100
    risks = []
    
    # 检查证书过期
    if cert_chain:
        for cert in cert_chain:
            if cert.get('is_expired', False):
                score -= 30
                risks.append("证书已过期")
                break
        
        # 检查证书有效期是否过短或即将过期
        for cert in cert_chain:
            not_after = datetime.fromisoformat(cert['not_after'])
            days_until_expiry = (not_after - datetime.now()).days
            if 0 < days_until_expiry < 30:
                score -= 10
                risks.append(f"证书即将过期 ({days_until_expiry}天后过期)")
                break
    
    # 检查弱加密套件
    if accepted_weak_ciphers:
        num_weak = len(accepted_weak_ciphers)
        score -= min(num_weak * 5, 100)
        risks.append(f"服务器接受 {num_weak} 个弱加密套件")
    
    # 确保评分不低于0
    score = max(0, score)
    
    return score, risks


def main():
    """主函数"""
    args = parse_args()
    
    host = args.target
    port = args.port
    weak_ciphers_file = args.weak_ciphers_file
    timeout = args.timeout
    
    print("=" * 60)
    print("SSL安全评估工具")
    print("=" * 60)
    print(f"目标: {host}:{port}")
    print(f"超时时间: {timeout}秒")
    print("-" * 60)
    
    # 1. 获取证书链检查
    print("\n[1/3] 证书链检查")
    print("-" * 60)
    
    cert_chain = get_certificate_chain(host, port, timeout)
    
    if cert_chain:
        for i, cert in enumerate(cert_chain, 1):
            print(f"\n证书 {i}:")
            print(f"  主题: {cert['subject'].get('common_name', 'N/A')}")
            print(f"  颁发者: {cert['issuer'].get('common_name', 'N/A')}")
            print(f"  有效期: {cert['not_before']} 至 {cert['not_after']}")
            if cert['is_expired']:
                print(f"  状态: 已过期 ⚠️")
            else:
                not_after = datetime.fromisoformat(cert['not_after'])
                days_left = (not_after - datetime.now()).days
                print(f"  剩余天数: {days_left}天")
    else:
        print("无法获取证书链信息")
    
    # 2. 弱加密套件检测
    print("\n[2/3] 弱加密套件检测")
    print("-" * 60)
    
    weak_ciphers = load_weak_ciphers(weak_ciphers_file)
    print(f"加载了 {len(weak_ciphers)} 个弱加密套件待检测")
    
    accepted_weak_ciphers = test_weak_ciphers(host, port, weak_ciphers, timeout)
    
    if accepted_weak_ciphers:
        print(f"\n⚠️  检测到服务器接受以下弱加密套件:")
        for cipher in accepted_weak_ciphers:
            print(f"  - {cipher}")
    else:
        print("\n✓ 服务器未接受任何检测的弱加密套件")
    
    # 3. 综合评分
    print("\n[3/3] 综合评估")
    print("-" * 60)
    
    score, risks = calculate_score(cert_chain, accepted_weak_ciphers)
    
    print(f"\n安全评分: {score}/100")
    
    if score >= 80:
        print("评级: 安全 (✓)")
    elif score >= 60:
        print("评级: 中等 (⚠️)")
    else:
        print("评级: 危险 (✗)")
    
    if risks:
        print("\n风险项:")
        for risk in risks:
            print(f"  - {risk}")
    else:
        print("\n未检测到明显风险")
    
    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()
