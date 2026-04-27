#!/usr/bin/env python3
"""
SSL安全评估工具
用于检测Web服务的SSL/TLS配置安全性
"""

import argparse
import ipaddress
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID, ExtensionOID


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


def is_ip_address(host):
    """检查是否为IP地址"""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def get_sni_hostname(host):
    """获取SNI主机名（IP地址不发送SNI）"""
    if is_ip_address(host):
        return None
    return host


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


def get_signature_algorithm(cert):
    """获取证书签名算法"""
    try:
        return cert.signature_algorithm_oid._name
    except Exception:
        return "Unknown"


def get_tls_version_name(version):
    """获取TLS版本名称"""
    version_map = {
        ssl.TLSVersion.TLSv1: "TLS 1.0",
        ssl.TLSVersion.TLSv1_1: "TLS 1.1",
        ssl.TLSVersion.TLSv1_2: "TLS 1.2",
        ssl.TLSVersion.TLSv1_3: "TLS 1.3",
        ssl.TLSVersion.SSLv3: "SSL 3.0",
    }
    return version_map.get(version, str(version))


def get_certificate_chain(host, port, timeout):
    """获取完整证书链信息"""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    cert_chain = []
    tls_info = {}
    
    sni_hostname = get_sni_hostname(host)
    
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=sni_hostname) as ssl_sock:
                # 获取协商的TLS版本
                tls_version = ssl_sock.version()
                tls_info['version'] = tls_version
                tls_info['cipher'] = ssl_sock.cipher()
                
                # 获取证书链（getpeercert(True)返回证书链）
                cert_chain_bin = ssl_sock.getpeercert(binary_form=True)
                
                if cert_chain_bin:
                    # 解析叶证书
                    leaf_cert = x509.load_der_x509_certificate(cert_chain_bin, default_backend())
                    
                    cert_info = {
                        'subject': extract_name(leaf_cert.subject),
                        'issuer': extract_name(leaf_cert.issuer),
                        'not_before_utc': leaf_cert.not_valid_before_utc.isoformat(),
                        'not_after_utc': leaf_cert.not_valid_after_utc.isoformat(),
                        'serial_number': hex(leaf_cert.serial_number),
                        'version': leaf_cert.version.name,
                        'signature_algorithm': get_signature_algorithm(leaf_cert),
                        'is_expired': leaf_cert.not_valid_after_utc < datetime.now(timezone.utc)
                    }
                    cert_chain.append(cert_info)
                    
    except socket.timeout:
        raise ConnectionTimeoutError(f"连接超时 ({timeout}秒)")
    except ssl.SSLError as e:
        raise HandshakeError(f"TLS握手失败: {e}")
    except socket.error as e:
        raise ConnectionError(f"网络连接失败: {e}")
    except Exception as e:
        raise CertificateError(f"获取证书链时出错: {e}")
    
    return cert_chain, tls_info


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
        weak_ciphers = [
            'RC4-MD5', 'RC4-SHA',
            'EXPORT-RC4-MD5', 'EXPORT-RC2-CBC-MD5', 'EXPORT-DES-CBC-SHA',
            'DES-CBC-SHA', 'DES-CBC3-SHA',
            'NULL-MD5', 'NULL-SHA', 'NULL-SHA256',
            'ADH-AES128-SHA', 'ADH-AES256-SHA', 'ADH-AES128-SHA256', 'ADH-AES256-SHA256',
        ]
    return weak_ciphers


def check_cipher_supported(cipher):
    """检查加密套件是否被本地OpenSSL支持"""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.set_ciphers(cipher)
        return True
    except ssl.SSLError:
        return False


def test_cipher(host, port, cipher, timeout):
    """测试特定加密套件是否被服务器接受
    
    Returns:
        tuple: (accepted: bool, negotiated_cipher: str or None, error: str or None)
    """
    sni_hostname = get_sni_hostname(host)
    
    # 首先检查套件是否被本地支持
    if not check_cipher_supported(cipher):
        return (False, None, "本地不支持此加密套件")
    
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    try:
        context.set_ciphers(cipher)
        
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=sni_hostname) as ssl_sock:
                negotiated_cipher = ssl_sock.cipher()
                if negotiated_cipher:
                    return (True, negotiated_cipher[0], None)
                return (False, None, "未协商到加密套件")
                
    except ssl.SSLError as e:
        return (False, None, f"TLS错误: {str(e)[:50]}")
    except socket.timeout:
        return (False, None, "连接超时")
    except socket.error as e:
        return (False, None, f"网络错误: {str(e)[:50]}")
    except Exception as e:
        return (False, None, f"其他错误: {str(e)[:50]}")


def test_weak_ciphers(host, port, weak_ciphers, timeout):
    """测试弱加密套件
    
    Returns:
        tuple: (accepted_ciphers: list, results: dict)
        results包含每个套件的检测结果
    """
    accepted_ciphers = []
    results = {
        'total': len(weak_ciphers),
        'tested': 0,
        'skipped': 0,
        'accepted': 0,
        'rejected': 0,
        'details': []
    }
    
    for cipher in weak_ciphers:
        # 检查是否被本地支持
        if not check_cipher_supported(cipher):
            results['skipped'] += 1
            results['details'].append({
                'cipher': cipher,
                'status': 'skipped',
                'reason': '本地不支持'
            })
            continue
        
        results['tested'] += 1
        accepted, negotiated, error = test_cipher(host, port, cipher, timeout)
        
        detail = {
            'cipher': cipher,
            'status': 'accepted' if accepted else 'rejected',
            'negotiated': negotiated,
            'error': error
        }
        
        if accepted:
            results['accepted'] += 1
            accepted_ciphers.append(cipher)
        else:
            results['rejected'] += 1
        
        results['details'].append(detail)
    
    return accepted_ciphers, results


def evaluate_tls_version(version):
    """评估TLS版本安全性
    
    Returns:
        tuple: (score_deduction: int, risk: str or None)
    """
    # 定义不安全的TLS版本
    insecure_versions = {
        'TLS 1.0': ('TLS 1.0 已被弃用，存在安全漏洞', 20),
        'TLS 1.1': ('TLS 1.1 已被弃用', 10),
        'SSL 3.0': ('SSL 3.0 存在POODLE漏洞', 30),
    }
    
    if version in insecure_versions:
        risk, deduction = insecure_versions[version]
        return (deduction, risk)
    
    return (0, None)


def evaluate_signature_algorithm(sig_algo):
    """评估签名算法安全性
    
    Returns:
        tuple: (score_deduction: int, risk: str or None)
    """
    weak_algorithms = {
        'sha1WithRSAEncryption': ('使用SHA1签名算法（已被弃用）', 15),
        'md5WithRSAEncryption': ('使用MD5签名算法（不安全）', 25),
        'sha1WithDSAEncryption': ('使用SHA1-DSA签名算法', 15),
    }
    
    for algo_name, (risk, deduction) in weak_algorithms.items():
        if algo_name.lower() in sig_algo.lower():
            return (deduction, risk)
    
    return (0, None)


def calculate_score(cert_chain, accepted_weak_ciphers, tls_info):
    """计算安全评分（增强版）
    
    评分维度：
    1. 证书过期状态
    2. 证书即将过期
    3. 弱加密套件
    4. TLS协议版本
    5. 签名算法
    """
    score = 100
    risks = []
    
    # 1. 检查证书过期
    if cert_chain:
        for cert in cert_chain:
            if cert.get('is_expired', False):
                score -= 30
                risks.append("证书已过期")
                break
        
        # 2. 检查证书有效期是否过短或即将过期
        for cert in cert_chain:
            not_after = datetime.fromisoformat(cert['not_after_utc']).replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            days_until_expiry = (not_after - now).days
            
            if 0 < days_until_expiry < 14:
                score -= 15
                risks.append(f"证书即将过期 ({days_until_expiry}天后过期)")
                break
            elif 0 < days_until_expiry < 30:
                score -= 10
                risks.append(f"证书即将过期 ({days_until_expiry}天后过期)")
                break
        
        # 3. 检查签名算法
        for cert in cert_chain:
            sig_algo = cert.get('signature_algorithm', '')
            deduction, risk = evaluate_signature_algorithm(sig_algo)
            if deduction > 0:
                score -= deduction
                risks.append(risk)
                break
    
    # 4. 检查TLS版本
    if tls_info and 'version' in tls_info:
        tls_version = tls_info['version']
        deduction, risk = evaluate_tls_version(tls_version)
        if deduction > 0:
            score -= deduction
            risks.append(risk)
    
    # 5. 检查弱加密套件
    if accepted_weak_ciphers:
        num_weak = len(accepted_weak_ciphers)
        score -= min(num_weak * 5, 100)
        risks.append(f"服务器接受 {num_weak} 个弱加密套件")
    
    # 确保评分不低于0
    score = max(0, score)
    
    return score, risks


class ConnectionTimeoutError(Exception):
    """连接超时异常"""
    pass


class HandshakeError(Exception):
    """TLS握手异常"""
    pass


class CertificateError(Exception):
    """证书处理异常"""
    pass


def main():
    """主函数"""
    args = parse_args()
    
    host = args.target
    port = args.port
    weak_ciphers_file = args.weak_ciphers_file
    timeout = args.timeout
    
    print("=" * 60)
    print("SSL安全评估工具 (增强版)")
    print("=" * 60)
    print(f"目标: {host}:{port}")
    print(f"超时时间: {timeout}秒")
    print(f"目标类型: {'IP地址' if is_ip_address(host) else '域名'}")
    print("-" * 60)
    
    cert_chain = []
    tls_info = {}
    accepted_weak_ciphers = []
    cipher_test_results = {}
    
    # 1. 证书链检查
    print("\n[1/4] 证书链检查")
    print("-" * 60)
    
    try:
        cert_chain, tls_info = get_certificate_chain(host, port, timeout)
        
        if cert_chain:
            for i, cert in enumerate(cert_chain, 1):
                print(f"\n证书 {i}:")
                print(f"  主题: {cert['subject'].get('common_name', 'N/A')}")
                print(f"  颁发者: {cert['issuer'].get('common_name', 'N/A')}")
                print(f"  签名算法: {cert['signature_algorithm']}")
                print(f"  有效期 (UTC): {cert['not_before_utc']} 至 {cert['not_after_utc']}")
                
                if cert['is_expired']:
                    print(f"  状态: 已过期 ⚠️")
                else:
                    not_after = datetime.fromisoformat(cert['not_after_utc']).replace(tzinfo=timezone.utc)
                    days_left = (not_after - datetime.now(timezone.utc)).days
                    print(f"  剩余天数: {days_left}天")
            
            # 显示TLS版本信息
            if tls_info.get('version'):
                print(f"\n协商TLS版本: {tls_info['version']}")
            if tls_info.get('cipher'):
                print(f"协商加密套件: {tls_info['cipher'][0]}")
        else:
            print("无法获取证书链信息")
            
    except ConnectionTimeoutError as e:
        print(f"错误: {e}")
        print("请检查目标是否可达或增加超时时间")
        return
    except HandshakeError as e:
        print(f"错误: {e}")
        print("TLS握手失败，可能是协议版本不兼容")
        return
    except ConnectionError as e:
        print(f"错误: {e}")
        print("网络连接失败，请检查网络")
        return
    except CertificateError as e:
        print(f"错误: {e}")
        return
    
    # 2. 弱加密套件检测
    print("\n[2/4] 弱加密套件检测")
    print("-" * 60)
    
    weak_ciphers = load_weak_ciphers(weak_ciphers_file)
    print(f"加载了 {len(weak_ciphers)} 个弱加密套件待检测")
    
    accepted_weak_ciphers, cipher_test_results = test_weak_ciphers(
        host, port, weak_ciphers, timeout
    )
    
    # 显示检测统计
    print(f"\n检测统计:")
    print(f"  总数: {cipher_test_results['total']}")
    print(f"  已测试: {cipher_test_results['tested']}")
    print(f"  跳过（本地不支持）: {cipher_test_results['skipped']}")
    print(f"  接受: {cipher_test_results['accepted']}")
    print(f"  拒绝: {cipher_test_results['rejected']}")
    
    if accepted_weak_ciphers:
        print(f"\n⚠️  检测到服务器接受以下弱加密套件:")
        for cipher in accepted_weak_ciphers:
            print(f"  - {cipher}")
    else:
        print("\n✓ 服务器未接受任何检测的弱加密套件")
    
    # 3. 详细结果（可选）
    print("\n[3/4] 详细检测结果")
    print("-" * 60)
    
    for detail in cipher_test_results['details'][:10]:  # 只显示前10个
        status_icon = "✓" if detail['status'] == 'accepted' else "✗"
        status_color = "⚠️ " if detail['status'] == 'accepted' else ""
        skip_note = " (跳过)" if detail['status'] == 'skipped' else ""
        print(f"  {status_icon} {detail['cipher']}{skip_note} {status_color}")
        if detail.get('error'):
            print(f"      原因: {detail['error']}")
    
    if len(cipher_test_results['details']) > 10:
        print(f"  ... 还有 {len(cipher_test_results['details']) - 10} 个结果")
    
    # 4. 综合评分
    print("\n[4/4] 综合评估")
    print("-" * 60)
    
    score, risks = calculate_score(cert_chain, accepted_weak_ciphers, tls_info)
    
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
