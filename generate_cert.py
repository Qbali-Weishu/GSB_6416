#!/usr/bin/env python3
"""
自签名证书生成脚本
用于本地HTTPS测试
"""

import argparse
import ipaddress
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID


def generate_certificate(expired=False, days_valid=365, days_expired=1):
    """生成自签名证书和私钥
    
    Args:
        expired: 是否生成过期证书
        days_valid: 有效证书的有效期（天）
        days_expired: 过期证书已过期的天数（天）
    """
    
    # 生成RSA密钥对
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # 创建证书主题
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    
    # 设置证书有效期
    if expired:
        # 生成过期证书：有效期在过去
        valid_to = datetime.now() - timedelta(days=days_expired)
        valid_from = valid_to - timedelta(days=365)
    else:
        # 生成有效证书
        valid_from = datetime.now()
        valid_to = valid_from + timedelta(days=days_valid)
    
    # 构建证书
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(subject)  # 自签名，签发者=主题
    builder = builder.public_key(private_key.public_key())
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(valid_from)
    builder = builder.not_valid_after(valid_to)
    
    # 添加扩展（SAN）
    builder = builder.add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]),
        critical=False
    )
    
    # 签名证书
    certificate = builder.sign(
        private_key=private_key,
        algorithm=hashes.SHA256(),
        backend=default_backend()
    )
    
    return private_key, certificate


def save_files(private_key, certificate, key_path="server.key", cert_path="server.crt"):
    """保存私钥和证书到文件"""
    
    # 保存私钥
    with open(key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # 保存证书
    with open(cert_path, "wb") as f:
        f.write(certificate.public_bytes(
            encoding=serialization.Encoding.PEM
        ))


def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='自签名证书生成工具')
    parser.add_argument(
        '--expired',
        action='store_true',
        help='生成过期证书'
    )
    parser.add_argument(
        '--key',
        type=str,
        default='server.key',
        help='私钥文件路径 (默认: server.key)'
    )
    parser.add_argument(
        '--cert',
        type=str,
        default='server.crt',
        help='证书文件路径 (默认: server.crt)'
    )
    parser.add_argument(
        '--days',
        type=int,
        default=365,
        help='有效证书的有效期天数 (默认: 365)'
    )
    parser.add_argument(
        '--days-expired',
        type=int,
        default=1,
        help='过期证书已过期的天数 (默认: 1)'
    )
    
    args = parser.parse_args()
    
    if args.expired:
        print(f"正在生成过期证书（已过期{args.days_expired}天）...")
    else:
        print(f"正在生成自签名证书（有效期{args.days}天）...")
    
    private_key, certificate = generate_certificate(
        expired=args.expired,
        days_valid=args.days,
        days_expired=args.days_expired
    )
    
    save_files(private_key, certificate, args.key, args.cert)
    
    print("证书生成完成!")
    print(f"  - 私钥: {args.key}")
    print(f"  - 证书: {args.cert}")
    
    # 显示证书有效期信息
    not_before = certificate.not_valid_before
    not_after = certificate.not_valid_after
    print(f"  - 有效期: {not_before} 至 {not_after}")


if __name__ == "__main__":
    main()
