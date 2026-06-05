#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
系统检测工具 - 命令行版本
检测目标系统的操作系统类型、版本及信任指数
"""

import argparse
from detector import SystemDetector


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='系统检测工具 - 检测目标系统操作系统类型、版本及信任指数'
    )
    parser.add_argument(
        '-t', '--target',
        default='192.168.221.143',
        help='目标IP地址或主机名 (默认: 192.168.221.143)'
    )
    parser.add_argument(
        '-p', '--port',
        type=int,
        default=22,
        help='SSH端口 (默认: 22)'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='显示详细信息'
    )
    
    args = parser.parse_args()
    
    # 创建检测器实例
    detector = SystemDetector(verbose=args.verbose)
    
    # 执行检测
    result = detector.detect(target=args.target, port=args.port)
    
    # 输出结果
    print("\n" + "="*60)
    print("系统检测结果")
    print("="*60)
    print(f"目标地址: {result['target']}")
    print(f"操作系统: {result['os_type']}")
    print(f"系统版本: {result['os_version']}")
    print(f"信任指数: {result['confidence']}%")
    print(f"检测方法: {result['detection_method']}")
    
    if result.get('details'):
        print(f"\n详细信息:")
        for key, value in result['details'].items():
            print(f"  - {key}: {value}")
    
    print("="*60 + "\n")


if __name__ == '__main__':
    main()