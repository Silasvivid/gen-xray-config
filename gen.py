#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from urllib.parse import urlparse, parse_qs
import re
import json
import logging
import click
from typing import List, Dict

class VLESSConfigGenerator:
    def __init__(self, links_file: str, output: str = 'config.json', base_port: int = 20000):
        self.links_file = links_file
        self.output = output
        self.base_port = base_port

    def _valid_ip_or_domain(self, addr: str) -> bool:
        """快速验证 outbound 地址（IPv4 或域名）"""
        if addr == '127.0.0.1' or (':' in addr and not addr.startswith('[')):
            return False
        ipv4 = r'^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$'
        domain = r'^(?=.{1,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,}$'
        return bool(re.match(ipv4, addr) or re.match(domain, addr))

    def _parse_link(self, raw: str) -> Dict | None:
        """解析单个 vless:// 链接"""
        try:
            p = urlparse(raw)
            if p.scheme != 'vless':
                return None
            uuid, srv_port = p.netloc.split('@', 1)
            server, port_str = srv_port.rsplit(':', 1)
            if not self._valid_ip_or_domain(server):
                return None
            port = int(port_str)
            params = parse_qs(p.query)
            remark = p.fragment or f"{server}:{port}"
            return {
                'server': server,
                'port': port,
                'uuid': uuid,
                'params': params,
                'remark': remark
            }
        except Exception:
            return None

    def _stream_settings(self, params: dict, server: str) -> dict:
        """生成 streamSettings（仅 ws + tls）"""
        net = params.get('type', ['tcp'])[0]
        settings = {"network": net}
        if net == 'ws':
            settings["wsSettings"] = {
                "path": params.get('path', ['/'])[0],
                "host": params.get('host', [server])[0]
            }
        sec = params.get('security', ['none'])[0]
        if sec == 'tls':
            settings["security"] = "tls"
            settings["tlsSettings"] = {
                "serverName": params.get('sni', [server])[0],
                "allowInsecure": False,
                "alpn": ["http/1.1"]  # 保留 WS 兼容（警告无所谓）
            }
        return settings

    def generate(self):
        """主生成逻辑"""
        with open(self.links_file, 'r', encoding='utf-8') as f:
            raw_links = [l.strip() for l in f if l.strip().startswith('vless://')]

        nodes = [n for raw in raw_links if (n := self._parse_link(raw))]
        if not nodes:
            logging.error("无有效 VLESS 节点")
            return

        inbounds, outbounds, rules = [], [], []
        port = self.base_port

        for node in nodes:
            tag = f"in-{port}"
            inbounds.append({
                "tag": tag,
                "protocol": "socks",
                "listen": "0.0.0.0",
                "port": port,
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}
            })
            outbounds.append({
                "tag": f"out-{port}",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": node['server'],
                        "port": node['port'],
                        "users": [{"id": node['uuid'], "encryption": "none"}]
                    }]
                },
                "streamSettings": self._stream_settings(node['params'], node['server'])
            })
            rules.append({
                "type": "field",
                "inboundTag": [tag],
                "outboundTag": f"out-{port}"
            })
            port += 1

        config = {
            "log": {"loglevel": "warning"},
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules}
        }

        with open(self.output, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=4, ensure_ascii=False)

        groups = [{"remark": n['remark'], "port": self.base_port + i} for i, n in enumerate(nodes)]
        with open('proxy_groups.json', 'w', encoding='utf-8') as f:
            json.dump(groups, f, indent=4, ensure_ascii=False)

        logging.info(f"生成 {len(nodes)} 个节点 → {self.output} (端口 {self.base_port}~{port-1})")

@click.command()
@click.argument('links_file', type=click.Path(exists=True, dir_okay=False))
@click.option('-o', '--output', default='config.json', help='输出配置文件')
@click.option('-p', '--base-port', default=20000, type=int, help='起始端口')
@click.option('--log-level', default='INFO', type=click.Choice(['DEBUG','INFO','WARNING','ERROR']))
def cli(links_file, output, base_port, log_level):
    logging.basicConfig(level=log_level, format='%(asctime)s - %(levelname)s - %(message)s')
    VLESSConfigGenerator(links_file, output, base_port).generate()

if __name__ == '__main__':
    cli()
