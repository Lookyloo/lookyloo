#!/usr/bin/env python3

'''BGP Ranking (https://github.com/D4-project/BGP-Ranking, bgpranking.circl.lu in the
sample config): how much malicious activity is seen in the networks of an AS.
A third party service: disabled by default (config/modules.json "BGPRanking").
Nothing is queried by Lookyloo: the web interface only links to the page of an AS
or to the IP lookup of an IP on the instance configured (BGP Ranking buttons).
Doc: doc/ui/bgp-ranking.md'''

from __future__ import annotations

import ipaddress

from urllib.parse import quote

from .abstractmodule import AbstractModule


class BGPRanking(AbstractModule):

    def module_init(self) -> bool:
        if not self.config.get('enabled'):
            self.logger.info('Not enabled')
            return False

        self.url = self.config.get('url')
        if not self.url:
            self.logger.info('No URL configured.')
            return False
        if not self.url.endswith('/'):
            self.url += '/'
        return True

    def asn_url(self, asn: str | int) -> str | None:
        '''The page of an AS (AS13335, 13335) on the BGP Ranking instance, None if the
        module is not available, the AS is not a number or is 0.'''
        if not self.available:
            return None
        number = str(asn).upper().removeprefix('AS')
        # AS0: no AS (reserved), nothing to rank
        if not number.isdigit() or int(number) == 0:
            return None
        return f'{self.url}asn?asn={number}'

    def ip_url(self, ip: str) -> str | None:
        '''The IP lookup page of an IP on the BGP Ranking instance (its AS and prefix over
        time, each AS linked to its ranking), None if the module is not available or
        the value is not an IP.'''
        if not self.available:
            return None
        try:
            address = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return None
        return f'{self.url}ipasn?ip={quote(address.compressed)}'
