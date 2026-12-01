#!/usr/bin/env python3

'''Geolocation of IP addresses for the web interface (flag + card next to the IPs,
js/components/ip_geo.js), from an mmdb-server instance
(https://github.com/adulau/mmdb-server, ip.circl.lu in the sample config).
A third party service: disabled by default (config/modules.json "IPGeolookup"),
uses the global proxy of Lookyloo. Queried by the server, never by the browser of
the users, with a cache in memory: the same IP is asked once a day at most.
Doc: doc/ui/ip-geolocation.md'''

from __future__ import annotations

import ipaddress

from typing import Any

import requests_cache


from ..default import ConfigError
from ..helpers import prepare_global_session

from .abstractmodule import AbstractModule


class IPGeolookup(AbstractModule):

    def module_init(self) -> bool:
        if not self.config.get('enabled'):
            self.logger.info('Not enabled')
            return False

        self.url = self.config.get('url')
        if not self.url:
            self.logger.info('No URL configured.')
            return False

        cached_session = requests_cache.CachedSession('geoip_cache', expire_after=3600, backend='memory')
        self.session = prepare_global_session(cached_session)
        return True

    def _summary(self, ip: str, answer: Any) -> dict[str, Any] | None:
        '''The useful part of the mmdb-server answer (a list, one entry per database:
        country, country + ASN), and the answer itself for the download.'''
        if not isinstance(answer, list) or not answer:
            return None
        info: dict[str, Any] = {'ip': ip, 'raw': answer}
        for entry in answer:
            if not isinstance(entry, dict):
                self.logger.warning(f'Invalid entry: {entry}.')
                continue
            if meta := entry.get('meta'):
                if meta.get('db_source') != "GeoOpen-Country-ASN":
                    # only use the one source
                    continue

                info['sources'] = [{'source': meta['db_source'], 'build': meta.get('build_db')}]
                if country := entry.get('country'):
                    info['asn'] = country.get('AutonomousSystemNumber')
                    info['as_org'] = country.get('AutonomousSystemOrganization')
                    info['iso_code'] = country.get('iso_code')

                if details := entry.get('country_info'):
                    info['country'] = details.get('Country')
                    info['alpha3'] = details.get('Alpha-3 code')
                    info['numeric'] = details.get('Numeric code')
                    info['latitude'] = details.get('Latitude (average)')
                    info['longitude'] = details.get('Longitude (average)')
        if not (info.get('iso_code') or info.get('asn')):
            self.logger.warning(f'No geolocation for: {ip} - {answer}.')
            return None
        return info

    def lookup(self, ips: list[str]) -> dict[str, dict[str, Any] | None]:
        '''{ip: summary or None}, for at most MAX_IPS valid global IPs (the others are
        left out: private, loopback... have no geolocation).'''
        if not self.available:
            raise ConfigError('GeoIP lookup not available, probably not enabled.')
        to_return: dict[str, dict[str, Any] | None] = {}
        for value in ips:
            try:
                ip = ipaddress.ip_address(value.strip())
            except ValueError:
                continue
            if not ip.is_global:
                continue
            try:
                response = self.session.get(f'{self.url}/{ip.compressed}', timeout=5)
                response.raise_for_status()
                to_return[ip.compressed] = self._summary(ip.compressed, response.json())
            except Exception as e:
                self.logger.info(f'Unable to geolocate {ip.compressed}: {e}')
        return to_return
