#!/usr/bin/env python3

from __future__ import annotations

import base64
import copy
import gzip
import ipaddress
import itertools
import logging
import operator
import secrets
import shutil
import random
import re
import smtplib
import ssl
import time

from base64 import b64decode, b64encode
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from email.message import EmailMessage
from functools import cached_property, lru_cache
from io import BytesIO
from pathlib import Path
from typing import Any, TYPE_CHECKING, overload, Literal
from collections.abc import Iterable
from urllib.parse import urlparse, urljoin, parse_qs, urlencode
from uuid import uuid4, UUID
from zipfile import ZipFile, ZIP_DEFLATED

import cryptography.exceptions
import mmh3
import orjson

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from dateparser import parse
from defang import defang  # type: ignore[import-untyped]
from har2tree import CrawledTree, HostNode, URLNode, Har2TreeError
from html_to_markdown import convert
from lacuscore import (LacusCore, CaptureStatus as CaptureStatusCore,
                       # CaptureResponse as CaptureResponseCore)
                       CaptureResponseJson,
                       # CaptureSettings as CaptureSettingsCore
                       )
from lookyloo_models import CaptureSettingsError
from PIL import Image, UnidentifiedImageError
from playwrightcapture import get_devices
from pure_magic_rs import MagicDb
from pydantic import ValidationError
from pylacus import (PyLacus, CaptureStatus as CaptureStatusPy
                     # CaptureResponse as CaptureResponsePy,
                     # CaptureResponseJson as CaptureResponseJsonPy,
                     # CaptureSettings as CaptureSettingsPy
                     )
from pymisp import MISPAttribute, MISPEvent, MISPObject
from pymisp.tools import FileObject
from pysecuritytxt import PySecurityTXT, SecurityTXTNotAvailable
from pylookyloomonitoring import PyLookylooMonitoring
from redis import ConnectionPool, Redis
from redis.connection import UnixDomainSocketConnection
from requests.exceptions import Timeout as RequestsTimeout
from rfc3161_client import (TimeStampResponse, VerifierBuilder, VerificationError,
                            decode_timestamp_response)

from lookyloo_models import (LookylooCaptureSettings, AutoReportSettings, MonitorCaptureSettings,
                             Cookie, LookylooCaptureSettingsError)

from .capturecache import CaptureCache, CapturesIndex
from .context import Context
from .default import (LookylooException, get_homedir, get_config, get_socket_path,
                      ConfigError, safe_create_dir)
from .exceptions import (MissingCaptureDirectory, DuplicateUUID, NoValidHarFile,
                         LacusUnreachable, LacusUnknown, LookylooPrivateCapture,
                         UUIDMissingInCache, NotCached, UnknownUUID, ZipBomb, TreeNeedsRebuild)
from .helpers import (get_captures_dir, get_email_template, get_tt_template,
                      get_resources_hashes, get_taxonomies,
                      uniq_domains, ParsedUserAgent, UserAgents,
                      get_useragent_for_requests, load_takedown_filters,
                      global_proxy_for_requests, load_user_config,
                      get_indexing, get_error_screenshot,
                      trusted_store, safe_decompress, LookylooCacheLogAdapter
                      )
from .modules import (MISPs, PhishingInitiative, UniversalWhois,
                      UrlScan, VirusTotal, Phishtank, Hashlookup,
                      Pandora, URLhaus, CIRCLPDNS, IPGeolookup, BGPRanking)


if TYPE_CHECKING:
    from playwright.async_api import StorageState
    from playwrightcapture import FramesResponse


# Standard HTML5 email validation pattern (same as the WHATWG <input type="email"> spec).
# \A and \Z anchors (rather than ^/$) reject any embedded or trailing newline, blocking
# Reply-To header injection.
EMAIL_RE = re.compile(r"\A[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\Z")



@lru_cache(maxsize=16)
def _read_har_files(signature: tuple[tuple[str, int, int], ...]) -> dict[str, Any]:
    '''The HAR file(s) of a capture, without the bodies (content.text of the responses,
    postData.text of the requests), kept in memory for the next calls: reading and
    parsing a HAR file of tens of MB took about 0.6 s for each URL opened in the details
    of a node. signature: (path, mtime, size) of each file, so a file written again is
    read again. Read only: callers copy what they change (Lookyloo.get_har_entries).'''
    to_return: dict[str, Any] = {'pages': [], 'entries': []}
    for path, _, _ in signature:
        har_file = Path(path)
        with (gzip.open(har_file, 'rb') if har_file.suffix == '.gz' else har_file.open('rb')) as f:
            har_log = orjson.loads(f.read())['log']
        for key in ('creator', 'browser'):
            if key in har_log and key not in to_return:
                to_return[key] = har_log[key]
        to_return['pages'] += har_log.get('pages', [])
        for entry in har_log.get('entries', []):
            entry['response'].get('content', {}).pop('text', None)
            if 'postData' in entry['request']:
                entry['request']['postData'].pop('text', None)
            to_return['entries'].append(entry)
    return to_return


class Lookyloo():
    # The max uncompressed size for an compressed Lookyloo export we load on the instance.
    MAX_TOTAL_UNCOMPRESSED_SIZE = 1000 * 1024 * 1024  # 1G

    def __init__(self, cache_max_size: int | None=None) -> None:
        '''Initialize lookyloo.
        :param cache_max_size: The maximum size of the cache. Alows to display captures metadata without getting it from redis
                               This cache is *not* useful for background indexing or pickle building, only for the front end.
                               So it should always be None *unless* we're running the background processes.
        '''
        self.logger = logging.getLogger(f'{self.__class__.__name__}')
        self.logger.setLevel(get_config('generic', 'loglevel'))
        self.user_agents = UserAgents()
        self.is_public_instance = get_config('generic', 'public_instance')
        self.public_domain = get_config('generic', 'public_domain')

        self.global_proxy = {}
        if global_proxy := get_config('generic', 'global_proxy'):
            if global_proxy.get('enable'):
                self.global_proxy = copy.copy(global_proxy)
                self.global_proxy.pop('enable')

        self.securitytxt = PySecurityTXT(useragent=get_useragent_for_requests(), proxies=global_proxy_for_requests())
        self.taxonomies = get_taxonomies()

        self.redis_pool: ConnectionPool = ConnectionPool(connection_class=UnixDomainSocketConnection,
                                                         path=get_socket_path('cache'), decode_responses=True)
        self.capture_dir: Path = get_captures_dir()

        self._priority = get_config('generic', 'priority')
        self.headed_allowed = get_config('generic', 'allow_headed')
        self.force_trusted_timestamp = get_config('generic', 'force_trusted_timestamp')

        self.archive_in_days = get_config('generic', 'archive')
        self.time_delta_on_index = timedelta(**get_config('generic', 'time_delta_on_index'))
        if self.time_delta_on_index.days > self.archive_in_days:
            raise ConfigError(f'Captures older than {self.archive_in_days} days are archived, but the most recent {self.time_delta_on_index.days} are supposed to be on the index.')

        self.default_public = get_config('generic', 'default_public')
        _p = get_config('generic', 'private_captures')
        self.default_private = _p.get('default_private')
        self.default_seed_expire = _p.get('default_seed_expire')
        if self.default_public and self.default_private:
            raise ConfigError('Cannot have default public and default private true in the settings.')

        # When we have absolutely no lacuses available for a while, everything is super slow
        # set it to None by default, and add a retry timer
        self.__lacus_retry_at: datetime | None = None
        self.__lacus_retry_interval: timedelta = timedelta(minutes=5)
        self.default_lacus: str = '_auto_default'
        self._lacus: dict[str, PyLacus | LacusCore] = {}

        self._lacuses_config: dict[str, dict[str, str]] = defaultdict(dict)
        self._lacuses_groups: dict[str, list[str]] = defaultdict(list)
        if remote_lacus_config := get_config('generic', 'remote_lacus'):
            if remote_lacus_config.get('enable'):
                # No groups, as we have one remote instance
                self._lacuses_config[self.default_lacus] = {'url': remote_lacus_config['url'],
                                                            # Just to normalze the settings
                                                            'name': self.default_lacus}

        # if both are enabled, the config is wrong => exception
        if remote_lacus_config := get_config('generic', 'multiple_remote_lacus'):
            if remote_lacus_config.get('enable'):
                if self._lacuses_config:
                    raise ConfigError('You cannot use both remote_lacus and multiple_remote_lacus at the same time.')

                for lacus_config in remote_lacus_config.get('remote_lacus'):
                    if lacus_config['name'] in self._lacuses_config:
                        raise ConfigError(f'Duplicate name "{lacus_config["name"]}" in multiple_remote_lacus config.')
                    self._lacuses_config[lacus_config['name']] = lacus_config

                    if group := lacus_config.get('group'):
                        if group in self._lacuses_config:
                            raise ConfigError(f'A group name ({group}) cannot also be the name of a specific lacus name in multiple_remote_lacus config')
                        self._lacuses_groups[group].append(lacus_config['name'])

                remote_default = remote_lacus_config.get('default')
                if remote_default not in self._lacuses_config and remote_default not in self._lacuses_groups:
                    raise ConfigError(f'Default remote lacus ({remote_lacus_config.get("default")}) unknown in the lacuses, and is not a group either.')
                self.default_lacus = remote_lacus_config.get('default')

        if not self._lacuses_config:
            # Not using a remote instance
            self._lacuses_config[self.default_lacus] = {'name': self.default_lacus}

        # Initialize 3rd party components
        # ## Initialize MISP(s)
        try_old_config = False
        # New config
        self.misps = MISPs(config_name='MultipleMISPs')
        if not self.misps.available:
            self.logger.warning('Unable to setup the MISPs module')
            try_old_config = True

        if try_old_config:
            # Legacy MISP config, now use MultipleMISPs key to support more than one MISP instance
            try:
                if misp_config := get_config('modules', 'MISP'):
                    misps_config = {'default': 'MISP', 'instances': {'MISP': misp_config}}
                    self.misps = MISPs(config=misps_config)
                    if self.misps.available:
                        self.logger.warning('Please migrate the MISP config to the "MultipleMISPs" key in the config, and remove the "MISP" key')
                    else:
                        self.logger.warning('Unable to setup the MISP module')
            except Exception:
                # The key was removed from the config, and the sample config
                pass

        # ## Done with MISP(s)

        self.pi = PhishingInitiative(config_name='PhishingInitiative')
        self.vt = VirusTotal(config_name='VirusTotal')
        self.uwhois = UniversalWhois(config_name='UniversalWhois')
        self.urlscan = UrlScan(config_name='UrlScan')
        self.phishtank = Phishtank(config_name='Phishtank')
        self.hashlookup = Hashlookup(config_name='Hashlookup')
        self.pandora = Pandora()
        self.urlhaus = URLhaus(config_name='URLhaus')
        self.circl_pdns = CIRCLPDNS(config_name='CIRCLPDNS')
        self.ip_geolookup = IPGeolookup(config_name='IPGeolookup')
        self.bgpranking = BGPRanking(config_name='BGPRanking')

        self.logger.info('Initializing context...')
        self.context = Context()
        self.logger.info('Context initialized.')
        self.logger.info('Initializing index...')
        self._captures_index = CapturesIndex(self.redis, self.context, maxsize=cache_max_size)
        self.logger.info('Index initialized.')

        self.magicdb = MagicDb()

    @property
    def monitoring(self) -> PyLookylooMonitoring | None:
        self._monitoring: PyLookylooMonitoring | None
        if (not get_config('generic', 'monitoring')
                or not get_config('generic', 'monitoring').get('enable')):
            # Not enabled, break immediately
            return None
        try:
            if hasattr(self, '_monitoring') and self._monitoring and self._monitoring.is_up:
                return self._monitoring
        except (TimeoutError, RequestsTimeout):
            self.logger.warning('Monitoring is temporarly (?) unreachable.')
            return None
        monitoring_config = get_config('generic', 'monitoring')
        monitoring = PyLookylooMonitoring(monitoring_config['url'], get_useragent_for_requests(), proxies=global_proxy_for_requests())
        if monitoring.is_up:
            self._monitoring = monitoring
            return self._monitoring
        return None

    @property
    def monitoring_public_url(self) -> str:
        """URL of monitoring reachable by the users"""
        monitoring_config = get_config('generic', 'monitoring') or {}
        public_url = monitoring_config.get('public_url') or monitoring_config.get('url', '')
        return public_url.rstrip('/')

    def _get_lacus_from_group(self, group: str) -> str:
        lacuses_up = []
        for name in self._lacuses_groups[group]:
            _l = self.lacus.get(name)
            # NOTE: It cannot be a LacusCore anyway
            if isinstance(_l, PyLacus):
                if _l.is_up:
                    lacuses_up.append(name)
        if lacuses_up:
            # choose from a lacus instance that is up
            return random.choice(lacuses_up)
        else:
            # none of them are up, get the first one in the list
            return self._lacuses_groups[group][0]

    @property
    def redis(self) -> Redis:  # type: ignore[type-arg]
        return Redis(connection_pool=self.redis_pool)

    def add_seed(self, capture_uuid: str, expire: str | None) -> tuple[str, datetime | None]:
        seed = secrets.token_urlsafe()
        expire_at = None
        if expire:
            expire_at = parse(expire)
        if not expire_at and self.default_seed_expire:
            # expire_at will be None if it cannot figure out what the expire string meant
            # self.default_seed_expire can be None
            expire_at = parse(self.default_seed_expire)
        self.redis.set(name=f'seed:{seed}', exat=int(expire_at.timestamp()) if expire_at else None, value=capture_uuid)
        return seed, expire_at

    def get_seed_expire_at(self, seed: str) -> datetime | None:
        if _expire_ts := self.redis.expiretime(f'seed:{seed}'):  # type: ignore[attr-defined]
            return datetime.fromtimestamp(_expire_ts)
        return None

    def __enable_remote_lacus(self, lacus_url: str) -> PyLacus:
        '''Enable remote lacus'''
        self.logger.info("Remote lacus enabled, trying to set it up...")
        lacus_retries = 1
        while lacus_retries > 0:
            lacus = PyLacus(lacus_url, useragent=get_useragent_for_requests(),
                            proxies=global_proxy_for_requests())
            if lacus.is_up:
                self.logger.info(f"Remote lacus enabled to {lacus_url}.")
                break
            lacus_retries -= 1
            self.logger.warning(f"Unable to setup remote lacus to {lacus_url}, trying again {lacus_retries} more time(s).")
            time.sleep(.5)
        else:
            raise LacusUnreachable(f'Remote lacus ({lacus_url}) is enabled but unreachable.')
        return lacus

    @cached_property
    def lacus(self) -> dict[str, PyLacus | LacusCore]:
        if self.__lacus_retry_at and self.__lacus_retry_at > datetime.now():
            raise LacusUnreachable(f'Remote lacus is enabled was unreachable. Retry at {self.__lacus_retry_at.isoformat()}')
        self.__lacus_retry_at = None
        for name, config in self._lacuses_config.items():
            if 'url' in config:
                try:
                    self._lacus[name] = self.__enable_remote_lacus(config['url'])
                except LacusUnreachable as e:
                    self.logger.warning(f'Unable to setup remote lacus {config["name"]}: {e}')
            else:
                # use LacusCore
                # We need a redis connector that doesn't decode.
                redis: Redis = Redis(unix_socket_path=get_socket_path('cache'))  # type: ignore[type-arg]
                self._lacus[name] = LacusCore(redis, tor_proxy=get_config('generic', 'tor_proxy'),
                                              i2p_proxy=get_config('generic', 'i2p_proxy'),
                                              tt_settings=get_config('generic', 'trusted_timestamp_settings'),
                                              max_capture_time=get_config('generic', 'max_capture_time'),
                                              only_global_lookups=get_config('generic', 'only_global_lookups'),
                                              headed_allowed=self.headed_allowed,
                                              loglevel=get_config('generic', 'loglevel'))

        if not self._lacus:
            self.__lacus_retry_at = datetime.now() + self.__lacus_retry_interval
            raise LacusUnreachable('Unable to connect to any of the lacuses in the config.')

        return self._lacus

    def add_context(self, *, ressource_hash: str, legitimate: bool, malicious: bool,
                    details: dict[str, dict[str, str]]) -> None:
        '''Adds context information to a capture or a URL node'''
        if malicious:
            self.context.add_malicious(ressource_hash, details['malicious'])
        if legitimate:
            self.context.add_legitimate(ressource_hash, details['legitimate'])

    def add_to_legitimate(self, capture: CaptureCache, /, hostnode_uuid: str | None=None,
                          urlnode_uuid: str | None=None) -> None:
        '''Mark a full capture as legitimate.
        Iterates over all the nodes and mark them all as legitimate too.'''
        self.context.mark_as_legitimate(capture.tree, hostnode_uuid, urlnode_uuid)

    def remove_pickle(self, capture_uuid: str, /) -> None:
        '''Remove the pickle from a specific capture.'''
        self._captures_index.remove_pickle(capture_uuid)

    def rebuild_cache(self) -> None:
        '''Flush and rebuild the redis cache. Doesn't remove the pickles.
        The cached captures will be rebuild when loading the index.'''
        self.redis.flushdb()

    def rebuild_all(self) -> None:
        '''Flush and rebuild the redis cache, and delete all the pickles.
        The captures will be rebuilt by the background indexer'''
        self._captures_index.rebuild_all()

    def get_urlnode_from_tree(self, tree: CrawledTree, /, node_uuid: str) -> URLNode:
        '''Get a URL node from a tree, by UUID'''
        return tree.root_hartree.get_url_node_by_uuid(node_uuid)

    def get_urlnodes_from_tree(self, tree: CrawledTree, /, node_uuids: Iterable[str]) -> list[URLNode]:
        '''Get a list of URL nodes from a tree, by UUID'''
        return [tree.root_hartree.get_url_node_by_uuid(node_uuid) for node_uuid in node_uuids]

    def get_hostnode_from_tree(self, tree: CrawledTree, /, node_uuid: str) -> HostNode:
        '''Get a host node from a tree, by UUID'''
        return tree.root_hartree.get_host_node_by_uuid(node_uuid)

    def get_hostnodes_from_tree(self, tree: CrawledTree, /, node_uuids: Iterable[str]) -> list[HostNode]:
        '''Get a list of host nodes from a tree, by UUID'''
        return [tree.root_hartree.get_host_node_by_uuid(node_uuid) for node_uuid in node_uuids]

    def get_statistics(self, capture: CaptureCache) -> dict[str, Any]:
        '''Get the statistics of a capture.'''
        return capture.tree.root_hartree.stats

    def get_info(self, capture: CaptureCache) -> dict[str, Any]:
        '''Get basic information about the capture.'''
        to_return = {'uuid': capture.uuid,
                     'url': capture.url if hasattr(capture, 'url') else 'Unable to get URL for the capture'}
        if hasattr(capture, 'error') and capture.error:
            to_return['error'] = capture.error
        if hasattr(capture, 'title'):
            to_return['title'] = capture.title
        if hasattr(capture, 'timestamp'):
            to_return['capture_time'] = capture.timestamp.isoformat()
        if hasattr(capture, 'user_agent') and capture.user_agent:
            to_return['user_agent'] = capture.user_agent
        if hasattr(capture, 'referer'):
            to_return['referer'] = capture.referer if capture.referer else ''
        return to_return

    def get_meta(self, capture: CaptureCache) -> dict[str, str]:
        '''Get the meta informations from a capture (mostly, details about the User Agent used.)'''
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        metafile = capture.capture_dir / 'meta'
        if metafile.exists():
            with metafile.open('rb') as f:
                return orjson.loads(f.read())

        if not capture.user_agent:
            return {}
        meta = {}
        ua = ParsedUserAgent(capture.user_agent)
        meta['user_agent'] = ua.string
        if ua.platform:
            meta['os'] = ua.platform
        if ua.browser:
            if ua.version:
                meta['browser'] = f'{ua.browser} {ua.version}'
            else:
                meta['browser'] = ua.browser

        if not meta:
            # UA not recognized
            logger.info(f'Unable to recognize the User agent: {ua}')
        with metafile.open('wb') as f:
            f.write(orjson.dumps(meta))
        return meta

    def get_capture_settings_queue(self, capture_uuid: str) -> LookylooCaptureSettings | None:
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture_uuid})
        try:
            if capture_settings := self.redis.hgetall(capture_uuid):
                return LookylooCaptureSettings.model_validate(capture_settings)
            return None
        except CaptureSettingsError as e:
            logger.warning(f'Invalid capture settings (queue): {e}')
            raise e
        except ValidationError as e:
            logger.warning(f'Invalid capture settings (queue): {e}')
            raise LookylooCaptureSettingsError('Invalid capture settings', e)

    def index_capture(self, capture: CaptureCache, /, *, authenticated: bool) -> tuple[bool, str]:
        """This method is called from the web interface (trigger indexing).
        If the index is slow, it is automatically added in the backlog and will be processed ASAP"""

        try:
            if capture.private:
                # Do not index the private captures in public index
                # NOTE: the unlisted captures are still in the index on-demand from the user, it is expected.
                public_index_done = False
            else:
                public_index_done = get_indexing().index_capture(capture.uuid, capture.capture_dir, force_manual=authenticated)
            if get_config('generic', 'index_everything'):
                full_index_done = get_indexing(full=True).index_capture(capture.uuid, capture.capture_dir, force_manual=authenticated)
            else:
                # quietly ignore it
                full_index_done = True

            if authenticated:
                if public_index_done and full_index_done:
                    return True, 'Indexing in public and full index done.'
                elif capture.private and full_index_done:
                    return True, 'Indexing in full index only (private capture).'
                else:
                    return False, f'One of the index failed: Public: {public_index_done} / Full: {full_index_done}.'
            else:
                if public_index_done:
                    return True, 'Indexing done.'
                elif capture.private:
                    return False, 'Cannot index private capture.'
                elif get_indexing().is_slow:
                    return False, 'The capture will be indexed later (slow).'
                else:
                    return False, 'Unable to index capture, retry later.'
        except TreeNeedsRebuild:
            self.logger.info(f'Cannot index {capture.uuid}, need to rebuild the tree first.')
            self.redis.sadd('lazy_background_build', capture.uuid)
            return False, 'Unable to index capture, tree not built, retry later.'
        except Exception as e:
            self.logger.warning(f'Unable to index capture {capture.uuid}: {e}')
            self.remove_pickle(capture.uuid)
            return False, 'Unable to index capture, capture cache broken, retry later.'

    def categorize_capture(self, capture: CaptureCache, /, categories: list[str], *, as_admin: bool) -> tuple[set[str], set[str]]:
        '''Add a category (MISP Taxonomy tag) to a capture.'''
        if not get_config('generic', 'enable_categorization'):
            return set(), set()

        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        # Make sure the category is mappable to the content-classification taxonomy
        valid_categories = set()
        invalid_categories = set()
        for category in categories:
            try:
                taxonomy, predicate, name = self.taxonomies.revert_machinetag(category)  # type: ignore[misc]
                if not (taxonomy and predicate and name) or taxonomy.name != 'content-classification':
                    logger.warning(f'Unexpected category: {category}')
                    invalid_categories.add(category)
                else:
                    valid_categories.add(category)
            except (IndexError, KeyError):
                logger.warning(f'Unknown category: {category}')
                invalid_categories.add(category)

        if as_admin:
            # Keep categories that aren't a part of the content-classification taxonomy, force the rest
            current_categories = {c for c in capture.categories if not c.startswith('content-classification')}
            current_categories |= valid_categories
            current_categories |= invalid_categories
        else:
            # Only add categories.
            current_categories = capture.categories
            current_categories |= valid_categories
        capture.categories = current_categories

        get_indexing().reindex_categories_capture(capture.uuid)
        if get_config('generic', 'index_everything'):
            get_indexing(full=True).reindex_categories_capture(capture.uuid)
        return valid_categories, invalid_categories

    def uncategorize_capture(self, capture_uuid: str, seed: str | None, /, category: str) -> None:
        '''Remove a category (MISP Taxonomy tag) from a capture.'''
        if not get_config('generic', 'enable_categorization'):
            return
        categ_file = self.capture_cache(capture_uuid, seed=seed).capture_dir / 'categories'
        # get existing categories if possible
        if categ_file.exists():
            with categ_file.open() as f:
                current_categories = {line.strip() for line in f.readlines()}
        else:
            current_categories = set()
        if category in current_categories:
            current_categories.remove(category)
            with categ_file.open('w') as f:
                f.writelines(f'{t}\n' for t in current_categories)
        get_indexing().reindex_categories_capture(capture_uuid)
        if get_config('generic', 'index_everything'):
            get_indexing(full=True).reindex_categories_capture(capture_uuid)

    def trigger_modules(self, capture: CaptureCache, /, force: bool, auto_trigger: bool, as_admin: bool) -> dict[str, Any]:
        '''Launch the 3rd party modules on a capture.
        It uses the cached result *if* the module was triggered the same day.
        The `force` flag re-triggers the module regardless of the cache.'''

        self.uwhois.capture_default_trigger(capture, force=force, auto_trigger=auto_trigger, as_admin=as_admin)
        self.hashlookup.capture_default_trigger(capture, force=force, auto_trigger=auto_trigger, as_admin=as_admin)

        to_return: dict[str, dict[str, Any]] = {'PhishingInitiative': {}, 'VirusTotal': {}, 'UrlScan': {},
                                                'URLhaus': {}}
        to_return['PhishingInitiative'] = self.pi.capture_default_trigger(capture, force=force, auto_trigger=auto_trigger, as_admin=as_admin)
        to_return['VirusTotal'] = self.vt.capture_default_trigger(capture, force=force, auto_trigger=auto_trigger, as_admin=as_admin)
        to_return['UrlScan'] = self.urlscan.capture_default_trigger(capture, force=force, auto_trigger=auto_trigger, as_admin=as_admin)
        to_return['Phishtank'] = self.phishtank.capture_default_trigger(capture, force=force, auto_trigger=auto_trigger, as_admin=as_admin)
        to_return['URLhaus'] = self.urlhaus.capture_default_trigger(capture, force=force, auto_trigger=auto_trigger, as_admin=as_admin)
        return to_return

    def get_modules_responses(self, capture: CaptureCache) -> dict[str, Any]:
        '''Get the responses of the modules from the cached responses on the disk'''
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})

        if not hasattr(capture, 'url'):
            logger.warning('The capture does not have a URL in the cache, it is broken.')
            return {}

        to_return: dict[str, Any] = {}
        if self.vt.available:
            to_return['vt'] = {}
            if hasattr(capture, 'redirects') and capture.redirects:
                for redirect in capture.redirects:
                    to_return['vt'][redirect] = self.vt.get_url_lookup(redirect)
            else:
                to_return['vt'][capture.url] = self.vt.get_url_lookup(capture.url)
        if self.pi.available:
            to_return['pi'] = {}
            if hasattr(capture, 'redirects') and capture.redirects:
                for redirect in capture.redirects:
                    to_return['pi'][redirect] = self.pi.get_url_lookup(redirect)
            else:
                to_return['pi'][capture.url] = self.pi.get_url_lookup(capture.url)
        if self.phishtank.available:
            to_return['phishtank'] = {'urls': {}, 'ips_hits': {}}
            if hasattr(capture, 'redirects') and capture.redirects:
                for redirect in capture.redirects:
                    to_return['phishtank']['urls'][redirect] = self.phishtank.get_url_lookup(redirect)
            else:
                to_return['phishtank']['urls'][capture.url] = self.phishtank.get_url_lookup(capture.url)
            ips_hits = self.phishtank.lookup_ips_capture(capture)
            if ips_hits:
                to_return['phishtank']['ips_hits'] = ips_hits
        if self.urlhaus.available:
            to_return['urlhaus'] = {'urls': {}}
            if hasattr(capture, 'redirects') and capture.redirects:
                for redirect in capture.redirects:
                    to_return['urlhaus']['urls'][redirect] = self.urlhaus.get_url_lookup(redirect)
            else:
                to_return['urlhaus']['urls'][capture.url] = self.urlhaus.get_url_lookup(capture.url)

        if self.urlscan.available:
            to_return['urlscan'] = {'submission': {}, 'result': {}}
            to_return['urlscan']['submission'] = self.urlscan.get_url_submission(capture)
            if to_return['urlscan']['submission'] and 'uuid' in to_return['urlscan']['submission']:
                # The submission was done, try to get the results
                result = self.urlscan.url_result(capture)
                if 'error' not in result:
                    to_return['urlscan']['result'] = result
        return to_return

    def change_visibility(self, capture_uuid: str, /, visibility: Literal['public', 'unlisted', 'private'], *, expire: str | None=None) -> tuple[bool, str | None]:
        """Change the visibility of the capture (public, unlisted, private)"""
        if visibility == 'private':
            if self._captures_index.hide(capture_uuid, make_private=True):
                seed, _ = self.add_seed(capture_uuid, expire=expire)
                return True, seed
        elif visibility == 'unlisted':
            if self._captures_index.hide(capture_uuid, make_private=False):
                return True, None
        else:
            if self._captures_index.make_public(capture_uuid):
                return True, None
        return False, None

    def remove_capture(self, capture: CaptureCache) -> None:
        """Remove the capture, it won't be accessible anymore."""

        removed_captures_dir = get_homedir() / 'removed_captures'
        removed_captures_dir.mkdir(parents=True, exist_ok=True)
        shutil.move(str(capture.capture_dir), str(removed_captures_dir / capture.capture_dir.name))

    def update_tree_cache_info(self, process_id: int, classname: str) -> None:
        self.redis.hset('tree_cache', f'{process_id}|{classname}', str(self._captures_index.lru_cache_status()))

    def clear_tree_cache(self) -> None:
        self._captures_index.cache_clear()

    def get_recent_captures(self, /, public: bool = True, *, since: datetime | str | float | None=None,
                            before: datetime | float | str | None=None) -> list[str]:
        '''Get the captures that were done between two dates

        :param public: is true, skip hidden and private captures.
        :param since: the oldest date to get captures from, None will start from 1 day prior to the before value
        :param before: the newest date to get captures from, None will end on the newest capture
        '''
        if not before:
            _before = datetime.now().timestamp()
        elif isinstance(before, datetime):
            _before = before.timestamp()
        elif isinstance(before, str):
            # try to parse that
            if b := parse(before):
                _before = b.timestamp()
        else:
            _before = before

        if not since:
            _since = (datetime.fromtimestamp(_before) - timedelta(days=1)).timestamp()
        elif isinstance(since, datetime):
            _since = since.timestamp()
        elif isinstance(since, str):
            # try to parse that
            if s := parse(since):
                _since = s.timestamp()
        else:
            _since = since

        if public:
            return self.redis.zrevrangebyscore('recent_captures_public', _before, _since)
        else:
            return self.redis.zrevrangebyscore('recent_captures', _before, _since)

    def sorted_capture_cache(self, capture_uuids: Iterable[str] | None=None,
                             cached_captures_only: bool=True,
                             index_cut_time: datetime | None=None,
                             public: bool=True,
                             *, session_known_private: dict[str, str] | None=None,
                             session_is_admin: bool=False) -> list[CaptureCache]:
        '''Get all the captures in the cache, sorted by timestamp (new -> old).
        By default, this method will only return the captures that are currently cached.'''
        # Make sure we do not try to load archived captures that would still be in 'lookup_dirs'
        cut_time = (datetime.now() - timedelta(days=self.archive_in_days - 1))
        if index_cut_time:
            if index_cut_time < cut_time:
                index_cut_time = cut_time
        else:
            index_cut_time = cut_time

        if capture_uuids is None:
            capture_uuids = self.get_recent_captures(public=public, since=index_cut_time)
            # NOTE: we absolutely have to respect the cached_captures_only setting and
            #       never overwrite it. This method is called to display the index
            #       and if we try to display everything, including the non-cached entries,
            #       the index can get stuck building a lot of captures
            # cached_captures_only = False
        elif capture_uuids:
            # someone requested a list of uuids. If the request was done with cached_captures_only=False
            # they should be build below, but sometimes it takes too long for the UI and it fails
            # adding them in lazy background build means they will be processed soon-ish
            # and be ready for a subsequent request
            self.redis.sadd('lazy_background_build', *capture_uuids)

        if not capture_uuids:
            # No recent captures on the instance
            return []

        all_cache: list[CaptureCache] = []

        for uuid in capture_uuids:
            try:
                if session_is_admin:
                    c = self.capture_cache(uuid, unsafe=True, quick=cached_captures_only)
                else:
                    c = self.capture_cache(uuid, seed=session_known_private.get(uuid) if session_known_private else None, quick=cached_captures_only)
                if hasattr(c, 'timestamp'):
                    all_cache.append(c)
                else:
                    self.logger.warning(f'Timestamp missing for {uuid}, skipping.')
            except UUIDMissingInCache:
                self.logger.info(f'Skipping {uuid}, not in cache (ongoing?).')
            except NotCached:
                self.logger.info(f'Skipping {uuid}, not cached yet.')
            except LookylooPrivateCapture:
                self.logger.warning(f'Skipping {uuid}: Private capture.')
            except Exception as e:
                self.logger.warning(f'Skipping {uuid}: {e}.')

        all_cache.sort(key=operator.attrgetter('timestamp'), reverse=True)
        return all_cache

    def get_lacus_info(self) -> dict[str, dict[str, Any]]:
        to_return: dict[str, dict[str, Any]] = {}
        for remote_lacus_name, _lacus in self.lacus.items():
            if isinstance(_lacus, LacusCore):
                # one, local, doesn't expose proxies.
                to_return[self.default_lacus] = {'settings': _lacus.settings(),
                                                 'devices': _lacus.playwright_devices(),
                                                 'is_up': True}
                break

            # if the lacus instance is part of a group, use the group name
            if group := self._lacuses_config[remote_lacus_name].get('group'):
                if to_return.get(group) and to_return[group]['is_up']:
                    # already got that group, all the entries should have the same settings.
                    continue
                public_name = group
            else:
                public_name = remote_lacus_name

            to_return[public_name] = {}
            if not _lacus.is_up:
                self.logger.warning(f'Lacus "{remote_lacus_name}" is not up.')
                to_return[public_name]['is_up'] = False
                continue
            to_return[public_name]['is_up'] = True
            try:
                if proxies := _lacus.proxies():
                    # We might have other settings in the future.
                    to_return[public_name]['proxies'] = proxies
                if devices := _lacus.playwright_devices():
                    to_return[public_name]['devices'] = devices
            except Exception as e:
                # We cannot connect to Lacus, skip it.
                self.logger.warning(f'Unable to get infos from Lacus "{remote_lacus_name}": {e}.')
                continue
            try:
                # settings is a new feature, it will fail on old versions of lacus
                if settings := _lacus.settings():
                    to_return[public_name]['settings'] = settings
            except Exception as e:
                # cannot get settings
                self.logger.warning(f'Unable to get settings from Lacus "{remote_lacus_name}": {e}.')
                continue
        if not to_return:
            raise ConfigError('Unable to configure any lacus.')
        return to_return

    def get_settings_to_capture(self, capture_uuid: str, /) -> LookylooCaptureSettings | None:
        """Try to get settings, but only from redis (capture not finished)"""
        try:
            if not self.redis.exists(capture_uuid):
                # avoids adding the uuid in an empty hash.
                return None
            if not self.redis.hexists(capture_uuid, 'uuid'):
                # old format, failsafe
                self.redis.hset(capture_uuid, 'uuid', capture_uuid)
            if _cs := self.redis.hgetall(capture_uuid):
                if len(_cs) == 1:
                    # that that was an unknown UUID set in the hash by mistake, removing it
                    self.redis.delete(capture_uuid)
                    return None
                return LookylooCaptureSettings.model_validate(_cs)
            else:
                self.logger.debug(f'[{capture_uuid}] Unable to get settings (from redis).')
                return None
        except CaptureSettingsError as e:
            self.logger.warning(f'[{capture_uuid}] Invalid capture settings: {e}')
            raise LookylooCaptureSettingsError('Invalid capture settings') from e
        except ValidationError as e:
            self.logger.warning(f'[{capture_uuid}] Invalid capture settings: {e}')
            raise LookylooCaptureSettingsError('Invalid capture settings') from e

    def get_lacus_capture_status(self, capture_settings: LookylooCaptureSettings, /) -> CaptureStatusCore | CaptureStatusPy:
        """This mehod is meant to check if the capture is done on Lacus side, **not** if it exists in lookyloo
        If the settings aren't there as-is in redis, the call is irrelevant."""

        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture_settings.uuid})
        if not capture_settings.remote_lacus_name:
            logger.info('The capture was stored without a lacus name, fallback to default.')
            capture_settings.remote_lacus_name = self.default_lacus
        lacus = self.lacus.get(capture_settings.remote_lacus_name)
        if not lacus:
            logger.warning(f'Lacus named "{capture_settings.remote_lacus_name}" in unknown. Should not happen (?).')
            raise LacusUnknown('Attempted to connect to an unknown Lacus instance.')

        if not capture_settings.uuid:
            raise LookylooCaptureSettingsError('UUID missing in settings, old format, should not happen.')

        try:
            return lacus.get_capture_status(capture_settings.uuid)
        except LacusUnreachable as e:
            logger.warning(f'Unable to connect to lacus: {e}')
            raise e
        except Exception as e:
            logger.warning(f'Unable to get the status from lacus: {e}')
            raise LookylooException(f'Unexpected error while getting status from Lacus: {e}')

    def get_capture_status(self, capture_uuid: str, /) -> CaptureStatusCore | CaptureStatusPy:
        '''Returns the status (queued, ongoing, done, or UUID unknown)'''
        if self.redis.hexists('lookup_dirs', capture_uuid) or self.redis.hexists('lookup_dirs_archived', capture_uuid):
            # capture done and stored
            return CaptureStatusCore.DONE

        if self.redis.sismember('ongoing', capture_uuid):
            # Post-processing on lookyloo's side
            return CaptureStatusCore.ONGOING

        try:
            # check if the capture is known in lacus
            if capture_settings := self.get_settings_to_capture(capture_uuid):
                lacus_status = self.get_lacus_capture_status(capture_settings)
            else:
                # The capture settings don't exist
                lacus_status = CaptureStatusCore.UNKNOWN
        except Exception as e:
            self.logger.error(f'Unable to get the status for {capture_uuid}: {e}')
            return CaptureStatusCore.UNKNOWN

        if (lacus_status in [CaptureStatusCore.UNKNOWN, CaptureStatusPy.UNKNOWN]
                and self.redis.zscore('to_capture', capture_uuid) is not None):
            # Lacus doesn't know it, but it is in to_capture. Happens if we check before it's picked up by Lacus.
            return CaptureStatusCore.QUEUED
        elif lacus_status in [CaptureStatusCore.DONE, CaptureStatusPy.DONE]:
            # Done on lacus side, but not processed by Lookyloo yet (it would be in lookup_dirs)
            return CaptureStatusCore.ONGOING
        return lacus_status

    def uuid_exists_in_cache(self, capture_uuid: str) -> bool:
        """If true, the capture is know, and ready"""
        if capture_uuid in self._captures_index.cached_captures:
            return True
        if self.redis.hexists('lookup_dirs', capture_uuid):
            return True
        if self.redis.hexists('lookup_dirs_archived', capture_uuid):
            return True
        return False

    def capture_is_private(self, capture_uuid: str) -> bool:
        try:
            if _s := self.get_capture_settings_queue(capture_uuid):
                # check setting in the queue
                return _s.private
            if self.get_capture_status(capture_uuid) == CaptureStatusCore.DONE:
                return self._captures_index.capture_is_private(capture_uuid)
        except UUIDMissingInCache as e:
            # reraise the exception with a more helpfull error message
            raise UUIDMissingInCache('Cannot find this UUID in the cache, unknown privacy status.') from e
        raise UnknownUUID('Cannot find the privacy status of this capture.')

    def capture_seed_valid(self, capture_uuid: str, seed: str | None) -> bool:
        if not seed:
            return False
        return self._captures_index.check_seed(capture_uuid, seed)

    @overload
    def capture_cache(self, capture_uuid: str, /, *, unsafe: bool, force_update: bool = False, quick: bool=False) -> CaptureCache:
        ...

    @overload
    def capture_cache(self, capture_uuid: str, /, *, seed: str | None, force_update: bool = False, quick: bool=False) -> CaptureCache:
        ...

    def capture_cache(self, capture_uuid: str, /, *, unsafe: bool=False, seed: str | None=None, force_update: bool = False, quick: bool=False) -> CaptureCache:
        """Get the cache from redis.
            * force_update: Reload the cache if needed (new format)
            * quick is True: Only return a cache **if** it is in valkey, doesn't try to build the tree.
            * quick is False: (the default) Builds the tree if needed => slow"""
        if not self.uuid_exists_in_cache(capture_uuid):
            raise UUIDMissingInCache(f'UUID {capture_uuid} does not exists in the cache (may be ongoing).')

        if quick:
            cache = self._captures_index._get_capture_cache_quick(capture_uuid, seed=seed, unsafe=unsafe)
            if not cache:
                raise NotCached(f'{capture_uuid} is not in the cache.')
            return cache

        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture_uuid})
        try:
            cache = self._captures_index._get_capture_cache(capture_uuid, seed=seed, unsafe=unsafe)
            if cache and force_update:
                needs_update = False
                if not cache.user_agent and not cache.error:
                    # 2022-12-07: New cache format, store the user agent and referers.
                    needs_update = True
                if not hasattr(cache, 'title') or not cache.title:
                    # 2023-17-27: The title should *always* be there,
                    # unless the HAR file is missing or broken
                    needs_update = True
                if needs_update:
                    self._captures_index.reload_cache(capture_uuid)
                    cache = self._captures_index._get_capture_cache(capture_uuid, seed=seed)
            return cache
        except NoValidHarFile as e:
            logger.debug('No HAR files, broken capture.')
            raise e
        except MissingCaptureDirectory as e:
            # The UUID is in the captures but the directory is not on the disk.
            logger.warning(f'Missing Directory: {e}')
            raise e
        except LookylooPrivateCapture as e:
            logger.warning('Attempted to get a private capture as a normal user')
            raise e
        except LookylooException as e:
            logger.warning(f'Lookyloo Exception: {e}')
            raise e
        except Exception as e:
            logger.exception(f'Unexpected exception: {e}')
            raise e

    def _apply_user_config(self, query: LookylooCaptureSettings, user_config: dict[str, Any]) -> LookylooCaptureSettings:
        def recursive_merge(dict1: dict[str, Any], dict2: dict[str, Any]) -> dict[str, Any]:
            # dict2 overwrites dict1
            for key, value in dict2.items():
                if key in dict1 and isinstance(dict1[key], dict) and isinstance(value, dict):
                    # Recursively merge nested dictionaries
                    dict1[key] = recursive_merge(dict1[key], value)
                else:
                    # Merge non-dictionary values
                    dict1[key] = value
            return dict1

        # merge
        if user_config.get('overwrite'):
            # config from file takes priority
            return LookylooCaptureSettings.model_validate(recursive_merge(query.model_dump(), user_config))
        else:
            return LookylooCaptureSettings.model_validate(recursive_merge(user_config, query.model_dump()))

    def _valid_category(self, category: str) -> bool:
        '''For now, an authenticated user can submit anything they want.
        Otherwise, it must be an existing category
        '''
        # Use the public index
        return category in get_indexing().categories

    def enqueue_capture(self, query: LookylooCaptureSettings | dict[str, Any], source: str, user: str, authenticated: bool, *, seed_expire: str | None) -> tuple[str, str | None]:
        '''Enqueue a query in the capture queue (used by the UI and the API for asynchronous processing)'''
        def get_priority(source: str, user: str, authenticated: bool) -> int:
            src_prio: int = self._priority['sources'][source] if source in self._priority['sources'] else -1
            if not authenticated:
                usr_prio = self._priority['users']['_default_anon']
                # reduce priority for anonymous users making lots of captures
                queue_size = self.redis.zscore('queues', f'{source}|{authenticated}|{user}')
                if queue_size is None:
                    queue_size = 0
                usr_prio -= int(queue_size / 10)
            else:
                usr_prio = self._priority['users'][user] if self._priority['users'].get(user) else self._priority['users']['_default_auth']
            return src_prio + usr_prio

        if isinstance(query, dict):
            query = LookylooCaptureSettings.model_validate(query)

        if query.uuid and self.uuid_exists_in_cache(query.uuid):
            # if get to this point and the UUID is known, drop it
            self.logger.warning(f'[{query.uuid}] Attempted to enqueue a capture with an existing UUID, replace it.')
            query.uuid = None

        if not authenticated:
            # cleanup settings for authenticated users
            if query.categories:
                # remove from the list of categories the ones we don't know
                query.categories = [c for c in query.categories if self._valid_category(c)]
            if query.with_video:
                # Only admin users can trigger a video recording.
                self.logger.warning(f'Attempt to trigger a video recording as user "{user}"')
                query.with_video = False
            if query.force:
                # Only admins can force a new capture with duplicate recent settings
                self.logger.warning(f'Unauthenticated user "{user}" attempted to force a capture.')
                query.force = False

        # NOTE: Make sure we have a useragent
        if not query.user_agent:
            # Catch case where the UA is broken on the UI, and the async submission.
            self.user_agents.user_agents  # triggers an update of the default UAs
        if not query.device_name and not query.user_agent:
            query.user_agent = self.user_agents.default['useragent']

        # merge DNT into headers
        if query.dnt:
            if query.headers is None:
                query.headers = {}
            query.headers['dnt'] = query.dnt

        if authenticated:
            if user_config := load_user_config(user):
                try:
                    query = self._apply_user_config(query, user_config)
                except CaptureSettingsError as e:
                    self.logger.critical(f'Unable to apply user config for {user}: {e}')
                    raise e

        priority = get_priority(source, user, authenticated)
        if priority < -100:
            # Someone is probably abusing the system with useless URLs, remove them from the index
            query.listing = False

        if not self.headed_allowed or query.headless is None:
            # Shouldn't be needed, but just in case, force headless
            query.headless = True

        try:
            lacus: LacusCore | PyLacus
            # 1. do we have a name?
            if not query.remote_lacus_name:
                # => fallback to default (can be a group)
                query.remote_lacus_name = self.default_lacus

            # 2. is it a group name?
            if query.remote_lacus_name in self._lacuses_groups:
                # => get a name from the lacuses in that group
                query.remote_lacus_name = self._get_lacus_from_group(query.remote_lacus_name)

            # 3. Get the connector
            if query.remote_lacus_name not in self.lacus:
                query.remote_lacus_name = self.default_lacus
            lacus = self.lacus[query.remote_lacus_name]
        except LacusUnreachable as e:
            self.logger.warning(f'Unable to enqueue capture: {e}')
            if query.uuid:
                perma_uuid = query.uuid
            else:
                perma_uuid = str(uuid4())
            query.not_queued = True
            # None of the lacuses are reachable, falling back to the default one
            query.remote_lacus_name = self.default_lacus
        else:
            try:
                perma_uuid = lacus.enqueue(
                    url=query.url,
                    document_name=query.document_name,
                    document=query.document,
                    # depth=query.depth,
                    browser=query.browser,
                    device_name=query.device_name,
                    user_agent=query.user_agent,
                    proxy=self.global_proxy if self.global_proxy else query.proxy,
                    general_timeout_in_sec=query.general_timeout_in_sec,
                    cookies=query.cookies,
                    storage=query.storage,
                    headers=query.headers,
                    http_credentials=query.http_credentials.model_dump() if query.http_credentials else None,
                    viewport=query.viewport.model_dump() if query.viewport else None,
                    referer=query.referer,
                    timezone_id=query.timezone_id,
                    locale=query.locale,
                    geolocation=query.geolocation.model_dump() if query.geolocation else None,
                    color_scheme=query.color_scheme,
                    rendered_hostname_only=query.rendered_hostname_only,
                    with_favicon=query.with_favicon,
                    with_video=query.with_video,
                    with_trusted_timestamps=True if self.force_trusted_timestamp else query.with_trusted_timestamps,
                    allow_tracking=query.allow_tracking,
                    java_script_enabled=query.java_script_enabled,
                    headless=query.headless,
                    remote_headfull=query.remote_headfull,
                    init_script=query.init_script,
                    uuid=query.uuid,
                    final_wait=query.final_wait,
                    force=query.force,
                    # recapture_interval=query.recapture_interval,
                    priority=priority
                )
                # it has been queued.
                query.not_queued = False
            except Exception as e:
                self.logger.exception(f'Unable to enqueue capture: {e}')
                if query.uuid:
                    # if it failed, and we have a uuid in the query, perma_uuid doesn't matter
                    perma_uuid = query.uuid
                else:
                    perma_uuid = str(uuid4())
                query.not_queued = True
        finally:
            if not self.uuid_exists_in_cache(perma_uuid):  # if true, already captured
                p = self.redis.pipeline()
                p.zadd('to_capture', {perma_uuid: priority})
                query.uuid = perma_uuid
                p.hset(perma_uuid, mapping=query.redis_dump())
                p.zincrby('queues', 1, f'{source}|{authenticated}|{user}')
                p.set(f'{perma_uuid}_mgmt', f'{source}|{authenticated}|{user}')
                p.execute()
        if query.private:
            seed, _ = self.add_seed(perma_uuid, expire=seed_expire if seed_expire else self.default_seed_expire)
            return perma_uuid, seed
        else:
            return perma_uuid, None

    def takedown_details(self, hostnode: HostNode) -> dict[str, Any]:
        if not self.uwhois.available:
            self.logger.warning('UWhois module not enabled, unable to use this method')
            raise LookylooException('UWhois module not enabled, unable to use this method')
        to_return = {'hostname': hostnode.name,
                     'contacts': self.uwhois.whois(hostnode.name, contact_email_only=True),  # List of emails from whois
                     'ips': {},  # ip: [list of contacts from whois]
                     'asns': {},  # ASN: [list of contacts from whois]
                     'all_emails': set()
                     }

        if to_return['contacts']:
            to_return['all_emails'] |= set(to_return['contacts'])

        if hasattr(hostnode, 'resolved_ips'):
            to_return['ips'] = {ip: self.uwhois.whois(ip, contact_email_only=True) for ip in set(hostnode.resolved_ips['v4']) | set(hostnode.resolved_ips['v6'])}
        else:
            self.logger.warning(f'No resolved IPs for {hostnode.name}')

        if hasattr(hostnode, 'ipasn'):
            to_return['asns'] = {asn['asn']: self.uwhois.whois(f'AS{asn["asn"]}', contact_email_only=True) for asn in hostnode.ipasn.values()}
        else:
            self.logger.warning(f'No IPASN for {hostnode.name}')

        # try to get contact from security.txt file
        try:
            txtfile = self.securitytxt.get(hostnode.name)
            parsed = self.securitytxt.parse(txtfile)
            to_return['securitytxt'] = parsed
            if 'contact' in parsed:
                if isinstance(parsed['contact'], str):
                    to_return['all_emails'].add(parsed['contact'].lstrip('mailto:'))
                else:
                    to_return['all_emails'] |= {contact.lstrip('mailto:') for contact in parsed['contact'] if contact.startswith('mailto:')}
        except SecurityTXTNotAvailable as e:
            self.logger.debug(f'Unable to get a security.txt file: {e}')

        for emails in to_return['ips'].values():
            to_return['all_emails'] |= set(emails)

        for emails in to_return['asns'].values():
            to_return['all_emails'] |= set(emails)

        # URLs specific details

        # # IPFS
        for url in hostnode.urls:
            for h in url.response['headers']:
                if h['name'].lower().startswith('x-ipfs'):
                    # got an ipfs thing
                    to_return['all_emails'].add('abuse@ipfs.io')
                    if 'urls' not in to_return:
                        to_return['urls'] = {'ipfs': {}}
                    if url.name not in to_return['urls']['ipfs']:
                        to_return['urls']['ipfs'][url.name] = ['abuse@ipfs.io']
                    else:
                        to_return['urls']['ipfs'][url.name].append('abuse@ipfs.io')
                    break

        to_return['all_emails'] = list(to_return['all_emails'])
        return to_return

    def takedown_filtered(self, hostnode: HostNode) -> set[str] | None:
        ignore_domains, ignore_emails, replace_list = load_takedown_filters()
        # checking if domain should be ignored
        pattern = r"(https?://)?(www\d?\.)?(?P<domain>[\w\.-]+\.\w+)(/\S*)?"
        if match := re.match(pattern, hostnode.name):
            # NOTE: the name may not be a hostname if the capture is not a URL.
            if re.search(ignore_domains, match.group("domain")):
                self.logger.debug(f'{hostnode.name} is ignored')
                return None
        else:
            # The name is not a domain, we won't have any contacts.
            self.logger.debug(f'{hostnode.name} is not a domain, no contacts.')
            return None

        result = self.takedown_details(hostnode)
        # process mails
        final_mails: set[str] = set()
        for mail in result['all_emails']:
            if re.search(ignore_emails, mail):
                self.logger.debug(f'{mail} is ignored')
                continue
            if mail in replace_list:
                final_mails |= set(replace_list[mail])
            else:
                final_mails.add(mail)
        return final_mails

    def contacts_filtered(self, capture: CaptureCache) -> set[str]:
        rendered_hostnode = self.get_hostnode_from_tree(capture.tree, node_uuid=capture.tree.root_hartree.rendered_node.hostnode_uuid)
        result: set[str] = set()
        for node in reversed(rendered_hostnode.get_ancestors()):
            if mails := self.takedown_filtered(node):
                result |= mails
        if mails := self.takedown_filtered(rendered_hostnode):
            result |= mails
        return result

    def contacts(self, capture: CaptureCache) -> list[dict[str, Any]]:
        rendered_hostnode = self.get_hostnode_from_tree(capture.tree, capture.tree.root_hartree.rendered_node.hostnode_uuid)
        result = []
        for node in reversed(rendered_hostnode.get_ancestors()):
            result.append(self.takedown_details(node))
        result.append(self.takedown_details(rendered_hostnode))
        return result

    def modules_filtered(self, capture: CaptureCache) -> str | None:
        response = self.get_modules_responses(capture)
        if not response:
            return None
        modules = set()
        if 'vt' in response:
            vt = response.pop('vt')
            for url, report in vt.items():
                if not report:
                    continue
                for vendor, result in report['attributes']['last_analysis_results'].items():
                    if result['category'] == 'malicious':
                        modules.add(vendor)

        if 'pi' in response:
            pi = response.pop('pi')
            for url, full_report in pi.items():
                if not full_report:
                    continue
                modules.add('Phishing Initiative')

        if 'phishtank' in response:
            pt = response.pop('phishtank')
            for url, full_report in pt['urls'].items():
                if not full_report:
                    continue
                modules.add('Phishtank')

        if 'urlhaus' in response:
            uh = response.pop('urlhaus')
            for url, results in uh['urls'].items():
                if results:
                    modules.add('URLhaus')

        if 'urlscan' in response and response.get('urlscan'):
            urlscan = response.pop('urlscan')
            if 'error' not in urlscan['submission']:
                if urlscan['submission'] and urlscan['submission'].get('result'):
                    if urlscan['result']:
                        if (urlscan['result'].get('verdicts')
                                and urlscan['result']['verdicts'].get('overall')):
                            if urlscan['result']['verdicts']['overall'].get('malicious'):
                                modules.add('urlscan')
                else:
                    # unable to run the query, probably an invalid key
                    pass
        if len(modules) == 0:
            return "URL captured doesn't appear in malicious databases."

        return f"Malicious capture according to {len(modules)} module(s): {', '.join(modules)}"

    def already_sent_mail(self, capture: CaptureCache, /, uuid_only: bool=True) -> bool:
        '''Check if a mail was already sent for a specific capture.
        The check is either done on the UUID only, or on the chain of redirects (if any).
        In that second case, we take the chain of redirects, keep only the hostnames,
        aggregate them if the same one is there multiple times in a row (redirect http -> https),
        and concatenate the remaining ones.
        True if the mail was already sent in the last 24h, False otherwise.
        '''
        if uuid_only:
            return bool(self.redis.exists(f'sent_mail|{capture.uuid}'))
        if hasattr(capture, 'redirects') and capture.redirects:
            hostnames = [h for h, l in itertools.groupby(urlparse(redirect).hostname for redirect in capture.redirects if urlparse(redirect).hostname) if h is not None]
            return bool(self.redis.exists(f'sent_mail|{"|".join(hostnames)}'))
        return False

    def set_sent_mail_key(self, capture: CaptureCache, /, deduplicate_interval: int) -> None:
        '''Set the key for the sent mail in redis'''
        self.redis.set(f'sent_mail|{capture.uuid}', 1, ex=deduplicate_interval)
        if hasattr(capture, 'redirects') and capture.redirects:
            hostnames = [h for h, l in itertools.groupby(urlparse(redirect).hostname for redirect in capture.redirects if urlparse(redirect).hostname) if h is not None]
            self.redis.set(f'sent_mail|{"|".join(hostnames)}', 1, ex=deduplicate_interval)

    def send_mail(self, capture: CaptureCache, /, email: str | None=None, comment: str | None=None, *, as_admin: bool) -> bool | dict[str, Any]:
        '''Send an email notification regarding a specific capture'''
        if not get_config('generic', 'enable_mail_notification'):
            return {"error": "Unable to send mail: mail notification disabled"}

        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        email_config = get_config('generic', 'email')
        if email_deduplicate := email_config.get('deduplicate'):
            if email_deduplicate.get('uuid') and self.already_sent_mail(capture, uuid_only=True):
                return {"error": "Mail already sent (same UUID)"}
            if email_deduplicate.get('hostnames') and self.already_sent_mail(capture, uuid_only=False):
                return {"error": "Mail already sent (same redirect chain)"}
            deduplicate_interval = email_deduplicate.get('interval_in_sec')
        else:
            deduplicate_interval = 0

        reply_to: str | None = None
        if email and EMAIL_RE.match(email):
            # skip clearly incorrect emails (also avoids Reply-To header injection, if that's possible there?)
            reply_to = email
        if not email and email_config.get('require_reply_to'):
            return {"error": "Reply-To email required."}

        smtp_auth = get_config('generic', 'email_smtp_auth')
        redirects = ''
        initial_url = ''
        misp = ''
        if hasattr(capture, 'url'):
            if email_config['defang_urls']:
                initial_url = defang(capture.url, colon=True, all_dots=True)
            else:
                initial_url = capture.url
        else:
            initial_url = 'Unable to get URL from cache, this is probably a bug.'
            if hasattr(capture, 'error') and capture.error:
                initial_url += f' - {capture.error}'

        if hasattr(capture, 'redirects') and capture.redirects:
            redirects = "Redirects:\n"
            if email_config['defang_urls']:
                redirects += defang('\n'.join(capture.redirects), colon=True, all_dots=True)
            else:
                redirects += '\n'.join(capture.redirects)
        else:
            redirects = "No redirects."

        if not self.misps.available:
            logger.info('There are no MISP instances available for a lookup.')
        else:
            for instance_name in self.misps.keys():
                if occurrences := self.get_misp_occurrences(capture,
                                                            as_admin=as_admin,
                                                            instance_name=instance_name):
                    elements, misp_url = occurrences
                    for event_id, attributes in elements.items():
                        for value, ts in attributes:
                            if value == capture.url:
                                now = datetime.now(timezone.utc)
                                diff = now - ts
                                if diff.days < 1:  # MISP event should not be older than 24hours
                                    misp += f"\n{ts.isoformat()} : {misp_url}events/{event_id}"
                                break  # some events have more than just one timestamp, we just take the first one
        modules = self.modules_filtered(capture)
        msg = EmailMessage()
        msg['From'] = email_config['from']

        if reply_to:
            msg['Reply-To'] = reply_to
        msg['To'] = email_config['to']
        msg['Subject'] = email_config['subject']
        body = get_email_template()
        body = body.format(
            recipient=msg['To'].addresses[0].display_name,
            modules=modules if modules else '',
            domain=self.public_domain,
            uuid=capture.uuid,
            initial_url=initial_url,
            redirects=redirects,
            comment=comment if comment else '',
            misp=f"MISP occurrences from the last 24h: {misp}" if misp else '',
            sender=msg['From'].addresses[0].display_name,
        )
        msg.set_content(body)
        try:
            contact_for_takedown: list[str] | list[dict[str, Any]] | None
            if email_config.get('auto_filter_contacts'):
                if f_contacts := self.contacts_filtered(capture):
                    contact_for_takedown = list(f_contacts)
            else:
                contact_for_takedown = self.contacts(capture)

            if contact_for_takedown:
                msg.add_attachment(orjson.dumps(contact_for_takedown, option=orjson.OPT_INDENT_2),
                                   maintype='application',
                                   subtype='json',
                                   filename='contacts.json')
            else:
                logger.warning('Contact list empty.')
        except Exception as e:
            logger.warning(f'Unable to get the contacts: {e}')
        try:
            with smtplib.SMTP(email_config['smtp_host'], email_config['smtp_port']) as s:
                if smtp_auth['auth']:
                    if smtp_auth['smtp_use_starttls']:
                        if smtp_auth['verify_certificate'] is False:
                            ssl_context = ssl.create_default_context()
                            ssl_context.check_hostname = False
                            ssl_context.verify_mode = ssl.CERT_NONE
                            s.starttls(context=ssl_context)
                        else:
                            s.starttls()
                    s.login(smtp_auth['smtp_user'], smtp_auth['smtp_pass'])
                s.send_message(msg)
                if deduplicate_interval:
                    self.set_sent_mail_key(capture, deduplicate_interval)
        except Exception as e:
            logger.exception(e)
            logger.warning(msg.as_string())
            return {"error": "Unable to send mail"}
        return True

    def _load_tt_file(self, capture: CaptureCache) -> dict[str, bytes] | None:
        tt_file = capture.capture_dir / '0.trusted_timestamps.json'
        if not tt_file.exists():
            return None

        with tt_file.open() as f:
            return {name: b64decode(tst) for name, tst in orjson.loads(f.read()).items()}

    def get_trusted_timestamp(self, capture: CaptureCache, /, name: str) -> bytes | None:
        if trusted_timestamps := self._load_tt_file(capture):
            return trusted_timestamps.get(name)
        return None

    def _prepare_tsr_data(self, capture: CaptureCache, *, logger: LookylooCacheLogAdapter) -> tuple[dict[str, tuple[TimeStampResponse, bytes, bool]], list[cryptography.x509.Certificate]] | dict[str, str]:

        def check_certificate(_tsr: TimeStampResponse, _data: bytes) -> tuple[bool, list[cryptography.x509.Certificate]] | None:
            for certificate in trusted_store():
                verifier = VerifierBuilder().add_root_certificate(certificate).build()
                try:
                    verifier.verify_message(_tsr, _data)
                    return True, [certificate]
                except VerificationError:
                    continue
            else:
                # unable to find certificate
                logger.warning('Unable to verify with any certificate from certifi.')

            # Attempt to verify with the bundled-in certificates, they may have been tempered with
            certificates = [x509.load_der_x509_certificate(cert) for cert in _tsr.signed_data.certificates]
            verifier = VerifierBuilder(roots=certificates).build()
            try:
                verifier.verify_message(_tsr, _data)
                return False, certificates
            except VerificationError:
                logger.warning('Unable to verify with certificates in TSR ?!')
            return None

        trusted_timestamps = self._load_tt_file(capture)
        if not trusted_timestamps:
            return {'warning': "No trusted timestamps in the capture."}

        to_check: dict[str, tuple[TimeStampResponse, bytes, bool]] = {}
        cert_to_return: list[cryptography.x509.Certificate] | None = None
        success: bool
        d: str | bytes | BytesIO | None
        if 'downloaded_filename' in trusted_timestamps and 'downloaded_file' in trusted_timestamps:
            dl_success, dl_filename, dl_file_content = self.get_data(capture)
        if 'video_filename' in trusted_timestamps and 'video_file' in trusted_timestamps:
            video_success, video_filename, video_content = self.get_video(capture)

        for tsr_name, tst in trusted_timestamps.items():
            data: bytes = b''
            # turn the base64 encoded blobs back to bytes and TimeStampResponse for validation
            tsr = decode_timestamp_response(tst)
            if tsr_name == 'last_redirected_url':
                if d := self.get_last_url_in_address_bar(capture):
                    data = d.encode()
            elif tsr_name == 'har':
                success, d = self.get_har(capture)
                if success:
                    data = gzip.decompress(d.getvalue())
            elif tsr_name == 'storage':
                success, d = self.get_storage_state(capture)
                if success:
                    data = d.getvalue()
            elif tsr_name == 'frames':
                success, d = self.get_frames(capture)
                if success:
                    data = d.getvalue()
            elif tsr_name == 'html':
                success, d = self.get_html(capture)
                if success:
                    data = d.getvalue()
            elif tsr_name == 'png':
                success, d = self.get_screenshot(capture)
                if success:
                    data = d.getvalue()
            elif tsr_name == 'downloaded_filename':
                if dl_success:
                    data = dl_filename.encode()
                else:
                    logger.warning(f'Unable to get {tsr_name} for trusted timestamp validation.')
            elif tsr_name == 'downloaded_file':
                if dl_success:
                    data = dl_file_content.getvalue()
                else:
                    logger.warning(f'Unable to get {tsr_name} for trusted timestamp validation.')
            elif tsr_name == 'video_filename':
                if video_success:
                    data = video_filename.encode()
                else:
                    logger.warning(f'Unable to get {tsr_name} for trusted timestamp validation.')
            elif tsr_name == 'video_file':
                if video_success:
                    data = video_content.getvalue()
                else:
                    logger.warning(f'Unable to get {tsr_name} for trusted timestamp validation.')
            else:
                logger.warning(f'Unexpected entry in trusted timestamps: {tsr_name}')
                continue

            if data:
                if _c := check_certificate(tsr, data):
                    safe, certificates = _c
                    if not safe:
                        logger.warning(f'Unable to validate certificate for {tsr_name} with the trusted certificates in certify.')
                    to_check[tsr_name] = (tsr, data, safe)
                else:
                    logger.warning(f'Unable to validate certificate for {tsr_name} (at least), cannot validate trusted timestamps.')
                    return {'warning': 'Unable to find certificate, cannot validate trusted timestamps.'}
                if not cert_to_return:
                    # first loop
                    cert_to_return = certificates
                else:
                    if cert_to_return != certificates:
                        # got different certificates, this is not ok
                        logger.warning('Got different certificates validating the data, big nope..')
                        return {'warning': 'Multiple certificates validating the data.'}
            else:
                logger.warning(f'Unable to get {tsr_name} for trusted timestamp validation (old capture, most probably).')
        if not cert_to_return:
            logger.warning('Could not find any valid certificate for the TSR.')
            return {'warning': 'Unable to find a valid certificate.'}

        return to_check, cert_to_return

    def check_trusted_timestamps(self, capture: CaptureCache) -> tuple[dict[str, tuple[datetime, str, bool]], str] | dict[str, str]:
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        tsr_data = self._prepare_tsr_data(capture, logger=logger)
        if isinstance(tsr_data, dict):
            # error
            return tsr_data

        to_check, certificates = tsr_data

        to_return: dict[str, tuple[datetime, str, bool]] = {}
        for tsr_name, entry in to_check.items():
            tsr, data, safe = entry
            if safe:
                to_return[tsr_name] = (tsr.tst_info.gen_time, 'Successfully validated with a trusted certificate.', safe)
            else:
                # validation worked, but not with a trusted certificate
                logger.warning(f'Unable to validate {tsr_name} with a trusted certificate')
                to_return[tsr_name] = (tsr.tst_info.gen_time, 'Unable to validate with a trusted certificate.', safe)
        return to_return, b64encode(b'\n'.join([certificate.public_bytes(Encoding.PEM) for certificate in certificates])).decode()

    def bundle_all_trusted_timestamps(self, capture: CaptureCache) -> BytesIO | dict[str, str]:
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        tsr_data = self._prepare_tsr_data(capture, logger=logger)
        if isinstance(tsr_data, dict):
            # error
            return tsr_data

        to_check, certificates = tsr_data
        certs_as_pem = b'\n'.join([certificate.public_bytes(Encoding.PEM) for certificate in certificates])
        to_return = BytesIO()
        validator_bash = ''
        with ZipFile(to_return, 'w', compression=ZIP_DEFLATED) as z:
            z.writestr('certificates.pem', certs_as_pem)
            for tsr_name, entry in to_check.items():
                tsr, data, safe = entry
                if tsr_name == 'har':
                    filename = 'har.json'
                elif tsr_name == 'html':
                    filename = 'rendered_page.html'
                elif tsr_name == 'last_redirected_url':
                    filename = 'last_redirected_url.txt'
                elif tsr_name == 'png':
                    filename = 'screenshot.png'
                elif tsr_name == 'storage':
                    filename = 'storage.json'
                elif tsr_name == 'frames':
                    filename = 'frames.json'
                elif tsr_name == 'downloaded_filename':
                    filename = 'downloaded_filename.txt'
                elif tsr_name == 'downloaded_file':
                    filename = 'downloaded_file.bin'
                elif tsr_name == 'video_filename':
                    filename = 'video_filename.txt'
                elif tsr_name == 'video_file':
                    filename = 'video_file.bin'
                z.writestr(f'{filename}.tsr', tsr.as_bytes())
                z.writestr(filename, data)
                validator_bash += f"echo ---------- {tsr_name} ----------\n"
                if safe:
                    validator_bash += "# Successfull validation against a the local CA store.\n"
                else:
                    # The validation worked aginst the certificate bundled-in the TSR, not a trusted one
                    validator_bash += "# !!!!!!!!!!!!!!!! WARNING !!!!!!!!!!!!!!!!\n"
                    validator_bash += "The validation worked against the bundled-in certificate, but not a public one. Either it is old, or something phishy is happening\n"
                    validator_bash += "!!!! WARNING !!!!\n"
                validator_bash += f"openssl ts -CAfile certificates.pem -verify -in {filename}.tsr -data {filename}\n"
                validator_bash += f"openssl ts -reply -in {filename}.tsr -text\n"
                validator_bash += "echo ---------------------------------\n\n"
            z.writestr('validator.sh', validator_bash)
            tt_readme = get_tt_template()
            readme_content = tt_readme.format(capture_uuid=capture.uuid,
                                              initial_url=capture.url,
                                              domain=self.public_domain)
            z.writestr('README.md', readme_content)
        to_return.seek(0)
        return to_return

    def _get_raw(self, capture: CaptureCache, /, extension: str='*', all_files: bool=True) -> tuple[bool, BytesIO]:
        '''Get file(s) from the capture directory'''
        try:
            capture_dir = capture.capture_dir
        except NoValidHarFile:
            return False, BytesIO(f'Capture {capture.uuid} has no HAR entries, which means it is broken.'.encode())
        except UUIDMissingInCache:
            return False, BytesIO(f'Capture {capture.uuid} not unavailable, try again later.'.encode())
        except MissingCaptureDirectory:
            return False, BytesIO(f'No capture {capture.uuid} on the system (directory missing).'.encode())
        all_paths = sorted(list(capture_dir.glob(f'*.{extension}')))
        if not all_files:
            # Only get the first one in the list
            if not all_paths:
                return False, BytesIO()
            with open(all_paths[0], 'rb') as f:
                return True, BytesIO(f.read())
        to_return = BytesIO()
        # Add uuid file to the export, allows to keep the same UUID across platforms.
        # NOTE: the UUID file will always be added, as long as all_files is True,
        #       even if we pass an extension
        all_paths.append(capture_dir / 'uuid')
        if extension == '*':
            # also add the categories, if any
            c_path = capture_dir / 'categories'
            if c_path.exists():
                all_paths.append(c_path)

        with ZipFile(to_return, 'w', compression=ZIP_DEFLATED) as myzip:
            for path in all_paths:
                if 'pickle' in path.name:
                    # We do not want to export the pickle
                    continue
                myzip.write(path, arcname=f'{capture_dir.name}/{path.name}')
        to_return.seek(0)
        return True, to_return

    @overload
    def get_potential_favicons(self, capture: CaptureCache, /, all_favicons: Literal[False], for_datauri: Literal[True]) -> tuple[str, str]:
        ...

    @overload
    def get_potential_favicons(self, capture: CaptureCache, /, all_favicons: Literal[True], for_datauri: Literal[False]) -> tuple[bool, BytesIO]:
        ...

    def get_potential_favicons(self, capture: CaptureCache, /, all_favicons: bool=False, for_datauri: bool=False) -> tuple[bool, BytesIO] | tuple[str, str]:
        '''Get rendered HTML'''
        # NOTE: we sometimes have multiple favicons, and sometimes,
        #       the first entry in the list is not actually a favicon. So we
        #       iterate until we find one (or fail to, but at least we tried)
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        if not all_favicons and for_datauri:
            favicons_paths = sorted(list(capture.capture_dir.glob('*.potential_favicons.ico')))
            if not favicons_paths:
                logger.debug('No potential favicon found.')
                return '', ''
            for favicon_path in favicons_paths:
                with favicon_path.open('rb') as f:
                    favicon = f.read()
                if not favicon:
                    continue
                try:
                    m = self.magicdb.best_magic_buffer(favicon, None)
                    return m.mime_type, base64.b64encode(favicon).decode()
                except Exception as e:
                    logger.info(f'Unable to get the mimetype of the favicon: {e}.')
                    continue
            else:
                logger.info('No valid favicon found.')
                return '', ''
        return self._get_raw(capture, 'potential_favicons.ico', all_favicons)

    def get_html(self, capture: CaptureCache, /, all_html: bool=False) -> tuple[bool, BytesIO]:
        '''Get rendered HTML'''
        return self._get_raw(capture, 'html', all_html)

    def get_html_as_md(self, capture: CaptureCache, /, all_html: bool=False) -> tuple[bool, BytesIO]:
        '''Get rendered HTML'''
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        success, html = self.get_html(capture, all_html=all_html)
        if success:
            try:
                markdown = convert(html.getvalue().decode())
                if markdown.content:
                    return True, BytesIO(markdown.content.encode())
                else:
                    return False, BytesIO(b"Unable to get markdown content (empty).")
            except Exception as e:
                logger.warning(f'Unable to convert HTML to MD: {e}')
                return False, BytesIO()
        return success, html

    def get_har(self, capture: CaptureCache, /, all_har: bool=False) -> tuple[bool, BytesIO]:
        '''Get rendered HAR'''
        return self._get_raw(capture, 'har.gz', all_har)

    def get_har_entries(self, capture: CaptureCache, /, urlnodes: Iterable[URLNode]) -> dict[str, Any]:
        '''The entries of the HAR file(s) of a capture that made these URL nodes, as a HAR log
        (version, creator, browser, the pages they belong to, entries in the order of the capture).

        The tree keeps the request and the response of each URL, but not the timings
        of the requests (DNS, connection, TLS, waiting, download): they are only in the HAR file.
        A URL node is the entry with the same request URL and start time.
        The bodies are left out (content.text of the responses, postData.text of the requests):
        they are in the tree, and can be large.'''

        def _start(value: str) -> datetime | None:
            # Same formats as har2tree (URLNode.start_time)
            for fmt in ('%Y-%m-%dT%H:%M:%S.%f%z', '%Y-%m-%dT%H:%M:%S%z'):
                try:
                    return datetime.strptime(value, fmt)
                except ValueError:
                    continue
            return None

        wanted = {(urlnode.request['url'], urlnode.start_time) for urlnode in urlnodes}
        capture_dir = capture.capture_dir
        if not (har_files := sorted(capture_dir.glob('*.har'))):
            har_files = sorted(capture_dir.glob('*.har.gz'))
        # The files with their size and time: a HAR written again is read again
        signature = tuple((str(f), f.stat().st_mtime_ns, f.stat().st_size) for f in har_files)
        har = _read_har_files(signature)
        to_return: dict[str, Any] = {'version': '1.2', 'pages': [], 'entries': []}
        to_return.update({key: har[key] for key in ('creator', 'browser') if key in har})
        pagerefs: set[str] = set()
        for entry in har['entries']:
            if (entry['request']['url'], _start(entry['startedDateTime'])) not in wanted:
                continue
            if entry.get('pageref'):
                pagerefs.add(entry['pageref'])
            # A copy: the callers add the bodies of the tree to it
            to_return['entries'].append(copy.deepcopy(entry))
        to_return['pages'] = [copy.deepcopy(page) for page in har['pages'] if page.get('id') in pagerefs]
        return to_return

    def get_video(self, capture: CaptureCache, /, *, index_in_zip: int | None=None) -> tuple[bool, str, BytesIO]:
        '''Get the video'''
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})

        def _get_video_file_by_id_from_zip(data: BytesIO, index_in_zip: int) -> tuple[bool, str, BytesIO]:
            '''Get the a video file by index.
            This method is only used if the capture has multiple video files'''
            with ZipFile(data) as video_files:
                files_info = video_files.infolist()
                if index_in_zip < 0 or index_in_zip >= len(files_info):
                    logger.warning(f'Unable to get the file {index_in_zip} from the zip file (only {len(files_info)} entries).')
                    return False, 'Invalid index in zip', BytesIO()
                with video_files.open(files_info[index_in_zip]) as f:
                    return True, files_info[index_in_zip].filename, BytesIO(f.read())

        success, video_filename = self._get_raw(capture, 'video.filename', False)
        if success:
            filename = video_filename.getvalue().decode().strip()
            success, video = self._get_raw(capture, 'video', False)
            if success:
                if filename == f'{capture.uuid}_multiple_videos.zip' and index_in_zip is not None:
                    # We have a zip file with multiple files in it
                    success, filename, video = _get_video_file_by_id_from_zip(video, index_in_zip)
                    if success:
                        # We found the file in the zip
                        return True, filename, video
                return True, filename, video
            return False, filename, video
        return False, 'Unable to get the file name', BytesIO()

    def get_data(self, capture: CaptureCache, /, *, index_in_zip: int | None=None) -> tuple[bool, str, BytesIO]:
        '''Get the data'''
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})

        def _get_downloaded_file_by_id_from_zip(data: BytesIO, index_in_zip: int) -> tuple[bool, str, BytesIO]:
            '''Get the a downloaded file by hash.
            This method is only used if the capture downloaded multiple files'''
            with ZipFile(data) as downloaded_files:
                files_info = downloaded_files.infolist()
                if index_in_zip < 0 or index_in_zip >= len(files_info):
                    logger.warning(f'Unable to get the file {index_in_zip} from the zip file (only {len(files_info)} entries).')
                    return False, 'Invalid index in zip', BytesIO()
                with downloaded_files.open(files_info[index_in_zip]) as f:
                    return True, files_info[index_in_zip].filename, BytesIO(f.read())

        success, data_filename = self._get_raw(capture, 'data.filename', False)
        if success:
            filename = data_filename.getvalue().decode().strip()
            success, data = self._get_raw(capture, 'data', False)
            if success:
                if filename == f'{capture.uuid}_multiple_downloads.zip' and index_in_zip is not None:
                    # We have a zip file with multiple files in it
                    success, filename, data = _get_downloaded_file_by_id_from_zip(data, index_in_zip)
                    if success:
                        # We found the file in the zip
                        return True, filename, data
                return True, filename, data
            return False, filename, data
        return False, 'Unable to get the file name', BytesIO()

    def get_cookies(self, capture: CaptureCache, /, all_cookies: bool=False) -> tuple[bool, BytesIO]:
        '''Get the cookie(s)'''
        return self._get_raw(capture, 'cookies.json', all_cookies)

    def get_screenshot(self, capture: CaptureCache) -> tuple[bool, BytesIO]:
        '''Get the screenshot(s) of the rendered page'''
        return self._get_raw(capture, 'png', all_files=False)

    def get_storage_state(self, capture: CaptureCache) -> tuple[bool, BytesIO]:
        '''Get the storage state of the capture'''
        return self._get_raw(capture, 'storage.json', all_files=False)

    def get_frames(self, capture: CaptureCache) -> tuple[bool, BytesIO]:
        '''Get the frames of the capture'''
        return self._get_raw(capture, 'frames.json', all_files=False)

    def get_console_messages(self, capture: CaptureCache) -> tuple[bool, BytesIO]:
        '''Get the console entries of the capture'''
        return self._get_raw(capture, 'console_messages.json', all_files=False)

    def get_last_url_in_address_bar(self, capture: CaptureCache) -> str | None:
        '''Get the URL in the address bar at the end of the capture'''
        success, file = self._get_raw(capture, 'last_redirect.txt', all_files=False)
        if success:
            return file.getvalue().decode()
        return None

    def get_screenshot_thumbnail(self, capture: CaptureCache, /, for_datauri: bool=False, width: int=64) -> str | BytesIO:
        '''Get the thumbnail of the rendered page. Always crop to a square.'''
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        to_return = BytesIO()
        size = width, width
        try:
            success, s = self.get_screenshot(capture)
            if success:
                orig_screenshot = Image.open(s)
                to_thumbnail = orig_screenshot.crop((0, 0, orig_screenshot.width, orig_screenshot.width))
            else:
                to_thumbnail = get_error_screenshot()
        except Image.DecompressionBombError as e:
            # The image is most probably too big: https://pillow.readthedocs.io/en/stable/reference/Image.html
            logger.warning(f'Unable to generate the screenshot thumbnail: image too big ({e}).')
            to_thumbnail = get_error_screenshot()
        except UnidentifiedImageError as e:
            # We might have a direct download link, and no screenshot. Assign the thumbnail accordingly.
            try:
                success, filename, data = self.get_data(capture)
                if success:
                    logger.debug('Download link, set thumbnail.')
                    error_img: Path = get_homedir() / 'website' / 'web' / 'static' / 'images' / 'ui' / 'download.png'
                    to_thumbnail = Image.open(error_img)
                else:
                    # Unable to get data, probably a broken capture.
                    to_thumbnail = get_error_screenshot()
            except Exception:
                # The capture probably doesn't have a screenshot at all, no need to log that as a warning.
                logger.debug(f'Unable to generate the screenshot thumbnail: {e}.')
            to_thumbnail = get_error_screenshot()

        to_thumbnail.thumbnail(size)
        to_thumbnail.save(to_return, 'png')

        to_return.seek(0)
        if for_datauri:
            return base64.b64encode(to_return.getvalue()).decode()
        else:
            return to_return

    def get_capture(self, capture: CaptureCache) -> tuple[bool, BytesIO]:
        '''Get all the files related to this capture.'''
        return self._get_raw(capture)

    def get_guessed_urls(self, capture: CaptureCache) -> list[str]:
        """Some URLs can be guessed from the landing page.
        This feature is a WIP, starting with getting the download links for google docs
        """
        to_return: list[str] = []
        for redirect in capture.redirects:
            parsed_url = urlparse(redirect)
            if (parsed_url.hostname == 'docs.google.com'
                    and (parsed_url.path.endswith('/edit') or parsed_url.path.endswith('/preview'))):
                # got a google doc we can work with
                to_return.append(urljoin(redirect, 'export?format=pdf'))
            elif parsed_url.hostname == 'www.dropbox.com':
                if p_query := parse_qs(parsed_url.query):
                    p_query['dl'] = ['1']
                    new_parsed_url = parsed_url._replace(query=urlencode(p_query, doseq=True))
                else:
                    new_query = {'dl': ['1']}
                    new_parsed_url = parsed_url._replace(query=urlencode(new_query, doseq=True))
                to_return.append(new_parsed_url.geturl())
        return to_return

    def get_urls_rendered_page(self, capture: CaptureCache) -> list[str]:
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        try:
            return sorted(set(capture.tree.root_hartree.rendered_node.urls_in_rendered_page)
                          - set(capture.tree.root_hartree.all_url_requests.keys()))
        except Har2TreeError as e:
            logger.warning(f'Unable to get the rendered page: {e}.')
            raise LookylooException("Unable to get the rendered page.")

    def compute_mmh3_shodan(self, favicon: bytes, /) -> str:
        b64 = base64.encodebytes(favicon)
        return str(mmh3.hash(b64))

    def get_ressource(self, capture: CaptureCache, /, urlnode_uuid: str, h: str | None) -> tuple[str, BytesIO, str] | None:
        '''Get a specific resource from a URL node. If a hash s also given, we want an embeded resource'''

        # Break immediately if we have the hash of the empty file
        if h == 'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e':
            return ('empty', BytesIO(), 'inode/x-empty')

        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})
        try:
            url = self.get_urlnode_from_tree(capture.tree, urlnode_uuid)
        except IndexError:
            # unable to find the uuid, the cache is probably in a weird state.
            logger.info(f'Unable to find node "{urlnode_uuid}"')
            return None

        if url.empty_response:
            logger.info(f'The response for node "{urlnode_uuid}" is empty.')
            return None
        if not h or h == url.body_hash:
            # we want the body
            return url.filename if url.filename else 'file.bin', BytesIO(url.body.getvalue()), url.mimetype

        # We want an embedded ressource
        if h not in url.resources_hashes:
            logger.info(f'Unable to find "{h}" in node "{urlnode_uuid}".')
            return None
        for mimetype, blobs in url.embedded_ressources.items():
            for ressource_h, blob in blobs:
                if ressource_h == h:
                    return 'embedded_ressource.bin', BytesIO(blob.getvalue()), mimetype
        logger.info(f'Unable to find "{h}" in node "{urlnode_uuid}", but in a weird way.')
        return None

    def __misp_add_vt_to_URLObject(self, obj: MISPObject) -> MISPObject | None:
        urls = obj.get_attributes_by_relation('url')
        if not urls:
            return None
        url = urls[0]
        report = self.vt.get_url_lookup(url.value)
        if not report:
            return None
        vt_obj = MISPObject('virustotal-report', standalone=False)
        vt_obj.add_attribute('first-submission', value=datetime.fromtimestamp(report['attributes']['first_submission_date']), disable_correlation=True)
        vt_obj.add_attribute('last-submission', value=datetime.fromtimestamp(report['attributes']['last_submission_date']), disable_correlation=True)
        vt_obj.add_attribute('permalink', value=f"https://www.virustotal.com/gui/url/{report['id']}/detection", disable_correlation=True)
        obj.add_reference(vt_obj, 'analysed-with')
        return vt_obj

    def __misp_add_urlscan_to_event(self, capture: CaptureCache) -> MISPAttribute | None:
        response = self.urlscan.url_result(capture)
        if 'result' in response:
            attribute = MISPAttribute()
            attribute.value = response['result']
            attribute.type = 'link'
            return attribute
        return None

    def ai_export(self, capture: CaptureCache) -> dict[str, str | list[dict[str, str]]]:
        '''Export a capture so you can shove it to an agent and it does things with it.
        This feature is beta and there is 0 control on what you're getting, use at your own risks.
        Also, whatever you get back from this method is (for now) as stable as a vibecoded project.
        '''
        to_return: dict[str, str | list[dict[str, str]]]
        # get info from the nodes in the redirect chain
        chain = []
        for node in list(reversed(capture.tree.root_hartree.rendered_node.get_ancestors())) + [capture.tree.root_hartree.rendered_node]:
            entry = {'url': node.name}
            if hasattr(node, 'ip_address'):
                entry['ip_address'] = str(node.ip_address)
            chain.append(entry)
        to_return = {'redirects': chain}

        success, md = self.get_html_as_md(capture)
        if success:
            to_return['html_as_markdown'] = md.read().decode()
        success, screenshot = self.get_screenshot(capture)
        if success:
            s_bin = screenshot.read()
            m = self.magicdb.best_magic_buffer(s_bin, None)
            image_data = b64encode(s_bin).decode()
            to_return['screenshot'] = f"data:{m.mime_type};base64,{image_data}"
        return to_return

    def misp_export(self, capture: CaptureCache, /, with_parent: bool=False,
                    *, session_known_private: dict[str, str] | None=None,
                    session_is_admin: bool=False
                    ) -> list[MISPEvent] | dict[str, str]:
        '''Export a capture in MISP format. You can POST the return of this method
        directly to a MISP instance and it will create an event.'''
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture.uuid})

        # If this fails, no need to continue, the tree is broken.
        capture.tree

        # ### NOTE: get all the relevant elements gathered during the capture:
        # * downloaded file(s)

        # if the file submitted on lookyloo cannot be displayed (PDF), it will be downloaded.
        # In the case, we want to have it as a FileObject in the export
        success_downloaded, filename, pseudofile = self.get_data(capture)
        if success_downloaded and filename and pseudofile:
            event = self.misps.export(capture, self.is_public_instance, filename, pseudofile)
        else:
            event = self.misps.export(capture, self.is_public_instance)

        if event.objects and isinstance(event.objects[-1], FileObject):
            content_before_rendering = event.objects[-1]

        if success_downloaded:
            # NOTE: in case the first object is a FileObject, we got one single file, and can use that
            #   for the trusted timestamp. In any other case, there is also a URL and he download is
            #   not the rendered page.
            if event.objects and isinstance(event.objects[0], FileObject):
                misp_downloaded_files = event.objects[0]
            else:
                # It's not in the event yet.
                misp_downloaded_files = FileObject(pseudofile=pseudofile, filename=filename)
                misp_downloaded_files.comment = 'One or more files downloaded during the capture.'
                event.add_object(misp_downloaded_files)

        success, screenshot = self.get_screenshot(capture)
        if success:
            misp_screenshot: MISPAttribute = event.add_attribute('attachment', 'screenshot_landing_page.png',
                                                                 data=screenshot,
                                                                 comment='Screenshot of the page at the end of the capture',
                                                                 disable_correlation=True)  # type: ignore[assignment]
            misp_screenshot.first_seen = capture.timestamp
            if 'content_before_rendering' in locals():
                content_before_rendering.add_reference(misp_screenshot, 'rendered-as', 'Screenshot of the page')

        success, d = self.get_har(capture)
        if success:
            har = BytesIO(gzip.decompress(d.getvalue()))
            misp_har: MISPAttribute = event.add_attribute('attachment', 'har.json',
                                                          data=har,
                                                          comment='HTTP Archive (HAR) of the whole capture',
                                                          disable_correlation=True)  # type: ignore[assignment]

        success, storage = self.get_storage_state(capture)
        if success:
            misp_storage: MISPAttribute = event.add_attribute('attachment', 'storage.json',
                                                              data=storage,
                                                              comment='The complete storage for the capture: Cookies, Local Storage and Indexed DB',
                                                              disable_correlation=True)  # type: ignore[assignment]

        success, html = self.get_html(capture)
        if success:
            misp_rendered_html: MISPAttribute = event.add_attribute('attachment', 'rendered_page.html',
                                                                    data=html,
                                                                    comment='The rendered page at the end of the capture',
                                                                    disable_correlation=True)  # type: ignore[assignment]

            if 'content_before_rendering' in locals():
                content_before_rendering.add_reference(misp_rendered_html, 'rendered-as', 'Rendered HTML at the end of the capture')

        if url_address_bar := self.get_last_url_in_address_bar(capture):
            misp_url_address_bar: MISPAttribute = event.add_attribute('url', url_address_bar,
                                                                      comment='The address in the browser address bar at the end of the capture.')  # type: ignore[assignment]

        if self.vt.available:
            response = self.vt.capture_default_trigger(capture, force=False, auto_trigger=False, as_admin=session_is_admin)
            if 'error' in response:
                logger.debug(f'Unable to trigger VT: {response["error"]}')
            else:
                for e_obj in event.objects:
                    if e_obj.name != 'url':
                        continue
                    vt_obj = self.__misp_add_vt_to_URLObject(e_obj)
                    if vt_obj:
                        event.add_object(vt_obj)

        if self.phishtank.available:
            for e_obj in event.objects:
                if e_obj.name != 'url':
                    continue
                urls = e_obj.get_attributes_by_relation('url')
                if not urls:
                    continue
                pt_entry = self.phishtank.get_url_lookup(urls[0].value)
                if not pt_entry or not pt_entry.get('phish_detail_url'):
                    continue
                pt_attribute: MISPAttribute = event.add_attribute('link', value=pt_entry['phish_detail_url'], comment='Phishtank permalink')  # type: ignore[assignment]
                e_obj.add_reference(pt_attribute, 'known-as', 'Permalink on Phishtank')

        if self.urlscan.available:
            response = self.urlscan.capture_default_trigger(capture, force=False, auto_trigger=False, as_admin=session_is_admin)
            if 'error' in response:
                logger.debug(f'Unable to trigger URLScan: {response["error"]}')
            else:
                urlscan_attribute = self.__misp_add_urlscan_to_event(capture)
                if urlscan_attribute:
                    event.add_attribute(**urlscan_attribute)

        tsr_data = self._prepare_tsr_data(capture, logger=logger)
        if isinstance(tsr_data, dict):
            logger.debug(f'Unable to set TSR data: {tsr_data.get("warning")}')
        else:
            to_check, certificates = tsr_data
            tsa_certificates_pem = BytesIO(b'\n'.join([certificate.public_bytes(Encoding.PEM) for certificate in certificates]))
            for name, tsr_blob in to_check.items():
                tsr, data, safe = tsr_blob
                imprint = tsr.tst_info.message_imprint
                hash_algo = imprint.hash_algorithm
                hash_value = imprint.message
                timestamp = tsr.tst_info.gen_time
                misp_tsr = MISPObject('trusted-timestamp')
                misp_tsr.add_attribute('timestamp', simple_value=timestamp.isoformat())
                if hash_algo._name == 'sha256':
                    misp_tsr.add_attribute('hash-sha256', simple_value=hash_value.hex())
                elif hash_algo._name == 'sha512':
                    misp_tsr.add_attribute('hash-sha512', simple_value=hash_value.hex())
                else:
                    logger.warning(f'Unsupported hash algorithm: {str(hash_algo)}')
                    continue
                misp_tsr.add_attribute('format', simple_value='RFC3161')
                c_comment = 'The list of certificates used for signing'
                if not safe:
                    c_comment += "!!! They come from the TSR file itself, not a trusted source !!!"
                misp_tsr.add_attribute('tsa-certificates', value='certficates.pem',
                                       comment=c_comment,
                                       data=tsa_certificates_pem)
                misp_tsr.add_attribute('trusted-timestamp-response',
                                       value=f'{name}.tsr',
                                       data=BytesIO(tsr.as_bytes()))
                # Add references
                if name == 'png' and 'misp_screenshot' in locals():
                    misp_tsr.add_reference(misp_screenshot, 'verifies', 'Trusted Timestamp for the screenshot')
                    misp_tsr.comment = 'Trusted timestamp for the screenshot.'
                elif name == 'last_redirected_url' and 'misp_url_address_bar' in locals():
                    misp_tsr.add_reference(misp_url_address_bar, 'verifies', 'Trusted timestamp for the URL in the address bar at the end of the capture.')
                    misp_tsr.comment = 'Trusted timestamp for the URL in the address bar.'
                elif name == 'har' and 'misp_har' in locals():
                    misp_tsr.add_reference(misp_har, 'verifies', 'Trusted Timestamp for the HTTP Archive (HAR)')
                    misp_tsr.comment = 'Trusted timestamp for the HAR.'
                elif name == 'storage' and 'misp_storage' in locals():
                    misp_tsr.add_reference(misp_storage, 'verifies', 'Trusted Timestamp for the capture storage')
                    misp_tsr.comment = 'Trusted timestamp for the storage.'
                elif name == 'html' and 'misp_rendered_html' in locals():
                    misp_tsr.add_reference(misp_rendered_html, 'verifies', 'Trusted Timestamp for the rendered HTML')
                    misp_tsr.comment = 'Trusted timestamp for the rendered HTML.'
                elif name == 'downloaded_filename' and 'misp_downloaded_files' in locals():
                    misp_tsr.add_reference(misp_downloaded_files, 'verifies', 'Trusted Timestamp for the file name of the downloaded element(s)')
                    misp_tsr.comment = 'Trusted timestamp for the filename of the downloaded element(s).'
                elif name == 'downloaded_file' and 'misp_downloaded_files' in locals():
                    misp_tsr.add_reference(misp_downloaded_files, 'verifies', 'Trusted Timestamp for the downloaded element(s)')
                    misp_tsr.comment = 'Trusted timestamp for the downloaded element(s).'

                event.add_object(misp_tsr)

        if with_parent and capture.parent:
            # FIXME: somehow need to get the relevant seed
            if session_is_admin:
                parent_capture = self.capture_cache(capture.parent, unsafe=True)
            else:
                parent_capture = self.capture_cache(capture.parent, seed=session_known_private.get(capture.parent) if session_known_private else None)
            parent = self.misp_export(parent_capture, with_parent, session_is_admin=session_is_admin,
                                      session_known_private=session_known_private)
            if isinstance(parent, dict):
                # Something bad happened
                return parent

            event.extends_uuid = parent[-1].uuid
            parent.append(event)
            return parent

        return [event]

    def lacus_export(self, capture: CaptureCache) -> CaptureResponseJson:
        """Recreate an export in the same format as the ones we get from Lacus."""
        to_return: CaptureResponseJson = {'status': CaptureStatusCore.DONE}
        if last_redir := self.get_last_url_in_address_bar(capture):
            to_return['last_redirected_url'] = last_redir
        har_success, d = self.get_har(capture)
        if har_success:
            to_return['har'] = orjson.loads(gzip.decompress(d.getvalue()))
        storage_success, d = self.get_storage_state(capture)
        if storage_success:
            to_return['storage'] = orjson.loads(d.getvalue())
        if _e := capture.error:
            to_return['error'] = _e
        html_success, d = self.get_html(capture)
        if html_success:
            to_return['html'] = d.getvalue().decode()
        frames_success, d = self.get_frames(capture)
        if frames_success:
            to_return['frames'] = orjson.loads(d.getvalue())
        png_success, d = self.get_screenshot(capture)
        if png_success:
            to_return['png'] = base64.b64encode(d.getvalue()).decode()
        data_success, dl_filename, dl_file_content = self.get_data(capture)
        if data_success:
            to_return['downloaded_filename'] = dl_filename
            to_return['downloaded_file'] = base64.b64encode(dl_file_content.getvalue()).decode()
        video_success, video_filename, video_content = self.get_data(capture)
        if video_success:
            to_return['video_filename'] = video_filename
            to_return['video_file'] = base64.b64encode(video_content.getvalue()).decode()
        favicons_success, favicons = self.get_potential_favicons(capture, all_favicons=True, for_datauri=False)
        if favicons_success:
            to_return['potential_favicons'] = [base64.b64encode(fav).decode() for fav in favicons]
        if tt := self._load_tt_file(capture):
            to_return['trusted_timestamps'] = {name: b64encode(tst).decode() for name, tst in tt.items()}
        cm_success, d = self.get_console_messages(capture)
        if cm_success:
            to_return['console_messages'] = orjson.loads(d.getvalue())
        return to_return

    def get_misp_occurrences(self, capture: CaptureCache, /, as_admin: bool,
                             *, instance_name: str | None=None) -> tuple[dict[int, set[tuple[str, datetime]]], str] | None:
        if instance_name is None:
            misp = self.misps.default_misp
        elif self.misps.get(instance_name) is not None:
            misp = self.misps[instance_name]
        else:
            self.logger.warning(f'MISP instance "{instance_name}" does not exists.')
            return None

        if not misp.available:
            return None
        nodes_to_lookup = capture.tree.root_hartree.rendered_node.get_ancestors() + [capture.tree.root_hartree.rendered_node]
        to_return: dict[int, set[tuple[str, datetime]]] = defaultdict(set)
        for node in nodes_to_lookup:
            hits = misp.lookup(node, capture.tree.root_hartree.get_host_node_by_uuid(node.hostnode_uuid), as_admin=as_admin)
            for event_id, values in hits.items():
                if not isinstance(event_id, int) or not isinstance(values, set):
                    continue
                to_return[event_id].update(values)
        return to_return, misp.client.root_url

    def get_hashes_with_context(self, capture: CaptureCache, /, algorithm: str, *, urls_only: bool=False) -> dict[str, set[str]] | dict[str, list[URLNode]]:
        """Build (on demand) hashes for all the ressources of the tree, using the alorighm provided by the user.
        If you just want the hashes in SHA512, use the get_hashes method, it gives you a list of hashes an they're build
        with the tree. This method is computing the hashes when you query it, so it is slower."""
        hashes = capture.tree.root_hartree.build_all_hashes(algorithm)
        if urls_only:
            return {h: {node.name for node in nodes} for h, nodes in hashes.items()}
        return hashes

    def merge_hashlookup_tree(self, capture: CaptureCache, /, *, as_admin: bool) -> tuple[dict[str, dict[str, Any]], int]:
        if not self.hashlookup.available:
            raise LookylooException('Hashlookup module not enabled.')
        hashes_tree = self.get_hashes_with_context(capture, algorithm='sha1')

        hashlookup_file = capture.capture_dir / 'hashlookup.json'
        if not hashlookup_file.exists():
            self.hashlookup.capture_default_trigger(capture, force=False, auto_trigger=False, as_admin=as_admin)

        if not hashlookup_file.exists():
            # no hits on hashlookup
            return {}, len(hashes_tree)

        with hashlookup_file.open() as f:
            hashlookup_entries = orjson.loads(f.read())

        to_return: dict[str, dict[str, Any]] = defaultdict(dict)

        for sha1 in hashlookup_entries.keys():
            to_return[sha1]['nodes'] = hashes_tree[sha1]
            to_return[sha1]['hashlookup'] = hashlookup_entries[sha1]
        return to_return, len(hashes_tree)

    def get_hashes(self, capture: CaptureCache, /, hostnode_uuid: str | None=None, urlnode_uuid: str | None=None) -> tuple[bool, set[str]]:
        """Return hashes (sha512) of resources.
        Only capture: All the hashes
        capture and hostnode_uuid: hashes of all the resources in that hostnode (including embedded ressources)
        capture, hostnode_uuid, and urlnode_uuid: hash of the URL node body, and embedded resources
        """
        container: CrawledTree | HostNode | URLNode
        if urlnode_uuid:
            container = self.get_urlnode_from_tree(capture.tree, urlnode_uuid)
        elif hostnode_uuid:
            container = self.get_hostnode_from_tree(capture.tree, hostnode_uuid)
        else:
            container = capture.tree
        if container:
            return True, get_resources_hashes(container)
        return False, set()

    def get_ips(self, capture: CaptureCache, /, hostnode_uuid: str | None=None, urlnode_uuid: str | None=None) -> set[str]:
        """Return all the unique IPs:
            * of a complete tree if no hostnode_uuid and urlnode_uuid are given
            * of a HostNode if hostnode_uuid is given
            * of a URLNode if urlnode_uuid is given
        """
        def get_node_ip(urlnode: URLNode) -> str | None:
            ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
            if 'hostname_is_ip' in urlnode.features and urlnode.hostname_is_ip:
                ip = ipaddress.ip_address(urlnode.hostname)
            elif 'ip_address' in urlnode.features:
                ip = urlnode.ip_address

            if ip:
                return ip.compressed
            return None

        if urlnode_uuid:
            node = self.get_urlnode_from_tree(capture.tree, urlnode_uuid)
            if ip := get_node_ip(node):
                return {ip}
            return set()
        elif hostnode_uuid:
            node = self.get_hostnode_from_tree(capture.tree, hostnode_uuid)
            to_return = set()
            for urlnode in node.urls:
                if ip := get_node_ip(urlnode):
                    to_return.add(ip)
            return to_return
        else:
            to_return = set()
            for urlnode in capture.tree.root_hartree.url_tree.traverse():
                if ip := get_node_ip(urlnode):
                    to_return.add(ip)
            return to_return

    def get_hostnames(self, capture: CaptureCache, /, hostnode_uuid: str | None=None, urlnode_uuid: str | None=None) -> set[str]:
        """Return all the unique hostnames:
            * of a complete tree if no hostnode_uuid and urlnode_uuid are given
            * of a HostNode if hostnode_uuid is given
            * of a URLNode if urlnode_uuid is given
        """
        if urlnode_uuid:
            node = self.get_urlnode_from_tree(capture.tree, urlnode_uuid)
            return {node.hostname}
        elif hostnode_uuid:
            node = self.get_hostnode_from_tree(capture.tree, hostnode_uuid)
            return {node.name}
        else:
            return {node.name for node in capture.tree.root_hartree.hostname_tree.traverse()}

    def get_urls(self, capture: CaptureCache, /, hostnode_uuid: str | None=None, urlnode_uuid: str | None=None) -> set[str]:
        """Return all the unique URLs:
            * of a complete tree if no hostnode_uuid and urlnode_uuid are given
            * of a HostNode if hostnode_uuid is given
            * of a URLNode if urlnode_uuid is given
        """
        if urlnode_uuid:
            node = self.get_urlnode_from_tree(capture.tree, urlnode_uuid)
            return {node.name}
        elif hostnode_uuid:
            node = self.get_hostnode_from_tree(capture.tree, hostnode_uuid)
            return {urlnode.name for urlnode in node.urls}
        else:
            return {node.name for node in capture.tree.root_hartree.url_tree.traverse()}

    def get_playwright_devices(self) -> dict[str, Any]:
        """Get the preconfigured devices from Playwright, fallback if pylacus and lacuscore failed"""
        return get_devices()

    def get_stats(self, public: bool=True) -> dict[str, list[Any]]:
        '''Gather statistics about the lookyloo instance'''
        today = date.today()
        calendar_week = today.isocalendar()[1]

        stats: dict[int, dict[int, dict[str, Any]]] = {}
        weeks_stats: dict[int, dict[str, Any]] = {}

        # Only recent captures that are not archived
        for _uuid, capture_path in self.redis.hscan_iter('lookup_dirs'):
            capture_ts = datetime.fromisoformat(capture_path.rsplit('/', 1)[-1])
            if capture_ts.year not in stats:
                stats[capture_ts.year] = {}
            if capture_ts.month not in stats[capture_ts.year]:
                stats[capture_ts.year][capture_ts.month] = {'submissions': 0}
            stats[capture_ts.year][capture_ts.month]['submissions'] += 1
            if ((capture_ts.year == today.year and calendar_week - 1 <= capture_ts.isocalendar()[1] <= calendar_week)
                    or (calendar_week == 1 and capture_ts.year == today.year - 1 and capture_ts.isocalendar()[1] in [52, 53])):
                if capture_ts.isocalendar()[1] not in weeks_stats:
                    weeks_stats[capture_ts.isocalendar()[1]] = {'submissions': 0}
                weeks_stats[capture_ts.isocalendar()[1]]['submissions'] += 1

        # Build limited stats based on archved captures and the indexes
        for _, capture_path in self.redis.hscan_iter('lookup_dirs_archived'):
            capture_ts = datetime.fromisoformat(capture_path.rsplit('/', 1)[-1])
            if capture_ts.year not in stats:
                stats[capture_ts.year] = {}
            if capture_ts.month not in stats[capture_ts.year]:
                stats[capture_ts.year][capture_ts.month] = {'submissions': 0}
            stats[capture_ts.year][capture_ts.month]['submissions'] += 1

        statistics: dict[str, list[Any]] = {'weeks': [], 'years': []}
        for week_number in sorted(weeks_stats.keys()):
            week_stat = weeks_stats[week_number]
            week_stat['week_number'] = week_number
            statistics['weeks'].append(week_stat)

        for year in sorted(stats.keys()):
            year_stats: dict[str, int | list[Any]] = {'year': year, 'months': [], 'yearly_submissions': 0}
            for month in sorted(stats[year].keys()):
                month_stats = stats[year][month]
                if len(month_stats) == 1:
                    # archived captures, missing many values
                    month_stats['month_number'] = month
                else:
                    urls = month_stats.pop('uniq_urls')
                    month_stats['month_number'] = month
                    month_stats['uniq_urls'] = len(urls)
                    month_stats['uniq_domains'] = len(uniq_domains(urls))

                year_stats['months'].append(month_stats)  # type: ignore[union-attr]
                year_stats['yearly_submissions'] += month_stats['submissions']
            statistics['years'].append(year_stats)

        return statistics

    def unpack_full_capture_archive(self, archive: BytesIO, listing: bool) -> tuple[str, dict[str, list[str]]]:
        unrecoverable_error = False
        messages: dict[str, list[str]] = {'errors': [], 'warnings': []}
        os: str | None = None
        browser: str | None = None
        parent: str | None = None
        downloaded_filename: str | None = None
        downloaded_file: bytes | None = None
        video_filename: str | None = None
        video_file: bytes | None = None
        error: str | None = None
        har: dict[str, Any] | None = None
        frames: FramesResponse | None = None
        screenshot: bytes | None = None
        html: str | None = None
        last_redirected_url: str | None = None
        cookies: list[Cookie] | list[dict[str, str]] | None = None
        storage: StorageState | None = None
        capture_settings: LookylooCaptureSettings | None = None
        potential_favicons: set[bytes] | None = None
        trusted_timestamps: dict[str, str] | None = None
        console_messages: list[dict[str, str | int | float]] | None = None
        categories: list[str] | None = None
        private: bool = False
        uuid: str | None = None

        files_to_skip = ['cnames.json', 'ipasn.json', 'ips.json', 'mx.json',
                         'nameservers.json', 'soa.json', 'hashlookup.json']

        with ZipFile(archive, 'r') as lookyloo_capture:
            total_size = sum(info.file_size for info in lookyloo_capture.infolist())
            if total_size > self.MAX_TOTAL_UNCOMPRESSED_SIZE:
                raise ZipBomb(f'Uncompressed size too large: {total_size} bytes')
            potential_favicons = set()
            for filename in lookyloo_capture.namelist():
                if filename.endswith('0.har.gz'):
                    # new formal
                    har = orjson.loads(safe_decompress(lookyloo_capture.read(filename)))
                elif filename.endswith('0.har'):
                    # old format
                    har = orjson.loads(lookyloo_capture.read(filename))
                elif filename.endswith('0.html'):
                    html = lookyloo_capture.read(filename).decode()
                elif filename.endswith('0.frames.json'):
                    frames = orjson.loads(lookyloo_capture.read(filename))
                elif filename.endswith('0.last_redirect.txt'):
                    last_redirected_url = lookyloo_capture.read(filename).decode()
                elif filename.endswith('0.png'):
                    screenshot = lookyloo_capture.read(filename)
                elif filename.endswith('0.cookies.json'):
                    # Not required
                    cookies = orjson.loads(lookyloo_capture.read(filename))
                elif filename.endswith('0.storage.json'):
                    # Not required
                    storage = orjson.loads(lookyloo_capture.read(filename))
                elif filename.endswith('potential_favicons.ico'):
                    # We may have more than one favicon
                    potential_favicons.add(lookyloo_capture.read(filename))
                elif filename.endswith('uuid'):
                    uuid = lookyloo_capture.read(filename).decode()
                    try:
                        UUID(uuid)
                    except Exception:
                        raise LookylooException(f'Attempted to unpack an invalid UUID: {uuid}')
                    if self.uuid_exists_in_cache(uuid):
                        messages['warnings'].append(f'UUID {uuid} already exists, set a new one.')
                        uuid = str(uuid4())
                elif filename.endswith('meta'):
                    meta = orjson.loads(lookyloo_capture.read(filename))
                    if 'os' in meta:
                        os = meta['os']
                    if 'browser' in meta:
                        browser = meta['browser']
                elif filename.endswith('no_index'):
                    # Force it to false regardless the form
                    listing = False
                elif filename.endswith('private'):
                    private = True
                elif filename.endswith('parent'):
                    parent = lookyloo_capture.read(filename).decode()
                elif filename.endswith('categories'):
                    categories = [c.strip() for c in lookyloo_capture.read(filename).decode().split("\n") if c.strip()]
                elif filename.endswith('0.data.filename'):
                    downloaded_filename = lookyloo_capture.read(filename).decode()
                elif filename.endswith('0.data'):
                    downloaded_file = lookyloo_capture.read(filename)
                elif filename.endswith('0.video.filename'):
                    video_filename = lookyloo_capture.read(filename).decode()
                elif filename.endswith('0.video'):
                    video_file = lookyloo_capture.read(filename)
                elif filename.endswith('error.txt'):
                    error = lookyloo_capture.read(filename).decode()
                elif filename.endswith('0.trusted_timestamps.json'):
                    trusted_timestamps = orjson.loads(lookyloo_capture.read(filename).decode())
                elif filename.endswith('0.console_messages.json'):
                    console_messages = orjson.loads(lookyloo_capture.read(filename).decode())
                elif filename.endswith('capture_settings.json'):
                    _capture_settings = orjson.loads(lookyloo_capture.read(filename))
                    try:
                        capture_settings = LookylooCaptureSettings.model_validate(_capture_settings)
                    except CaptureSettingsError as e:
                        unrecoverable_error = True
                        messages['errors'].append(f'Invalid Capture Settings: {e}')
                else:
                    for to_skip in files_to_skip:
                        if filename.endswith(to_skip):
                            break
                    else:
                        messages['warnings'].append(f'Unexpected file in the capture archive: {filename}')
            if not har:
                # 2026-02-02: only the HAR is absolutely required, we may have captures without html, langing page and screenshots
                unrecoverable_error = True
                if not har:
                    messages['errors'].append('Invalid submission: missing HAR file')
            elif not html or not last_redirected_url or not screenshot:
                if not html:
                    messages['warnings'].append('Incomplete submission: missing HTML file')
                if not last_redirected_url:
                    messages['warnings'].append('Incomplete submission: missing landing page')
                if not screenshot:
                    messages['warnings'].append('Incomplete submission: missing screenshot')

            if unrecoverable_error:
                return '', messages

            if not uuid:
                # Allow to push a capture without UUID file, create a new one in that case.
                uuid = str(uuid4())

            self.store_capture(uuid, is_public=listing,
                               private=private,
                               os=os, browser=browser, parent=parent,
                               downloaded_filename=downloaded_filename, downloaded_file=downloaded_file,
                               video_filename=video_filename, video_file=video_file,
                               error=error, har=har, png=screenshot, html=html,
                               frames=frames,
                               last_redirected_url=last_redirected_url,
                               cookies=cookies, storage=storage,
                               capture_settings=capture_settings if capture_settings else None,
                               potential_favicons=potential_favicons,
                               trusted_timestamps=trusted_timestamps if trusted_timestamps else None,
                               console_messages=console_messages if console_messages else None,
                               categories=categories if categories else None)
            return uuid, messages

    def store_capture(self, uuid: str, is_public: bool, private: bool=False,
                      os: str | None=None, browser: str | None=None,
                      parent: str | None=None,
                      downloaded_filename: str | None=None, downloaded_file: bytes | None=None,
                      video_filename: str | None=None, video_file: bytes | None=None,
                      error: str | None=None, har: dict[str, Any] | None=None,
                      png: bytes | None=None, html: str | None=None,
                      frames: FramesResponse | str | None=None,
                      last_redirected_url: str | None=None,
                      cookies: list[Cookie] | list[dict[str, str]] | None=None,
                      storage: StorageState | dict[str, Any] | None=None,
                      capture_settings: LookylooCaptureSettings | None=None,
                      potential_favicons: set[bytes] | None=None,
                      trusted_timestamps: dict[str, str] | None=None,
                      console_messages: list[dict[str, str | int | float]] | None=None,
                      auto_report: bool | AutoReportSettings | None = None,
                      monitor_capture: MonitorCaptureSettings | None = None,
                      categories: list[str] | None=None
                      ) -> Path:

        # make sure the UUID is a UUID
        try:
            UUID(uuid)
        except Exception:
            raise LookylooException(f'Attempted to store an invalid UUID: {uuid}')

        if self.uuid_exists_in_cache(uuid):
            # NOTE If we reach this place and the UUID exists for any reason, we need to stop everyting
            # How to handle the duplicate UUID must be handled by the caller.
            uuid_dir = self._captures_index._get_capture_dir(uuid)
            raise DuplicateUUID(f'This UUID ({uuid}) already exists in {uuid_dir}')

        # logger = LookylooCacheLogAdapter(self.logger, {'uuid': uuid})
        now = datetime.now()
        dirpath = self.capture_dir / str(now.year) / f'{now.month:02}' / f'{now.day:02}' / now.isoformat()
        safe_create_dir(dirpath)

        if os or browser:
            meta: dict[str, str] = {}
            if os:
                meta['os'] = os
            if browser:
                meta['browser'] = browser
            with (dirpath / 'meta').open('wb') as _meta:
                _meta.write(orjson.dumps(meta))

        # Write UUID
        with (dirpath / 'uuid').open('w') as _uuid:
            _uuid.write(uuid)

        # Write private marker (optional) => not accessible for users without a seed
        if private:
            (dirpath / 'private').touch()
        # Write no_index marker (optional)
        elif not is_public:
            (dirpath / 'no_index').touch()

        if categories:
            with (dirpath / 'categories').open('w') as _categories:
                _categories.write('\n'.join(categories))

        # Write parent UUID (optional)
        if parent:
            with (dirpath / 'parent').open('w') as _parent:
                _parent.write(parent)

        if downloaded_filename:
            with (dirpath / '0.data.filename').open('w') as _downloaded_filename:
                _downloaded_filename.write(downloaded_filename)

        if downloaded_file:
            with (dirpath / '0.data').open('wb') as _downloaded_file:
                _downloaded_file.write(downloaded_file)

        if video_filename:
            with (dirpath / '0.video.filename').open('w') as _video_filename:
                _video_filename.write(video_filename)

        if video_file:
            with (dirpath / '0.video').open('wb') as _video_file:
                _video_file.write(video_file)

        if error:
            with (dirpath / 'error.txt').open('wb') as _error:
                _error.write(orjson.dumps(error))

        if har:
            with gzip.open(dirpath / '0.har.gz', 'wb') as f_out:
                f_out.write(orjson.dumps(har))

        if png:
            with (dirpath / '0.png').open('wb') as _img:
                _img.write(png)

        if html:
            try:
                with (dirpath / '0.html').open('w') as _html:
                    _html.write(html)
            except UnicodeEncodeError:
                # NOTE: Unable to store as string, try to store as bytes instead
                #        Yes, it is dirty.
                with (dirpath / '0.html').open('wb') as _html:
                    _html.write(html.encode('utf-16', 'surrogatepass'))

        if frames:
            with (dirpath / '0.frames.json').open('wb') as _tt:
                _tt.write(orjson.dumps(frames))

        if last_redirected_url:
            with (dirpath / '0.last_redirect.txt').open('w') as _redir:
                _redir.write(last_redirected_url)

        if cookies:
            with (dirpath / '0.cookies.json').open('wb') as _cookies:
                _cookies.write(orjson.dumps(cookies))

        if storage:
            with (dirpath / '0.storage.json').open('wb') as _storage:
                _storage.write(orjson.dumps(storage))

        if capture_settings:
            with (dirpath / 'capture_settings.json').open('w') as _cs:
                _cs.write(capture_settings.model_dump_json(indent=2, exclude_none=True))

        if potential_favicons:
            for f_id, favicon in enumerate(potential_favicons):
                with (dirpath / f'{f_id}.potential_favicons.ico').open('wb') as _fw:
                    _fw.write(favicon)

        if trusted_timestamps:
            with (dirpath / '0.trusted_timestamps.json').open('wb') as _tt:
                _tt.write(orjson.dumps(trusted_timestamps))

        if console_messages:
            with (dirpath / '0.console_messages.json').open('wb') as _ce:
                _ce.write(orjson.dumps(console_messages))

        if auto_report:
            # autoreport needs to be triggered once the tree is build
            if isinstance(auto_report, bool):
                (dirpath / 'auto_report').touch()
            else:
                with (dirpath / 'auto_report').open('w') as _ar:
                    _ar.write(auto_report.model_dump_json(exclude_none=True))

        if monitor_capture:
            # The monitoring needs to be trigered after the capture is done
            with (dirpath / 'monitor_capture').open('w') as _mc:
                _mc.write(monitor_capture.model_dump_json(exclude_none=True))

        self.redis.hset('lookup_dirs', uuid, str(dirpath))
        return dirpath
