#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import signal
import time

from collections.abc import Iterator
from collections import namedtuple
from contextlib import contextmanager

from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address

from pathlib import Path
from typing import overload, Literal

import orjson

from har2tree import CrawledTree
from redis import ConnectionPool, Redis
from redis.connection import UnixDomainSocketConnection

from .exceptions import NoValidHarFile, TreeNeedsRebuild
from .helpers import load_pickle_tree, remove_pickle_tree, LookylooCacheLogAdapter
from .default import get_socket_path, get_config

Indexed = namedtuple('Indexed', ['urls', 'body_hashes', 'cookies', 'hhhashes', 'favicons',
                                 'identifiers', 'categories', 'tlds', 'domains', 'ips',
                                 'cloudflare_ns',
                                 # last
                                 'hash_types'])


class TimeoutException(Exception):
    pass


class Indexing():

    def __init__(self, full_index: bool=False, archives: bool=False) -> None:
        self.logger = logging.getLogger(f'{self.__class__.__name__}')
        self.logger.setLevel(get_config('generic', 'loglevel'))
        self.__redis_pool_bytes: ConnectionPool
        self.__redis_pool: ConnectionPool
        self.time_delta_on_index = timedelta(**get_config('generic', 'time_delta_on_index'))
        self.archives = archives
        if full_index:
            self.__redis_pool_bytes = ConnectionPool(connection_class=UnixDomainSocketConnection,
                                                     path=get_socket_path('full_index'))
            self.__redis_pool = ConnectionPool(connection_class=UnixDomainSocketConnection,
                                               path=get_socket_path('full_index'), decode_responses=True)
        else:
            self.__redis_pool_bytes = ConnectionPool(connection_class=UnixDomainSocketConnection,
                                                     path=get_socket_path('indexing'))
            self.__redis_pool = ConnectionPool(connection_class=UnixDomainSocketConnection,
                                               path=get_socket_path('indexing'), decode_responses=True)
        # Set slow by default, it will be removed by the BG indexer if relevant.
        self.set_slow()

    def clear_indexes(self) -> None:
        self.redis.flushdb()

    @property
    def redis_bytes(self) -> Redis[bytes]:
        return Redis(connection_pool=self.__redis_pool_bytes)

    @property
    def redis(self) -> Redis[str]:
        return Redis(connection_pool=self.__redis_pool)  # type: ignore[return-value]

    def set_slow(self) -> None:
        self.redis.set('is_slow', 1)

    def unset_slow(self) -> None:
        self.redis.delete('is_slow')

    @property
    def status(self) -> dict[str, bool | int | str]:
        return {
            'is_slow': self.is_slow,
            'to_index': self.redis.hlen('lazy_index'),
            'to_reindex': self.redis.hlen('lazy_force_reindex'),
            'indexed_urls': self.redis.scard('indexed_urls'),
            'indexed_body_hashes': self.redis.scard('indexed_body_hashes'),
            'indexed_cookies': self.redis.scard('indexed_cookies'),
            'indexed_hhhashes': self.redis.scard('indexed_hhhashes'),
            'indexed_favicons': self.redis.scard('indexed_favicons'),
            'indexed_identifiers': self.redis.scard('indexed_identifiers'),
            'indexed_categories': self.redis.scard('indexed_categories'),
            'indexed_tlds': self.redis.scard('indexed_tlds'),
            'indexed_domains': self.redis.scard('indexed_domains'),
            'indexed_ips': self.redis.scard('indexed_ips'),
            'indexed_cloudflare_ns': self.redis.scard('indexed_cloudflare_ns')
        }

    @staticmethod
    def _raise_timeout(_, __) -> None:  # type: ignore[no-untyped-def]
        raise TimeoutError

    @contextmanager
    def _timeout_context(self, timeout: int) -> Iterator[None]:
        # Register a function to raise a TimeoutError on the signal.
        signal.signal(signal.SIGALRM, self._raise_timeout)
        signal.alarm(timeout)
        try:
            yield
        except TimeoutError as e:
            raise e
        finally:
            signal.signal(signal.SIGALRM, signal.SIG_IGN)

    @property
    def is_slow(self) -> bool:
        try:
            with self._timeout_context(1):
                return bool(self.redis.exists('is_slow'))
        except TimeoutException:
            self.logger.info('Indexer is too slow to check the is_slow key.')
            return True
        except Exception:
            self.logger.info('Indexer is too slow to check the is_slow key')
            return True

    def _lazy_index_add(self, uuid: str, capture_dir: str) -> None:
        """Add a capture in the lazy index, used when the indexer is buzy and we just want to process it later"""
        self.redis.hset('lazy_index', uuid, capture_dir)

    def _lazy_force_reindex_add(self, uuid: str, capture_dir: str) -> None:
        """Trigger a force reindex at some point in the future"""
        self.redis.hset('lazy_force_reindex', uuid, capture_dir)

    def can_index(self, capture_uuid: str | None=None) -> bool:
        if capture_uuid:
            return bool(self.redis.set(f'ongoing_indexing|{capture_uuid}', 1, ex=360, nx=True))

        if self.archives:
            return bool(self.redis.set('ongoing_indexing_archives', 1, ex=3600, nx=True))
        else:
            return bool(self.redis.set('ongoing_indexing', 1, ex=3600, nx=True))

    def indexing_done(self, capture_uuid: str | None=None) -> None:
        if capture_uuid:
            self.redis.delete(f'ongoing_indexing|{capture_uuid}')
        else:
            if self.archives:
                self.redis.delete('ongoing_indexing_archives')
            else:
                self.redis.delete('ongoing_indexing')

    def force_reindex(self, capture_uuid: str, *, capture_dir_str: str, background: bool=False) -> None:
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': capture_uuid})
        if not background and self.is_slow:
            # just flag it as needs to be reindexed
            self._lazy_force_reindex_add(capture_uuid, capture_dir_str)
            return

        start_index = time.monotonic()
        p = self.redis.pipeline(transaction=False)
        p.hdel('lazy_force_reindex', capture_uuid)
        if self.redis.sismember('indexed_urls', capture_uuid):
            p.srem('indexed_urls', capture_uuid)
        if self.redis.sismember('indexed_body_hashes', capture_uuid):
            p.srem('indexed_body_hashes', capture_uuid)
        if self.redis.sismember('indexed_cookies', capture_uuid):
            p.srem('indexed_cookies', capture_uuid)
        if self.redis.sismember('indexed_hhhashes', capture_uuid):
            p.srem('indexed_hhhashes', capture_uuid)
        if self.redis.sismember('indexed_favicons', capture_uuid):
            p.srem('indexed_favicons', capture_uuid)
        if self.redis.sismember('indexed_identifiers', capture_uuid):
            p.srem('indexed_identifiers', capture_uuid)
        if self.redis.sismember('indexed_categories', capture_uuid):
            p.srem('indexed_categories', capture_uuid)
        if self.redis.sismember('indexed_tlds', capture_uuid):
            p.srem('indexed_tlds', capture_uuid)
        if self.redis.sismember('indexed_domains', capture_uuid):
            p.srem('indexed_domains', capture_uuid)
        if self.redis.sismember('indexed_ips', capture_uuid):
            p.srem('indexed_ips', capture_uuid)
        if self.redis.sismember('indexed_cloudflare_ns', capture_uuid):
            p.srem('indexed_cloudflare_ns', capture_uuid)
        for identifier_type in self.identifiers_types():
            if self.redis.sismember(f'indexed_identifiers|{identifier_type}|captures', capture_uuid):
                p.srem(f'indexed_identifiers|{identifier_type}|captures', capture_uuid)

        for hash_type in self.captures_hashes_types():
            if hash_type == 'certpl_html_structure_hash':
                self._rename_certpl_hash_domhash()
            else:
                if not self.redis.sismember(f'indexed_hash_type|{hash_type}', capture_uuid):
                    continue
                if hash_to_index := self.redis.hget(f'capture_hash_types|{capture_uuid}', hash_type):
                    p.zrem(f'capture_hash_types|{hash_type}|{hash_to_index}|captures', capture_uuid)
                p.srem(f'indexed_hash_type|{hash_type}', capture_uuid)
        if self.redis.exists(f'capture_hash_types|{capture_uuid}'):
            p.delete(f'capture_hash_types|{capture_uuid}')

        if self.redis.exists(f'capture_indexes|{capture_uuid}'):
            for internal_index in self.redis.smembers(f'capture_indexes|{capture_uuid}'):
                # NOTE: these ones need to be removed because the node UUIDs are recreated on tree rebuild
                # internal_index can be "tlds" or "domains"
                if not self.redis.exists(f'capture_indexes|{capture_uuid}|{internal_index}'):
                    continue
                for entry in self.redis.smembers(f'capture_indexes|{capture_uuid}|{internal_index}'):
                    # entry can be a "com", we delete a set of UUIDs, remove from the captures set
                    for i in self.redis.smembers(f'capture_indexes|{capture_uuid}|{internal_index}|{entry}'):
                        # optional, but present in the identifiers, entry is the itentifier type,
                        # i is the value
                        p.zrem(f'identifiers|{entry}|{i}|captures', capture_uuid)
                    p.delete(f'capture_indexes|{capture_uuid}|{internal_index}|{entry}')
                    p.zrem(f'{internal_index}|{entry}|captures', capture_uuid)
                p.delete(f'capture_indexes|{capture_uuid}|{internal_index}')
            p.delete(f'capture_indexes|{capture_uuid}')
        p.execute()
        self._lazy_index_add(capture_uuid, capture_dir_str)
        logger.info(f'Cleared in {round(time.monotonic() - start_index, 3)}.')

    @overload
    def capture_indexed(self, capture_uuid: str, authenticated: Literal[True]) -> Indexed:
        ...

    @overload
    def capture_indexed(self, capture_uuid: str, authenticated: Literal[False]) -> Indexed | None:
        ...

    @overload
    def capture_indexed(self, capture_uuid: str, authenticated: bool) -> Indexed | None:
        ...

    def capture_indexed(self, capture_uuid: str, authenticated: bool=False) -> Indexed | None:
        if not authenticated and self.is_slow:
            return None
        if self.redis.hexists('lazy_force_reindex', capture_uuid):
            # the capture needs to be reindexed, it is irrelevant to check.
            return Indexed(*(False, ) * len(Indexed._fields))
        p = self.redis.pipeline()
        p.sismember('indexed_urls', capture_uuid)
        p.sismember('indexed_body_hashes', capture_uuid)
        p.sismember('indexed_cookies', capture_uuid)
        p.sismember('indexed_hhhashes', capture_uuid)
        p.sismember('indexed_favicons', capture_uuid)
        p.sismember('indexed_identifiers', capture_uuid)
        p.sismember('indexed_categories', capture_uuid)
        p.sismember('indexed_tlds', capture_uuid)
        p.sismember('indexed_domains', capture_uuid)
        p.sismember('indexed_ips', capture_uuid)
        p.sismember('indexed_cloudflare_ns', capture_uuid)
        # We also need to check if the hash_type are all indexed for this capture
        hash_types_indexed = all(self.redis.sismember(f'indexed_hash_type|{hash_type}', capture_uuid) for hash_type in self.captures_hashes_types())
        to_return: list[bool] = p.execute()
        to_return.append(hash_types_indexed)
        # make sure we have bools
        return Indexed(*[bool(r) for r in to_return])

    def index_capture(self, uuid_to_index: str, directory: Path, *, background: bool=False, force_manual: bool=False) -> bool:
        logger = LookylooCacheLogAdapter(self.logger, {'uuid': uuid_to_index})
        if not force_manual and not background and self.is_slow:
            # The indexing request was made by a normal user, from the web interface.
            # indexer is currently slow, add it in the lazy queue
            self._lazy_index_add(uuid_to_index, str(directory))
            return False

        if self.redis.hexists('lazy_force_reindex', uuid_to_index):
            self.force_reindex(uuid_to_index, capture_dir_str=str(directory), background=any([background, force_manual]))

        if self.redis.sismember('nothing_to_index', uuid_to_index):
            # No HAR file in the capture, break immediately.
            return False
        if not self.can_index(uuid_to_index):
            logger.info('Indexing ongoing, skip.')
            return False

        try:
            indexed = self.capture_indexed(uuid_to_index, authenticated=any([force_manual, background]))
            if indexed is None:
                skipped = True
                return False
            start_index = time.monotonic()
            skipped = False
            if all(indexed):
                skipped = True
                return False

            if any(indexed):
                # some were indexed already
                logger.info(f'Partial: {", ".join([name for name, value in indexed._asdict().items() if not value])}')
            else:
                logger.debug('Complete')

            if not list(directory.rglob('*.har.gz')) and not list(directory.rglob('*.har')):
                logger.debug(f'No harfile in {directory}, nothing to index. ')
                self.redis.sadd('nothing_to_index', uuid_to_index)
                skipped = True
                return False

            if not any((directory / pickle_name).exists()
                       for pickle_name in ['tree.pickle.xz', 'tree.pickle.gz', 'tree.pickle']):
                logger.info(f'No pickle in {directory}, skip.')
                skipped = True
                raise TreeNeedsRebuild('No pickle available, cannot index')

            # do the indexing
            ct = load_pickle_tree(directory, directory.stat().st_mtime, logger)
            # 2026-02-03: rebuild pickles if a new entry is missing
            # That's the place where we force that when har2tree adds a new feature we need for indexing
            # * original_url: added in v1.36.3 to allow cleaner indexing of tlds/domains with pyfaup-rs
            #                 this field is required for tld and domain indexing. Domain is new and
            #                 we don't want to re-build *all the captures* just for that.
            #                 So we check if the only missing index is domains, and consder the
            #                 capture indexed if it's the case. Only exception is if force_manual is true
            #                 which means it was triggered via the web interface *and* as admin.
            new_entries = ['original_url']
            for entry in new_entries:
                if not hasattr(ct.root_hartree.url_tree, entry):
                    if hasattr(ct.root_hartree.url_tree, "file_on_disk"):
                        # 2026-04-22: if the capture is a file, we don't have an original_url
                        continue
                    if force_manual or not (indexed.count(False) == 1 and indexed.domains is False):
                        remove_pickle_tree(directory)
                    skipped = True
                    return False

            if not indexed.urls:
                logger.debug('Indexing urls')
                self.index_url_capture(ct)
            if not indexed.body_hashes:
                logger.debug('Indexing resources')
                self.index_body_hashes_capture(ct)
            if not indexed.cookies:
                logger.debug('Indexing cookies')
                self.index_cookies_capture(ct)
            if not indexed.hhhashes:
                logger.debug('Indexing HH Hashes')
                self.index_hhhashes_capture(ct)
            if not indexed.favicons:
                logger.debug('Indexing favicons')
                self.index_favicons_capture(ct, directory)
            if not indexed.identifiers:
                logger.debug('Indexing identifiers')
                self.index_identifiers_capture(ct)
            if not indexed.categories:
                logger.debug('Indexing categories')
                self.index_categories_capture(ct, directory)
            if not indexed.tlds:
                logger.debug('Indexing TLDs')
                self.index_tld_capture(ct)
            if not indexed.domains:
                logger.debug('Indexing domains')
                self.index_domain_capture(ct)
            if not indexed.ips:
                logger.debug('Indexing IPs')
                self.index_ips_capture(ct)
            if not indexed.cloudflare_ns:
                logger.debug('Indexing Cloudflare NS')
                self.index_cloudflare_ns_capture(ct, directory)
            if not indexed.hash_types:
                logger.debug('Indexing hash types')
                self.index_capture_hashes_types(ct)

        except TreeNeedsRebuild as e:
            raise e
        except NoValidHarFile as e:
            logger.warning(f'Error loading the pickle: {e}')
        except AttributeError as e:
            # Happens when indexing the IPs, they were a list, and are now dict.
            # Skip from the the warning logs.
            logger.info(f'[Old format] Error during indexing, recreate pickle: {e}')
            remove_pickle_tree(directory)
        except ValueError as e:
            logger.exception(f'[Faup] Error during indexing, recreate pickle: {e}')
            remove_pickle_tree(directory)
        except Exception as e:
            logger.exception(f'Error during indexing, recreate pickle: {e}')
            remove_pickle_tree(directory)
        finally:
            self.indexing_done(uuid_to_index)
            if not skipped:
                logger.info(f'Done in {round(time.monotonic() - start_index, 3)}.')
        return True

    def __limit_failsafe(self, oldest_capture: datetime | None=None, limit: int | None=None) -> float | str:
        if limit and not oldest_capture:
            return '-Inf'
        # We have no limit set, we *must* set an oldest capture
        return oldest_capture.timestamp() if oldest_capture else (datetime.now() - self.time_delta_on_index).timestamp()

    # ###### Cookies ######

    def _reindex_cookies(self, crawled_tree: CrawledTree) -> None:
        # We changed the format of the indexes, so we need to make sure they're re-triggered.
        pipeline = self.redis.pipeline()
        if self.redis.type('cookies_names') == 'zset':  # type: ignore[no-untyped-call]
            pipeline.delete('cookies_names')
        cookies = set()
        for urlnode in crawled_tree.root_hartree.url_tree.traverse():
            if 'cookies_received' in urlnode.features:
                cookies.update(urlnode.cookies_received)
        for cookie_name in {cookie.split('=', 1)[0] for _, cookie, _ in cookies}:
            if self.redis.type(f'cn|{cookie_name}|captures') == 'set':  # type: ignore[no-untyped-call]
                pipeline.srem('indexed_cookies', *[entry.split('|')[0] for entry in self.redis.smembers(f'cn|{cookie_name}|captures')])
                pipeline.delete(f'cn|{cookie_name}|captures')
            if self.redis.type(f'cn|{cookie_name}') == 'zset':  # type: ignore[no-untyped-call]
                for domain in self.redis.zrevrangebyscore(f'cn|{cookie_name}', '+inf', '-inf'):
                    pipeline.delete(f'cn|{cookie_name}|{domain}')
                    pipeline.delete(domain)
                pipeline.delete(f'cn|{cookie_name}')
        pipeline.execute()

    @property
    def cookies_names(self) -> set[str]:
        return self.redis.smembers('cookies_names')

    def index_cookies_capture(self, crawled_tree: CrawledTree) -> None:
        if self.redis.sismember('indexed_cookies', crawled_tree.uuid):
            # Do not reindex
            return

        self._reindex_cookies(crawled_tree)

        self.logger.debug(f'Indexing cookies for {crawled_tree.uuid} ... ')
        self.redis.sadd('indexed_cookies', crawled_tree.uuid)
        pipeline = self.redis.pipeline()

        # Add the cookies_names key in internal indexes set
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'cookies_names')

        already_indexed_global: set[str] = set()
        for urlnode in crawled_tree.root_hartree.url_tree.traverse():
            if 'cookies_received' not in urlnode.features:
                continue
            for domain, cookie, _ in urlnode.cookies_received:
                name, value = cookie.split('=', 1)
                if name not in already_indexed_global:
                    # The cookie hasn't been indexed in that run yet
                    already_indexed_global.add(name)
                    pipeline.sadd(f'{internal_index}|cookies_names', name)
                    pipeline.sadd('cookies_names', name)
                    pipeline.zadd(f'cookies_names|{name}|captures',
                                  mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

                # Add hostnode UUID in internal index
                pipeline.sadd(f'{internal_index}|cookies_names|{name}', urlnode.uuid)
        pipeline.execute()
        self.logger.debug(f'done with cookies for {crawled_tree.uuid}.')

    def get_captures_cookies_name(self, cookie_name: str, most_recent_capture: datetime | None = None,
                                  oldest_capture: datetime | None= None,
                                  offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific cookie name, on a time interval starting from the most recent one.

        :param cookie_name: The cookie name
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        if self.redis.type(f'cookies_names|{cookie_name}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_cookies', *[entry.split('|')[0] for entry in self.redis.smembers(f'cn|{cookie_name}|captures')])
            self.redis.delete(f'cookies_names|{cookie_name}|captures')
            return []
        return self.redis.zrevrangebyscore(f'cookies_names|{cookie_name}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_cookies_name(self, cookie_name: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'cookies_names|{cookie_name}|captures')

    def get_captures_cookie_name_count(self, cookie_name: str) -> int:
        return self.redis.zcard(f'cookies_names|{cookie_name}|captures')

    def get_capture_cookie_name_nodes(self, capture_uuid: str, cookie_name: str) -> set[str]:
        if url_nodes := self.redis.smembers(f'capture_indexes|{capture_uuid}|cookies_names|{cookie_name}'):
            return set(url_nodes)
        return set()

    # ###### Body hashes ######

    def _reindex_ressources(self, crawled_tree: CrawledTree) -> None:
        # We changed the format of the indexes, so we need to make sure they're re-triggered.
        pipeline = self.redis.pipeline()

        if self.redis.type('body_hashes') == 'zset':  # type: ignore[no-untyped-call]
            pipeline.delete('body_hashes')
        list_of_sets = [urlnode.resources_hashes for urlnode in crawled_tree.root_hartree.url_tree.traverse()]
        for h in {h for hashes in list_of_sets for h in hashes}:
            if self.redis.type(f'bh|{h}|captures') == 'set':  # type: ignore[no-untyped-call]
                uuids_to_reindex = self.redis.smembers(f'bh|{h}|captures')
                pipeline.srem('indexed_body_hashes', *uuids_to_reindex)
                # deprecated index
                pipeline.delete(*[f'bh|{h}|captures|{uuid}' for uuid in uuids_to_reindex])
                pipeline.delete(f'bh|{h}|captures')
            if self.redis.type(f'bh|{h}') == 'zset':  # type: ignore[no-untyped-call]
                pipeline.delete(f'bh|{h}')

        pipeline.execute()

    @property
    def ressources(self) -> set[str]:
        return self.redis.smembers('body_hashes')

    def index_body_hashes_capture(self, crawled_tree: CrawledTree) -> None:
        if self.redis.sismember('indexed_body_hashes', crawled_tree.uuid):
            # Do not reindex
            return

        self._reindex_ressources(crawled_tree)

        self.redis.sadd('indexed_body_hashes', crawled_tree.uuid)
        self.logger.debug(f'Indexing body hashes for {crawled_tree.uuid} ... ')
        pipeline = self.redis.pipeline()

        # Add the body hashes key in internal indexes set
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'body_hashes')

        already_indexed_global: set[str] = set()
        for urlnode in crawled_tree.root_hartree.url_tree.traverse():
            for h in urlnode.resources_hashes:

                if h not in already_indexed_global:
                    # The hash hasn't been indexed in that run yet
                    already_indexed_global.add(h)
                    pipeline.sadd(f'{internal_index}|body_hashes', h)  # Only used to delete index
                    pipeline.sadd('body_hashes', h)
                    pipeline.zadd(f'body_hashes|{h}|captures',
                                  mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

                # Add hostnode UUID in internal index
                pipeline.sadd(f'{internal_index}|body_hashes|{h}', urlnode.uuid)

        pipeline.execute()
        self.logger.debug(f'done with body hashes for {crawled_tree.uuid}.')

    def get_captures_body_hash_count(self, h: str) -> int:
        # NOTE: the old name was bh instead of body_hashes
        if self.redis.type(f'bh|{h}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_body_hashes', *self.redis.smembers(f'bh|{h}|captures'))
            self.redis.delete(f'bh|{h}|captures')
            return 0
        return self.redis.zcard(f'body_hashes|{h}|captures')

    def get_hash_uuids(self, body_hash: str) -> tuple[str, str] | None:
        """Use that to get a reference allowing to fetch a resource from one of the capture."""
        if capture_uuids := self.redis.zrevrange(f'body_hashes|{body_hash}|captures', 0, 0, withscores=False):
            capture_uuid = capture_uuids[0]
            internal_index = f'capture_indexes|{capture_uuid}'
            urlnode_uuid: list[bytes | float | int | str]
            if urlnode_uuid := self.redis.srandmember(f'{internal_index}|body_hashes|{body_hash}', 1):
                return str(capture_uuid), str(urlnode_uuid[0])
        return None

    def get_captures_body_hash(self, body_hash: str, most_recent_capture: datetime | None = None,
                               oldest_capture: datetime | None = None,
                               offset: int | None=None, limit: int | None=None) -> list[str]:
        '''Get the captures matching the hash.

        :param body_hash: The hash to search for
        :param filter_capture_uuid: UUID of the capture the hash was found in
        '''
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)

        if self.redis.type(f'bh|{body_hash}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_body_hashes', *self.redis.smembers(f'bh|{body_hash}|captures'))
            self.redis.delete(f'bh|{body_hash}|captures')
            return []
        return self.redis.zrevrangebyscore(f'body_hashes|{body_hash}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_body_hash(self, body_hash: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'body_hashes|{body_hash}|captures')

    def get_capture_body_hash_nodes(self, capture_uuid: str, body_hash: str) -> set[str]:
        if url_nodes := self.redis.smembers(f'capture_indexes|{capture_uuid}|body_hashes|{body_hash}'):
            return set(url_nodes)
        return set()

    def get_body_hash_urlnodes(self, body_hash: str) -> dict[str, list[str]]:
        # FIXME: figure out a reasonable limit for that
        return {capture_uuid: list(self.redis.smembers(f'capture_indexes|{capture_uuid}|body_hashes|{body_hash}'))
                for capture_uuid in self.get_captures_body_hash(body_hash)}

    # ###### HTTP Headers Hashes ######

    def _reindex_hhhashes(self, crawled_tree: CrawledTree) -> None:
        # We changed the format of the indexes, so we need to make sure they're re-triggered.
        pipeline = self.redis.pipeline()
        if self.redis.type('hhhashes') == 'zset':  # type: ignore[no-untyped-call]
            pipeline.delete('hhhashes')
        for hhh in {urlnode.hhhash for urlnode in crawled_tree.root_hartree.url_tree.traverse() if 'hhhash' in urlnode.features}:
            if self.redis.type(f'hhhashes|{hhh}|captures') == 'set':  # type: ignore[no-untyped-call]
                pipeline.srem('indexed_hhhashes', *[entry.split('|')[0] for entry in self.redis.smembers(f'hhhashes|{hhh}|captures')])
                pipeline.delete(f'hhhashes|{hhh}|captures')
        pipeline.execute()

    @property
    def http_headers_hashes(self) -> set[str]:
        return self.redis.smembers('hhhashes')

    def index_hhhashes_capture(self, crawled_tree: CrawledTree) -> None:
        if self.redis.sismember('indexed_hhhashes', crawled_tree.uuid):
            # Do not reindex
            return

        self._reindex_hhhashes(crawled_tree)

        self.redis.sadd('indexed_hhhashes', crawled_tree.uuid)
        self.logger.debug(f'Indexing HHHashes for {crawled_tree.uuid} ... ')
        pipeline = self.redis.pipeline()

        # Add the hhashes key in internal indexes set
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'hhhashes')

        already_indexed_global: set[str] = set()
        for urlnode in crawled_tree.root_hartree.url_tree.traverse():
            if 'hhhash' not in urlnode.features:
                continue
            if urlnode.hhhash not in already_indexed_global:
                # HHH hasn't been indexed in that run yet
                already_indexed_global.add(urlnode.hhhash)
                pipeline.sadd(f'{internal_index}|hhhashes', urlnode.hhhash)  # Only used to delete index
                pipeline.sadd('hhhashes', urlnode.hhhash)
                pipeline.zadd(f'hhhashes|{urlnode.hhhash}|captures',
                              mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

            # Add hostnode UUID in internal index
            pipeline.sadd(f'{internal_index}|hhhashes|{urlnode.hhhash}', urlnode.uuid)

        pipeline.execute()
        self.logger.debug(f'done with HHHashes for {crawled_tree.uuid}.')

    def get_captures_hhhash(self, hhh: str, most_recent_capture: datetime | None = None,
                            oldest_capture: datetime | None=None,
                            offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific HTTP Header Hash, on a time interval starting from the most recent one.

        :param hhh: The HTTP Header Hash
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        if self.redis.type(f'hhhashes|{hhh}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_hhhashes', *self.redis.smembers(f'hhhashes|{hhh}|captures'))
            self.redis.delete(f'hhhashes|{hhh}|captures')
            return []
        return self.redis.zrevrangebyscore(f'hhhashes|{hhh}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_hhhash(self, hhh: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'hhhashes|{hhh}|captures')

    def get_captures_hhhash_count(self, hhh: str) -> int:
        return self.redis.zcard(f'hhhashes|{hhh}|captures')

    def get_capture_hhhash_nodes(self, capture_uuid: str, hhh: str) -> set[str]:
        if url_nodes := self.redis.smembers(f'capture_indexes|{capture_uuid}|hhhashes|{hhh}'):
            return set(url_nodes)
        return set()

    def get_node_for_headers(self, hhh: str) -> tuple[str, str] | None:
        latest_entry = self.get_captures_hhhash(hhh, offset=0, limit=1)
        if not latest_entry:
            # That shouldn't happen if the hash is indexed
            return None
        capture_uuid = latest_entry[0]
        nodes = self.get_capture_hhhash_nodes(capture_uuid, hhh)
        if not nodes:
            return None
        return capture_uuid, nodes.pop()

    # ###### IPv4 & IPv6 ######

    @property
    def ipv4(self) -> set[str]:
        return self.redis.smembers('ipv4')

    @property
    def ipv6(self) -> set[str]:
        return self.redis.smembers('ipv6')

    def index_ips_capture(self, crawled_tree: CrawledTree) -> None:
        if self.redis.sismember('indexed_ips', crawled_tree.uuid):
            # Do not reindex
            return
        self.redis.sadd('indexed_ips', crawled_tree.uuid)
        self.logger.debug(f'Indexing IPs for {crawled_tree.uuid} ... ')
        pipeline = self.redis.pipeline()

        # Add the ips key in internal indexes set
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'ipv4')
        pipeline.sadd(internal_index, 'ipv6')

        already_indexed_global: set[IPv4Address | IPv6Address] = set()
        for urlnode in crawled_tree.root_hartree.url_tree.traverse():
            ip_to_index: IPv4Address | IPv6Address | None = None
            if 'hostname_is_ip' in urlnode.features and urlnode.hostname_is_ip:
                ip_to_index = ipaddress.ip_address(urlnode.hostname)
            elif 'ip_address' in urlnode.features:
                # The IP address from the HAR file, this is the one used for the connection
                ip_to_index = urlnode.ip_address

            if not ip_to_index or ip_to_index.is_loopback:
                # No IP available, or loopback, skip
                continue
            ip_version_key = f'ipv{ip_to_index.version}'

            # The IP address from the HAR file, this is the one used for the connection
            if ip_to_index not in already_indexed_global:
                # The IP hasn't been indexed in that run yet
                already_indexed_global.add(ip_to_index)
                pipeline.sadd(f'{internal_index}|{ip_version_key}', ip_to_index.compressed)
                pipeline.sadd(ip_version_key, ip_to_index.compressed)
                pipeline.zadd(f'{ip_version_key}|{ip_to_index.compressed}|captures',
                              mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

            # Add urlnode UUID in internal index
            pipeline.sadd(f'{internal_index}|{ip_version_key}|{ip_to_index.compressed}', urlnode.uuid)

        for hostnode in crawled_tree.root_hartree.hostname_tree.traverse():
            if 'resolved_ips' in hostnode.features:
                for ip_version, ips in hostnode.resolved_ips.items():
                    for ip in ips:
                        ip_version_key = f'ip{ip_version}'
                        if ip not in already_indexed_global:
                            # The IP hasn't been indexed in that run yet
                            already_indexed_global.add(ip)
                            pipeline.sadd(f'{internal_index}|{ip_version_key}', ip)
                            pipeline.sadd(ip_version_key, ip)
                            pipeline.zadd(f'{ip_version_key}|{ip}|captures',
                                          mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

                        # Add urlnodes UUIDs in internal index
                        pipeline.sadd(f'{internal_index}|{ip_version_key}|{ip}', *[urlnode.uuid for urlnode in hostnode.urls])

        pipeline.execute()
        self.logger.debug(f'done with IPs for {crawled_tree.uuid}.')

    def get_captures_ip(self, ip: str, most_recent_capture: datetime | None = None,
                        oldest_capture: datetime | None = None,
                        offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific IP, on a time interval starting from the most recent one.

        :param ip: The IP address
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        try:
            return self.redis.zrevrangebyscore(f'ipv{ipaddress.ip_address(ip).version}|{ip}|captures', max_score, min_score, start=offset, num=limit)
        except ValueError as e:
            return [f'Not an IP ({ip}): {e}']

    def scan_captures_ip(self, ip: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'ipv{ipaddress.ip_address(ip).version}|{ip}|captures')

    def get_captures_ip_count(self, ip: str) -> int:
        return self.redis.zcard(f'ipv{ipaddress.ip_address(ip).version}|{ip}|captures')

    def get_capture_ip_counter(self, capture_uuid: str, ip: str) -> int:
        return self.redis.scard(f'capture_indexes|{capture_uuid}|ipv{ipaddress.ip_address(ip).version}|{ip}')

    def get_capture_ip_nodes(self, capture_uuid: str, ip: str) -> set[str]:
        if url_nodes := self.redis.smembers(f'capture_indexes|{capture_uuid}|ipv{ipaddress.ip_address(ip).version}|{ip}'):
            return set(url_nodes)
        return set()

    # ###### URLs and Domains ######

    def _reindex_urls_domains(self, crawled_tree: CrawledTree) -> None:
        # We changed the format of the indexes, so we need to make sure they're re-triggered.
        pipeline = self.redis.pipeline()
        if self.redis.type('hostnames') == 'zset':  # type: ignore[no-untyped-call]
            pipeline.delete('hostnames')
        if self.redis.type('urls') == 'zset':  # type: ignore[no-untyped-call]
            pipeline.delete('urls')
        hostnames = {urlnode.hostname for urlnode in crawled_tree.root_hartree.url_tree.traverse() if urlnode.hostname}
        urls = {hashlib.md5(urlnode.name.encode()).hexdigest() for urlnode in crawled_tree.root_hartree.url_tree.traverse() if urlnode.name}
        for hostname in hostnames:
            if self.redis.type(f'hostnames|{hostname}|captures') == 'set':  # type: ignore[no-untyped-call]
                pipeline.srem('indexed_urls', *self.redis.smembers(f'hostnames|{hostname}|captures'))
                pipeline.delete(f'hostnames|{hostname}|captures')
        for md5_url in urls:
            if self.redis.type(f'urls|{md5_url}|captures') == 'set':  # type: ignore[no-untyped-call]
                pipeline.srem('indexed_urls', *self.redis.smembers(f'urls|{md5_url}|captures'))
                pipeline.delete(f'urls|{md5_url}|captures')
        pipeline.execute()

    @property
    def urls(self) -> set[str]:
        return self.redis.smembers('urls')

    @property
    def hostnames(self) -> set[str]:
        return self.redis.smembers('hostnames')

    def index_url_capture(self, crawled_tree: CrawledTree) -> None:
        if self.redis.sismember('indexed_urls', crawled_tree.uuid):
            # Do not reindex
            return

        self._reindex_urls_domains(crawled_tree)

        self.redis.sadd('indexed_urls', crawled_tree.uuid)
        self.logger.debug(f'Indexing URLs for {crawled_tree.uuid} ... ')
        pipeline = self.redis.pipeline()

        # Add the hostnames and urls key in internal indexes set
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'hostnames')
        pipeline.sadd(internal_index, 'urls')

        already_indexed_global: set[str] = set()
        for urlnode in crawled_tree.root_hartree.url_tree.traverse():
            if not urlnode.hostname or not urlnode.name:
                # no hostname or URL, skip
                continue

            md5_url = hashlib.md5(urlnode.name.encode()).hexdigest()

            if md5_url not in already_indexed_global:
                # The URL hasn't been indexed in that run yet
                already_indexed_global.add(md5_url)
                pipeline.sadd(f'{internal_index}|urls', md5_url)  # Only used to delete index
                pipeline.sadd(f'{internal_index}|hostnames', urlnode.hostname)  # Only used to delete index
                pipeline.sadd('urls', urlnode.name)
                pipeline.sadd('hostnames', urlnode.hostname)
                pipeline.zadd(f'urls|{md5_url}|captures',
                              mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})
                pipeline.zadd(f'hostnames|{urlnode.hostname}|captures',
                              mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

            # Add hostnode UUID in internal index
            pipeline.sadd(f'{internal_index}|urls|{md5_url}', urlnode.uuid)
            pipeline.sadd(f'{internal_index}|hostnames|{urlnode.hostname}', urlnode.uuid)

        pipeline.execute()
        self.logger.debug(f'done with URLs for {crawled_tree.uuid}.')

    def get_captures_url(self, url: str, most_recent_capture: datetime | None = None,
                         oldest_capture: datetime | None= None,
                         offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific URL, on a time interval starting from the most recent one.

        :param url: The URL
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        md5 = hashlib.md5(url.encode()).hexdigest()
        if self.redis.type(f'urls|{md5}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_urls', *self.redis.smembers(f'urls|{md5}|captures'))
            self.redis.delete(f'urls|{md5}|captures')
            return []
        return self.redis.zrevrangebyscore(f'urls|{md5}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_url(self, url: str) -> Iterator[tuple[str, float]]:
        md5 = hashlib.md5(url.encode()).hexdigest()
        yield from self.redis.zscan_iter(f'urls|{md5}|captures')

    def get_captures_url_count(self, url: str) -> int:
        md5 = hashlib.md5(url.encode()).hexdigest()
        if self.redis.type(f'urls|{md5}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_urls', *self.redis.smembers(f'urls|{md5}|captures'))
            self.redis.delete(f'urls|{md5}|captures')
            return 0
        return self.redis.zcard(f'urls|{md5}|captures')

    def get_captures_hostname(self, hostname: str, most_recent_capture: datetime | None = None,
                              oldest_capture: datetime | None= None,
                              offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific hostname, on a time interval starting from the most recent one.

        :param url: The URL
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        if self.redis.type(f'hostnames|{hostname}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_urls', *self.redis.smembers(f'hostnames|{hostname}|captures'))
            self.redis.delete(f'hostnames|{hostname}|captures')
            return []
        return self.redis.zrevrangebyscore(f'hostnames|{hostname}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_hostname(self, hostname: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'hostnames|{hostname}|captures')

    def get_captures_hostname_count(self, hostname: str) -> int:
        if self.redis.type(f'hostnames|{hostname}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_urls', *self.redis.smembers(f'hostnames|{hostname}|captures'))
            self.redis.delete(f'hostnames|{hostname}|captures')
            return 0
        return self.redis.zcard(f'hostnames|{hostname}|captures')

    def get_capture_url_counter(self, capture_uuid: str, url: str) -> int:
        # NOTE: what to do when the capture isn't indexed yet? Raise an exception?
        # For now, return 0
        md5 = hashlib.md5(url.encode()).hexdigest()
        return self.redis.scard(f'capture_indexes|{capture_uuid}|urls|{md5}')

    def get_capture_hostname_counter(self, capture_uuid: str, hostname: str) -> int:
        # NOTE: what to do when the capture isn't indexed yet? Raise an exception?
        # For now, return 0
        return self.redis.scard(f'capture_indexes|{capture_uuid}|hostnames|{hostname}')

    def get_capture_url_nodes(self, capture_uuid: str, url: str) -> set[str]:
        md5 = hashlib.md5(url.encode()).hexdigest()
        if url_nodes := self.redis.smembers(f'capture_indexes|{capture_uuid}|urls|{md5}'):
            return set(url_nodes)
        return set()

    def get_capture_hostname_nodes(self, capture_uuid: str, hostname: str) -> set[str]:
        if url_nodes := self.redis.smembers(f'capture_indexes|{capture_uuid}|hostnames|{hostname}'):
            return set(url_nodes)
        return set()

    # ###### TLDs ######

    @property
    def tlds(self) -> set[str]:
        return self.redis.smembers('tlds')

    def index_tld_capture(self, crawled_tree: CrawledTree) -> None:
        if self.redis.sismember('indexed_tlds', crawled_tree.uuid):
            # Do not reindex
            return
        self.redis.sadd('indexed_tlds', crawled_tree.uuid)
        self.logger.debug(f'Indexing TLDs for {crawled_tree.uuid} ... ')
        pipeline = self.redis.pipeline()

        # Add the tlds key in internal indexes set
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'tlds')

        already_indexed_global: set[str] = set()
        for urlnode in crawled_tree.root_hartree.url_tree.traverse():
            try:
                if not urlnode.tld:
                    self.logger.info(f'[{crawled_tree.uuid}] Unable to get tld {urlnode.name}')
                    continue
            except Exception as e:
                self.logger.warning(f'[{crawled_tree.uuid}] Unable to parse {urlnode.name}: {e}')
                continue
            # NOTE: the TLD here is a suffix list we get from Mozilla's Public Suffix List
            # It means the string may contain more things than just what a normal user would consider a TLD
            # Example: "pages.dev" is a suffix, it is a vendor, so it's handy to be able to get all the
            # captures with that specific value, but we may also want to search for "dev"
            # And if we don't post-process that suffix (split it and index all the possibilities),
            # we wont get the pages.dev captures id we just search for dev.

            suffix = urlnode.tld
            while True:
                if suffix not in already_indexed_global:
                    # TLD hasn't been indexed in that run yet
                    already_indexed_global.add(suffix)
                    pipeline.sadd(f'{internal_index}|tlds', suffix)  # Only used to delete index
                    pipeline.sadd('tlds', suffix)
                    pipeline.zadd(f'tlds|{suffix}|captures',
                                  mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

                # Add hostnode UUID in internal index
                pipeline.sadd(f'{internal_index}|tlds|{suffix}', urlnode.uuid)

                if '.' in suffix:
                    suffix = suffix.split('.', 1)[1]
                else:
                    # we processed the last segment
                    break

        pipeline.execute()
        self.logger.debug(f'done with TLDs for {crawled_tree.uuid}.')

    def get_captures_tld(self, tld: str, most_recent_capture: datetime | None = None,
                         oldest_capture: datetime | None=None,
                         offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific TLD, on a time interval starting from the most recent one.

        :param tld: The TLD
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        return self.redis.zrevrangebyscore(f'tlds|{tld}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_tld(self, tld: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'tlds|{tld}|captures')

    def get_captures_tld_count(self, tld: str) -> int:
        return self.redis.zcard(f'tlds|{tld}|captures')

    def get_capture_tld_counter(self, capture_uuid: str, tld: str) -> int:
        # NOTE: what to do when the capture isn't indexed yet? Raise an exception?
        # For now, return 0
        return self.redis.scard(f'capture_indexes|{capture_uuid}|tlds|{tld}')

    def get_capture_tld_nodes(self, capture_uuid: str, tld: str) -> set[str]:
        if url_nodes := self.redis.smembers(f'capture_indexes|{capture_uuid}|tlds|{tld}'):
            return set(url_nodes)
        return set()

    # ###### Domains ######

    @property
    def domains(self) -> set[str]:
        return self.redis.smembers('domains')

    def index_domain_capture(self, crawled_tree: CrawledTree) -> None:
        if self.redis.sismember('indexed_domains', crawled_tree.uuid):
            # Do not reindex
            return
        self.redis.sadd('indexed_domains', crawled_tree.uuid)
        self.logger.debug(f'Indexing domains for {crawled_tree.uuid} ... ')
        pipeline = self.redis.pipeline()

        # Add the domains key in internal indexes set
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'domains')

        already_indexed_global: set[str] = set()
        for urlnode in crawled_tree.root_hartree.url_tree.traverse():
            try:
                if not urlnode.domain:
                    self.logger.info(f'[{crawled_tree.uuid}] Unable to get domain {urlnode.name}')
                    continue

            except Exception as e:
                self.logger.warning(f'[{crawled_tree.uuid}] Unable to parse {urlnode.name}: {e}')
                continue

            if urlnode.domain and urlnode.domain not in already_indexed_global:
                # Domain hasn't been indexed in that run yet
                already_indexed_global.add(urlnode.domain)
                pipeline.sadd(f'{internal_index}|domains', urlnode.domain)  # Only used to delete index
                pipeline.sadd('domains', urlnode.domain)
                pipeline.zadd(f'domains|{urlnode.domain}|captures',
                              mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

            # Add hostnode UUID in internal index
            pipeline.sadd(f'{internal_index}|domains|{urlnode.domain}', urlnode.uuid)

        pipeline.execute()
        self.logger.debug(f'done with domains for {crawled_tree.uuid}.')

    def get_captures_domain(self, domain: str, most_recent_capture: datetime | None = None,
                            oldest_capture: datetime | None=None,
                            offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific domain, on a time interval starting from the most recent one.

        :param domain: The domain
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        return self.redis.zrevrangebyscore(f'domains|{domain}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_domain(self, domain: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'domains|{domain}|captures')

    def get_captures_domain_count(self, domain: str) -> int:
        return self.redis.zcard(f'domains|{domain}|captures')

    def get_capture_domain_counter(self, capture_uuid: str, domain: str) -> int:
        # NOTE: what to do when the capture isn't indexed yet? Raise an exception?
        # For now, return 0
        return self.redis.scard(f'capture_indexes|{capture_uuid}|domains|{domain}')

    def get_capture_domain_nodes(self, capture_uuid: str, domain: str) -> set[str]:
        if url_nodes := self.redis.smembers(f'capture_indexes|{capture_uuid}|domains|{domain}'):
            return set(url_nodes)
        return set()

    # ###### favicons ######

    def _reindex_favicons(self, favicon_sha512: str) -> None:
        # We changed the format of the indexes, so we need to make sure they're re-triggered.
        pipeline = self.redis.pipeline()
        if self.redis.type(f'favicons|{favicon_sha512}|captures') == 'set':  # type: ignore[no-untyped-call]
            pipeline.srem('indexed_favicons', *self.redis.smembers(f'favicons|{favicon_sha512}|captures'))
            pipeline.delete(f'favicons|{favicon_sha512}|captures')
        if self.redis.type('favicons') == 'zset':  # type: ignore[no-untyped-call]
            pipeline.delete('favicons')
        pipeline.execute()

    @property
    def favicons(self) -> set[str]:
        return self.redis.smembers('favicons')

    def index_favicons_capture(self, crawled_tree: CrawledTree, capture_dir: Path) -> None:
        if self.redis.sismember('indexed_favicons', crawled_tree.uuid):
            # Do not reindex
            return
        self.redis.sadd('indexed_favicons', crawled_tree.uuid)
        self.logger.debug(f'Indexing favicons for {crawled_tree.uuid} ... ')
        pipeline = self.redis.pipeline()
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'favicons')
        for favicon_path in sorted(list(capture_dir.glob('*.potential_favicons.ico'))):
            with favicon_path.open('rb') as f:
                favicon = f.read()
                if not favicon:
                    # Empty file, ignore.
                    continue
                sha = hashlib.sha512(favicon).hexdigest()
                self._reindex_favicons(sha)
                pipeline.sadd(f'{internal_index}|favicons', sha)  # Only used to delete index
                pipeline.zadd(f'favicons|{sha}|captures',
                              mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})
                if not self.redis.sismember('favicons', sha):
                    pipeline.sadd('favicons', sha)
                    # There is no easy access to the favicons unless we store them in redis
                    pipeline.set(f'favicons|{sha}', favicon)
        pipeline.execute()

    def get_captures_favicon(self, favicon_sha512: str, most_recent_capture: datetime | None=None,
                             oldest_capture: datetime | None = None,
                             offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific favicon, on a time interval starting from the most recent one.

        :param favicon_sha512: The favicon hash
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        return self.redis.zrevrangebyscore(f'favicons|{favicon_sha512}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_favicon(self, favicon_sha512: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'favicons|{favicon_sha512}|captures')

    def get_captures_favicon_count(self, favicon_sha512: str) -> int:
        if self.redis.type(f'favicons|{favicon_sha512}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_favicons', *self.redis.smembers(f'favicons|{favicon_sha512}|captures'))
            self.redis.delete(f'favicons|{favicon_sha512}|captures')
            return 0
        return self.redis.zcard(f'favicons|{favicon_sha512}|captures')

    def get_favicon(self, favicon_sha512: str) -> bytes | None:
        return self.redis_bytes.get(f'favicons|{favicon_sha512}')

    # ###### Capture hashes ######

    # This is where we define the indexing for the hashes generated for a whole capture (at most one hash per capture)
    # domhash (formerly known as certpl_html_structure_hash): concatenated list of all the tag names on the page - done on the rendered page

    def _rename_certpl_hash_domhash(self) -> None:
        # This is a one shot call that gets rid of all the old certpl_html_structure_hash and they will be replaced by domhash
        if (not self.redis.exists('capture_hash_types|certpl_html_structure_hash')
                and not self.redis.exists('indexed_hash_type|certpl_html_structure_hash')):
            # Already cleaned up
            return
        pipeline = self.redis.pipeline()
        domhashes = set()
        i = 0
        for capture_uuid in self.redis.sscan_iter('indexed_hash_type|certpl_html_structure_hash'):
            domhash = self.redis.hget(f'capture_hash_types|{capture_uuid}', 'certpl_html_structure_hash')
            if domhash not in domhashes:
                # delete the whole key containing all the uuids
                pipeline.delete(f'capture_hash_types|certpl_html_structure_hash|{domhash}|captures')
            domhashes.add(domhash)
            pipeline.hdel(f'capture_hash_types|{capture_uuid}', 'certpl_html_structure_hash')
            if i % 1000 == 0:
                pipeline.execute()
                pipeline = self.redis.pipeline()

        pipeline.delete('capture_hash_types|certpl_html_structure_hash')
        pipeline.delete('indexed_hash_type|certpl_html_structure_hash')
        pipeline.execute()

    def captures_hashes_types(self) -> set[str]:
        return {'domhash'}
    # return self.redis.smembers('capture_hash_types')

    def captures_hashes(self, hash_type: str) -> set[str]:
        return self.redis.smembers(f'capture_hash_types|{hash_type}')

    def index_capture_hashes_types(self, crawled_tree: CrawledTree) -> None:
        capture_uuid = crawled_tree.uuid
        # NOTE: We will have multiple hash types for each captures, we want to make sure
        # to reindex all the captures if there is a new hash type but only index the new
        # captures on the existing hash types
        for hash_type in self.captures_hashes_types():
            if hash_type == 'certpl_html_structure_hash':
                self._rename_certpl_hash_domhash()
                continue
            if self.redis.sismember(f'indexed_hash_type|{hash_type}', capture_uuid):
                # Do not reindex
                return
            self.redis.sadd(f'indexed_hash_type|{hash_type}', capture_uuid)

            if hash_type == 'domhash':
                # the hash is computed in har2tree, we just check if it exists.
                if not hasattr(crawled_tree.root_hartree.rendered_node, 'domhash'):
                    continue
                # we have a rendered HTML, compute the hash
                hash_to_index = crawled_tree.root_hartree.rendered_node.domhash
            else:
                self.logger.warning(f'[{crawled_tree.uuid}] Unknown hash type: {hash_type}')
                continue

            if not hash_to_index:
                self.logger.info(f'[{crawled_tree.uuid}] No hash to index for {hash_type} in {capture_uuid} ... ')
                continue

            if self.redis.zscore(f'capture_hash_types|{hash_type}|{hash_to_index}|captures', capture_uuid) is not None:
                # Already counted this specific identifier for this capture
                continue
            self.logger.debug(f'Indexing hash {hash_type} for {capture_uuid} ... ')
            pipeline = self.redis.pipeline()
            pipeline.hset(f'capture_hash_types|{capture_uuid}', hash_type, hash_to_index)
            pipeline.sadd(f'capture_hash_types|{hash_type}', hash_to_index)
            pipeline.zadd(f'capture_hash_types|{hash_type}|{hash_to_index}|captures',
                          mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})
            pipeline.execute()

    def get_hashes_types_capture(self, capture_uuid: str) -> dict[str, str]:
        to_return = self.redis.hgetall(f'capture_hash_types|{capture_uuid}')
        if to_return.pop('certpl_html_structure_hash', None):
            # This one should be removed
            self._rename_certpl_hash_domhash()
        return to_return

    def get_captures_hash_type(self, hash_type: str, h: str, most_recent_capture: datetime | None = None,
                               oldest_capture: datetime | None= None,
                               offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a hash of a specific type, on a time interval starting from the most recent one.

        :param hash_type: The type of hash
        :param h: The hash
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        return self.redis.zrevrangebyscore(f'capture_hash_types|{hash_type}|{h}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_hash_type(self, hash_type: str, h: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'capture_hash_types|{hash_type}|{h}|captures')

    def get_captures_hash_type_count(self, hash_type: str, h: str) -> int:
        if hash_type == 'certpl_html_structure_hash':
            # that one should be removed
            return 0
        return self.redis.zcard(f'capture_hash_types|{hash_type}|{h}|captures')

    # ###### identifiers ######

    def _reindex_identifiers(self, identifier_type: str, identifier: str) -> None:
        # We changed the format of the indexes, so we need to make sure they're re-triggered.
        if self.redis.type(f'identifiers|{identifier_type}|{identifier}|captures') == 'set':  # type: ignore[no-untyped-call]
            all_uuids = self.redis.smembers(f'identifiers|{identifier_type}|{identifier}|captures')
            self.redis.srem('indexed_identifiers', *all_uuids)
            self.redis.delete(f'identifiers|{identifier_type}|{identifier}|captures')
        if self.redis.type(f'identifiers|{identifier_type}') == 'zset':  # type: ignore[no-untyped-call]
            self.redis.delete(f'identifiers|{identifier_type}')

    def identifiers_types(self) -> set[str]:
        return self.redis.smembers('identifiers_types')

    def identifiers(self, identifier_type: str) -> set[str]:
        return self.redis.smembers(f'identifiers|{identifier_type}')

    def index_identifiers_capture(self, crawled_tree: CrawledTree) -> None:
        if self.redis.sismember('indexed_identifiers', crawled_tree.uuid):
            # Do not reindex
            return
        self.logger.debug(f'Indexing identifiers for {crawled_tree.uuid} ... ')
        self.redis.sadd('indexed_identifiers', crawled_tree.uuid)
        if (not hasattr(crawled_tree.root_hartree.rendered_node, 'identifiers')
                or not crawled_tree.root_hartree.rendered_node.identifiers):
            return

        internal_index = f'capture_indexes|{crawled_tree.uuid}'

        pipeline = self.redis.pipeline()
        already_indexed_global: set[str] = set()
        # We have multiple identifiers types, this is the difference with the other indexes
        for identifier_type, id_values in crawled_tree.root_hartree.rendered_node.identifiers.items():
            if not id_values:
                # Got a type, but no values, skip.
                continue
            self.logger.debug(f'Indexing identifiers {identifier_type} for {crawled_tree.uuid} ... ')
            if not already_indexed_global:
                # First identifier with an entry
                pipeline.sadd(internal_index, 'identifiers')
            already_indexed_global.add(identifier_type)
            pipeline.sadd(f'{internal_index}|identifiers', identifier_type)
            pipeline.sadd('identifiers_types', identifier_type)  # no-op if already there
            pipeline.zadd(f'identifiers|{identifier_type}|captures',
                          mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})
            for identifier in id_values:
                self._reindex_identifiers(identifier_type, identifier)
                pipeline.sadd(f'{internal_index}|identifiers|{identifier_type}', identifier)
                pipeline.sadd(f'identifiers|{identifier_type}', identifier)
                pipeline.zadd(f'identifiers|{identifier_type}|{identifier}|captures',
                              mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})
        pipeline.execute()

    def get_identifiers_capture(self, capture_uuid: str) -> dict[str, set[str]]:
        to_return = {}
        internal_index = f'capture_indexes|{capture_uuid}'
        for identifier_type in self.redis.smembers(f'{internal_index}|identifiers'):
            to_return[identifier_type] = self.redis.smembers(f'{internal_index}|identifiers|{identifier_type}')
        return to_return

    def get_captures_identifier(self, identifier_type: str, identifier: str,
                                most_recent_capture: datetime | None=None,
                                oldest_capture: datetime | None=None,
                                offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific identifier of a specific type,
        on a time interval starting from the most recent one.

        :param identifier_type: The type of identifier
        :param identifier: The identifier
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider.
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        if self.redis.type(f'identifiers|{identifier_type}|{identifier}|captures') == 'set':  # type: ignore[no-untyped-call]
            # triggers the re-index soon.
            self.redis.srem('indexed_identifiers', *self.redis.smembers(f'identifiers|{identifier_type}|{identifier}|captures'))
            self.redis.delete(f'identifiers|{identifier_type}|{identifier}|captures')
            return []
        return self.redis.zrevrangebyscore(f'identifiers|{identifier_type}|{identifier}|captures', max_score, min_score, start=offset, num=limit)

    def scan_captures_identifier(self, identifier_type: str, identifier: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'identifiers|{identifier_type}|{identifier}|captures')

    def get_captures_identifier_count(self, identifier_type: str, identifier: str) -> int:
        return self.redis.zcard(f'identifiers|{identifier_type}|{identifier}|captures')

    # ###### Categories ######

    def _reindex_categories(self, category: str) -> None:
        # the old format was adding the capture without a prefix, so we can use that to remove the old indexes
        # the hardcoded categories only contained lowercase ascii and "-", ignore any other key
        if not re.match(r'^[a-z-]+$', category):
            return
        if not self.redis.exists(category):
            return
        if self.redis.type(category) != 'set':  # type: ignore[no-untyped-call]
            return
        captures_to_reindex = self.redis.smembers(category)
        pipeline = self.redis.pipeline()
        pipeline.srem('indexed_categories', *captures_to_reindex)
        pipeline.delete(category)
        pipeline.execute()

    @property
    def categories(self) -> set[str]:
        return self.redis.smembers('categories')

    def index_categories_capture(self, crawled_tree: CrawledTree, capture_dir: Path) -> None:
        if self.redis.sismember('indexed_categories', crawled_tree.uuid):
            # do not reindex
            return
        self.redis.sadd('indexed_categories', crawled_tree.uuid)
        self.logger.debug(f'Indexing captures for {crawled_tree.uuid} ... ')

        check_if_exists = set()
        # Remove all the old categories if any
        pipeline = self.redis.pipeline()
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'categories')
        for old_category in self.redis.smembers(f'{internal_index}|categories'):
            self._reindex_categories(old_category)
            pipeline.zrem(f'categories|{old_category}|captures', crawled_tree.uuid)
            # after we run the pipeline, we can check if f'categories|{old_category}|captures' exists
            # and remove old_category from the existing categories
            check_if_exists.add(old_category)
        pipeline.delete(f'{internal_index}|categories')

        categ_file = capture_dir / 'categories'
        if not categ_file.exists():
            pipeline.execute()
            return

        with categ_file.open('r') as f:
            capture_categories = [c.strip() for c in f.readlines()]

        for c in capture_categories:
            pipeline.sadd('categories', c)
            pipeline.sadd(f'{internal_index}|categories', c)
            pipeline.zadd(f'categories|{c}|captures',
                          mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})

        pipeline.execute()
        pipeline = self.redis.pipeline()
        for c in check_if_exists:
            if not self.redis.exists(f'categories|{c}|captures'):
                pipeline.srem('categories', c)
        pipeline.execute()

    def get_captures_category(self, category: str, most_recent_capture: datetime | None=None,
                              oldest_capture: datetime | None = None,
                              offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures for a specific category, on a time interval starting from the most recent one.

        :param category: The category
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        return self.redis.zrevrangebyscore(f'categories|{category}|captures', max_score, min_score, start=offset, num=limit)

    def get_capture_categories(self, capture_uuid: str) -> set[str]:
        return self.redis.smembers(f'capture_indexes|{capture_uuid}|categories')

    def get_captures_category_count(self, category: str) -> int:
        return self.redis.zcard(f'categories|{category}|captures')

    def capture_in_category(self, capture_uuid: str, category: str) -> bool:
        return self.redis.zscore(f'categories|{category}|captures', capture_uuid) is not None

    def reindex_categories_capture(self, capture_uuid: str) -> None:
        self.redis.srem('indexed_categories', capture_uuid)

    def scan_captures_category(self, category: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'catrgories|{category}|captures')

    # ###### Cloudflare NS ######

    @property
    def cloudflare_ns(self) -> set[str]:
        return self.redis.smembers('cloudflare_ns')

    def index_cloudflare_ns_capture(self, crawled_tree: CrawledTree, capture_dir: Path) -> None:
        if self.redis.sismember('indexed_cloudflare_ns', crawled_tree.uuid):
            # do not reindex
            return
        self.redis.sadd('indexed_cloudflare_ns', crawled_tree.uuid)
        self.logger.debug(f'Indexing Cloudflare NS for {crawled_tree.uuid} ... ')

        ns_file = capture_dir / 'nameservers.json'
        if not ns_file.exists():
            return

        with ns_file.open('r') as f:
            capture_ns = orjson.loads(f.read())

        pipeline = self.redis.pipeline()
        internal_index = f'capture_indexes|{crawled_tree.uuid}'
        pipeline.sadd(internal_index, 'cloudflare_ns')
        pipeline.sadd(internal_index, 'cloudflare_hostnames')

        cf_ns_entries: set[str] = set()
        for hostname, list_ns in capture_ns.items():
            # check if the hostname uses cloudflare NS
            cf_ns = set()
            for ns in list_ns:
                if ns.endswith('.ns.cloudflare.com.'):
                    cf_ns.add(ns)
            if not cf_ns:
                continue
            # strip ns.cloudflare.com. and sort
            names = sorted([ns.replace('.ns.cloudflare.com.', '') for ns in cf_ns])
            if len(names) < 2:
                self.logger.warning(f'Only one NS provided: {cf_ns}')
                continue
            # we should only have 2, but pretty sure we're gonna have more at some point
            cf_ns_key = '-'.join(names)
            if cf_ns_key not in cf_ns_entries:
                # new key for this capture
                pipeline.sadd('cloudflare_ns', cf_ns_key)
                pipeline.zadd(f'cloudflare_ns|{cf_ns_key}|captures',
                              mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})
                pipeline.sadd(f'{internal_index}|cloudflare_ns', cf_ns_key)
            # make a list of hostnames with the same tuple
            pipeline.sadd(f'{internal_index}|cloudflare_ns|{cf_ns_key}', hostname)

            # reverse lookup, get the cloudflare NS keys from a hostname
            pipeline.sadd('cloudflare_hostnames', hostname)
            pipeline.zadd(f'cloudflare_hostnames|{hostname}|captures',
                          mapping={crawled_tree.uuid: crawled_tree.start_time.timestamp()})
            pipeline.sadd(f'{internal_index}|cloudflare_hostnames', hostname)
            pipeline.sadd(f'{internal_index}|cloudflare_hostnames|{hostname}', cf_ns_key)

        pipeline.execute()

    def get_captures_cloudflare_ns(self, cloudflare_ns_key: str, most_recent_capture: datetime | None=None,
                                   oldest_capture: datetime | None = None,
                                   offset: int | None=None, limit: int | None=None) -> list[str]:
        """Get all the captures with a specific CLoudflare NS key, on a time interval starting from the most recent one.

        :param cloudflare_ns_key: The Cloudflare NS key
        :param most_recent_capture: The capture time of the most recent capture to consider
        :param oldest_capture: The capture time of the oldest capture to consider
        """
        max_score: str | float = most_recent_capture.timestamp() if most_recent_capture else '+Inf'
        min_score: str | float = self.__limit_failsafe(oldest_capture, limit)
        return self.redis.zrevrangebyscore(f'cloudflare_ns|{cloudflare_ns_key}|captures', max_score, min_score, start=offset, num=limit)

    def get_capture_cloudflare_ns(self, capture_uuid: str) -> set[str]:
        return self.redis.smembers(f'capture_indexes|{capture_uuid}|cloudflare_ns')

    def get_capture_cloudflare_ns_hostnames(self, capture_uuid: str, cloudflare_ns_key: str) -> set[str]:
        return self.redis.smembers(f'capture_indexes|{capture_uuid}|cloudflare_ns|{cloudflare_ns_key}')

    def get_captures_cloudflare_ns_count(self, cloudflare_ns_key: str) -> int:
        return self.redis.zcard(f'cloudflare_ns|{cloudflare_ns_key}|captures')

    def capture_in_cloudflare_ns(self, capture_uuid: str, cloudflare_ns_key: str) -> bool:
        return self.redis.zscore(f'cloudflare_ns|{cloudflare_ns_key}|captures', capture_uuid) is not None

    def reindex_cloudflare_ns_capture(self, capture_uuid: str) -> None:
        self.redis.srem('indexed_cloudflare_ns', capture_uuid)

    def scan_captures_cloudflare_ns(self, cloudflare_ns_key: str) -> Iterator[tuple[str, float]]:
        yield from self.redis.zscan_iter(f'cloudflare_ns|{cloudflare_ns_key}|captures')
