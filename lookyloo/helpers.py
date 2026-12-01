#!/usr/bin/env python3

from __future__ import annotations

import configparser
import dataclasses
import gzip
import hashlib
import json
import logging
import lzma
import os
import pickle
import random
import re
import secrets
import time
import zlib

from collections.abc import MutableMapping
from datetime import datetime, timedelta, date
from functools import lru_cache, cache
from importlib.metadata import version
from logging import LoggerAdapter
from pathlib import Path
from string import punctuation
from typing import Any, TYPE_CHECKING
from urllib.parse import urlparse

import requests_cache
import certifi
import requests

from cryptography.x509 import load_pem_x509_certificates, Certificate
from har2tree import CrawledTree, HostNode, URLNode
from PIL import Image
from playwrightcapture import get_devices
from pytaxonomies import Taxonomies  # type: ignore[attr-defined]
from redis import Redis
import ua_parser
from werkzeug.user_agent import UserAgent
from werkzeug.utils import cached_property

from .default import get_homedir, safe_create_dir, get_config, LookylooException, get_socket_path
from .exceptions import NoValidHarFile, TreeNeedsRebuild, ZipBomb

if TYPE_CHECKING:
    from .indexing import Indexing

logger = logging.getLogger('Lookyloo - Helpers')


class LookylooCacheLogAdapter(LoggerAdapter):  # type: ignore[type-arg]
    """
    Prepend log entry with the UUID of the capture
    """
    def process(self, msg: str, kwargs: MutableMapping[str, Any]) -> tuple[str, MutableMapping[str, Any]]:
        if self.extra:
            return '[{}] {}'.format(self.extra['uuid'], msg), kwargs
        return msg, kwargs


def global_proxy_for_requests() -> dict[str, str]:
    if global_proxy := get_config('generic', 'global_proxy'):
        if global_proxy.get('enable'):
            if not global_proxy.get('server'):
                raise LookylooException('Global proxy is enabled, but no server is set.')
            if global_proxy.get('username') and global_proxy.get('password'):
                parsed_url = urlparse(global_proxy['server'])
                full_url = f"{parsed_url.scheme}://{global_proxy['username']}:{global_proxy['password']}@{parsed_url.hostname}:{parsed_url.port}{parsed_url.path}{parsed_url.query}"
            else:
                full_url = global_proxy['server']
            return {
                'http': full_url,
                'https': full_url
            }
    return {}


def prepare_global_session(session: requests_cache.CachedSession | None=None) -> requests.Session:
    _session: requests_cache.CachedSession | requests.Session
    if not session:
        _session = requests.Session()
    else:
        _session = session
    _session.headers['user-agent'] = get_useragent_for_requests()
    if proxies := global_proxy_for_requests():
        _session.proxies.update(proxies)
    return _session


# This method is used in json.dump or json.dumps calls as the default parameter:
# json.dumps(..., default=dump_to_json)
def serialize_to_json(obj: set[Any]) -> list[Any]:
    if isinstance(obj, set):
        return sorted(obj)


def get_resources_hashes(har2tree_container: CrawledTree | HostNode | URLNode) -> set[str]:
    if isinstance(har2tree_container, CrawledTree):
        urlnodes = har2tree_container.root_hartree.url_tree.traverse()
    elif isinstance(har2tree_container, HostNode):
        urlnodes = har2tree_container.urls
    elif isinstance(har2tree_container, URLNode):
        urlnodes = [har2tree_container]
    else:
        raise LookylooException(f'har2tree_container cannot be {type(har2tree_container)}')
    all_ressources_hashes: set[str] = set()
    for urlnode in urlnodes:
        if hasattr(urlnode, 'resources_hashes'):
            all_ressources_hashes.update(urlnode.resources_hashes)
    return all_ressources_hashes


@lru_cache
def get_taxonomies() -> Taxonomies:
    return Taxonomies()


@lru_cache
def get_captures_dir() -> Path:
    capture_dir = get_homedir() / 'scraped'
    safe_create_dir(capture_dir)
    return capture_dir


@lru_cache
def get_archived_captures_dir() -> Path:
    capture_dir = get_homedir() / 'archived_captures'
    safe_create_dir(capture_dir)
    return capture_dir


@lru_cache
def get_email_template() -> str:
    with (get_homedir() / 'config' / 'email.tmpl').open() as f:
        return f.read()


@lru_cache
def get_tt_template() -> str:
    with (get_homedir() / 'config' / 'tt_readme.tmpl').open() as f:
        return f.read()


@lru_cache
def get_error_screenshot() -> Image.Image:
    error_img: Path = get_homedir() / 'website' / 'web' / 'static' / 'images' / 'ui' / 'error_screenshot.png'
    return Image.open(error_img)


# NOTE: do not cache that, otherwise we need to restart the webserver when changing the file.
def load_takedown_filters() -> tuple[re.Pattern[str], re.Pattern[str], dict[str, list[str]]]:
    filter_ini_file = get_homedir() / 'config' / 'takedown_filters.ini'
    if not filter_ini_file.exists():
        raise LookylooException(f'Unable to find the takedown filters file: {filter_ini_file}')
    config = configparser.ConfigParser()
    config.optionxform = str  # type: ignore[method-assign,assignment]
    config.read(filter_ini_file)
    # compile the domains and subdomains to ignore
    ignore_domains_list = []
    for d in [d.strip() for d in config['domain']['ignore'].split('\n') if d.strip()]:
        ignore_domain = f'{d}$'
        ignore_subdomain = rf'.*\.{ignore_domain}'
        ignore_domains_list.append(ignore_domain)
        ignore_domains_list.append(ignore_subdomain)
    ignore_domains = re.compile('|'.join(ignore_domains_list))
    # Compile the emails addresses to ignore
    ignore_emails = re.compile('|'.join([i.strip() for i in config['abuse']['ignore'].split('\n') if i.strip()]))
    # Make the replace list a dictionary
    replace_list = {to_replace: config['replacelist'][to_replace].split(',') for to_replace in config['replacelist']}

    return ignore_domains, ignore_emails, replace_list


def make_dirs_list(root_dir: Path) -> list[Path]:
    directories = []
    year_now = date.today().year
    oldest_year = year_now - 10
    while year_now >= oldest_year:
        year_dir = root_dir / str(year_now)
        if year_dir.exists():
            for month in range(12, 0, -1):
                month_dir = year_dir / f'{month:02}'
                if month_dir.exists():
                    directories.append(month_dir)
        year_now -= 1
    return directories


@lru_cache
def make_ts_from_dirname(dirname: str) -> datetime:
    try:
        return datetime.strptime(dirname, '%Y-%m-%dT%H:%M:%S.%f')
    except ValueError:
        return datetime.strptime(dirname, '%Y-%m-%dT%H:%M:%S')


def get_sorted_captures_from_disk(captures_dir: Path, /, *,
                                  cut_time: datetime | date | None=None,
                                  keep_more_recent: bool=True) -> list[tuple[datetime, Path]]:
    '''Recursively gets all the captures present in a specific directory, doesn't use the indexes.

    NOTE: this method should never be used on archived captures as it's going to take forever on S3
    '''

    all_paths: list[tuple[datetime, Path]] = []
    for entry in captures_dir.iterdir():
        if not entry.is_dir():
            # index file
            continue
        if entry.name.isdigit():
            # sub directory
            all_paths += get_sorted_captures_from_disk(entry, cut_time=cut_time, keep_more_recent=keep_more_recent)
        else:
            # capture directory
            capture_time = make_ts_from_dirname(entry.name)
            if cut_time:
                if keep_more_recent and capture_time >= cut_time:
                    all_paths.append((capture_time, entry))
                elif capture_time < cut_time:
                    # keep only older
                    all_paths.append((capture_time, entry))
            else:
                all_paths.append((capture_time, entry))
    return sorted(all_paths)


class UserAgents:

    def __init__(self) -> None:
        if get_config('generic', 'use_user_agents_users'):
            self.path = get_homedir() / 'own_user_agents'
            if not list(self.path.glob('**/*.json')):
                # If the user agents directory containing the users agents gathered by lookyloo is empty, we use the default one.
                logger.warning(f'No user agents found in {self.path}, using default list.')
                self.path = get_homedir() / 'user_agents'
        else:
            self.path = get_homedir() / 'user_agents'

        # This call *must* be here because otherwise, we get the devices from within the async
        # process and as we already have a playwright context, it fails.
        # it is not a problem to have it here because the devices do not change
        # until we have a new version playwright, and restart everything anyway.
        self.playwright_devices = get_devices()

        if ua_files_path := sorted(self.path.glob('**/*.json'), reverse=True):
            self._load_newest_ua_file(ua_files_path[0])
        else:
            self._load_playwright_devices()

    def _load_newest_ua_file(self, path: Path) -> None:
        self.most_recent_ua_path = path
        with self.most_recent_ua_path.open() as f:
            self.most_recent_uas = json.load(f)
            self.by_freq = self.most_recent_uas.pop('by_frequency')
        self._load_playwright_devices()

    def _load_playwright_devices(self) -> None:
        # Only get default and desktop for now.
        for device_name, details in self.playwright_devices['desktop']['default'].items():
            parsed_ua = ParsedUserAgent(details['user_agent'])
            if not parsed_ua.platform or not parsed_ua.browser:
                continue
            platform_key = parsed_ua.platform
            if parsed_ua.platform_version:
                platform_key = f'{platform_key} {parsed_ua.platform_version}'
            browser_key = parsed_ua.browser
            if parsed_ua.version:
                browser_key = f'{browser_key} {parsed_ua.version}'
            if platform_key not in self.most_recent_uas:
                self.most_recent_uas[platform_key] = {}
            if browser_key not in self.most_recent_uas[platform_key]:
                self.most_recent_uas[platform_key][browser_key] = []
            if parsed_ua.string in self.most_recent_uas[platform_key][browser_key]:
                self.most_recent_uas[platform_key][browser_key].remove(parsed_ua.string)
            # We want that one at the top of the list.
            self.most_recent_uas[platform_key][browser_key].insert(0, parsed_ua.string)

    @property
    def user_agents(self) -> dict[str, dict[str, list[str]]]:
        # Try to get todays file. only use glob if it doesn't exist.
        today = date.today()
        today_file = self.path / str(today.year) / f"{today.month:02}" / f'{today.year}-{today.month:02}-{today.day}.json'
        yesterday_file = self.path / str(today.year) / f"{today.month:02}" / f'{today.year}-{today.month:02}-{today.day - 1}.json'
        if today_file.exists():
            to_check = today_file
        elif yesterday_file.exists():
            to_check = yesterday_file
        else:
            to_check = sorted(self.path.glob('**/*.json'), reverse=True)[0]

        if to_check != self.most_recent_ua_path:
            self._load_newest_ua_file(to_check)
        return self.most_recent_uas

    @property
    def default(self) -> dict[str, str]:
        '''The default useragent for desktop firefox from playwright'''
        # 2025-12-26: New feature default device picked from the known devices in Playwright.
        default_device_name = get_config('generic', 'default_device_name')
        # 2026-09-27: The list of mobile devices is very long, and the first one is Blackberry, scrolling is annoying.
        default_mobile_device_name = get_config('generic', 'default_mobile_device_name')
        # check if the device name exists, ignore and warn if not.
        if default_device_name in self.playwright_devices['desktop']['default']:
            default_ua = self.playwright_devices['desktop']['default'][default_device_name]['user_agent']
            default_device_type = 'desktop'
        elif default_device_name in self.playwright_devices['mobile']['default']:
            default_ua = self.playwright_devices['mobile']['default'][default_device_name]['user_agent']
            default_device_type = 'mobile'
        # elif default_device_name in self.playwright_devices['mobile']['landscape']:
        #     default_ua = self.playwright_devices['mobile']['landscape'][default_device_name]['user_agent']
        else:
            default_device_type = 'desktop'
            default_device_name = 'Desktop Chrome'
            default_ua = self.playwright_devices['desktop']['default'][default_device_name]['user_agent']
            logger.warning(f'Unable to find "{default_device_name}" in the devices proposed by Playwright, falling back to default: "Desktop Chrome" / "{default_ua}".')
        parsed_ua = ParsedUserAgent(default_ua)
        platform_key = parsed_ua.platform
        if parsed_ua.platform_version:
            platform_key = f'{platform_key} {parsed_ua.platform_version}'
        browser_key = parsed_ua.browser
        if parsed_ua.version:
            browser_key = f'{browser_key} {parsed_ua.version}'
        if not platform_key or not browser_key:
            raise LookylooException(f'Unable to get valid default user agent from playwright: {parsed_ua}')
        return {'os': platform_key,
                'browser': browser_key,
                'useragent': parsed_ua.string,
                'default_device_type': default_device_type,
                'default_device_name': default_device_name,
                'default_mobile_device_name': default_mobile_device_name}


def load_known_content(directory: str='known_content') -> dict[str, dict[str, Any]]:
    to_return: dict[str, dict[str, Any]] = {}
    for known_content_file in (get_homedir() / directory).glob('*.json'):
        with known_content_file.open() as f:
            to_return[known_content_file.stem] = json.load(f)
    return to_return


def uniq_domains(uniq_urls: list[str]) -> set[str]:
    domains = set()
    for url in uniq_urls:
        splitted = urlparse(url)
        if splitted.hostname:
            domains.add(splitted.hostname)
    return domains


@lru_cache(64)
def get_useragent_for_requests() -> str:
    return f'Lookyloo / {version("lookyloo")}'


def get_cache_directory(root: Path, identifier: str, namespace: str | Path | None = None) -> Path:
    m = hashlib.md5()
    m.update(identifier.encode())
    digest = m.hexdigest()
    if namespace:
        root = root / namespace
    return root / digest[0] / digest[1] / digest[2] / digest


def is_locked(locked_dir_path: Path, /) -> bool:
    """Check if a capture directory is locked, if the lock is recent enough,
    and if the locking process is still running.

    :param locked_dir_path: Path of the directory.
    """
    lock_file = locked_dir_path / 'lock'
    if not lock_file.exists():
        # No lock file
        return False

    try:
        content = ''
        max_wait_content = 5
        while max_wait_content > 0:
            with lock_file.open('r') as f:
                if content := f.read().strip():
                    break
            # The file is empty, we're between the creation and setting the content
            logger.info(f'Lock file empty ({lock_file}), waiting...')
            max_wait_content -= 1
            time.sleep(random.random())
        else:
            logger.warning('Lock file empty for too long, removing it.')
            lock_file.unlink(missing_ok=True)
            return False

        ts, pid = content.split(';')
        if int(pid) == os.getpid():
            # locked by current process
            return False
        try:
            os.kill(int(pid), 0)
        except OSError:
            logger.info(f'Lock by dead script {lock_file}, removing it.')
            lock_file.unlink(missing_ok=True)
            return False

        lock_ts = datetime.fromisoformat(ts)
        if lock_ts < datetime.now() - timedelta(minutes=30):
            # Clear old locks. They shouldn't be there, but it's gonna happen.
            logger.info(f'Old lock ({lock_ts.isoformat()}) {lock_file}, removing it.')
            lock_file.unlink(missing_ok=True)
            return False
    except FileNotFoundError:
        logger.debug('Lock found and removed by another process.')
        return False
    except Exception as e:
        logger.critical(f'Lock found, but unable process it: {e}.')
        return False

    # The lockfile is here for a good reason.
    logger.debug(f'Directory locked by {pid}.')
    return True


class ParsedUserAgent(UserAgent):

    # from https://python.tutorialink.com/how-do-i-get-the-user-agent-with-flask/

    @cached_property
    def _details(self) -> ua_parser.DefaultedResult:
        return ua_parser.parse(self.string).with_defaults()

    @property
    def platform(self) -> str | None:  # type: ignore[override]
        return self._details.os.family

    @property
    def platform_version(self) -> str | None:
        return self._aggregate_version(self._details.os)

    @property
    def browser(self) -> str | None:  # type: ignore[override]
        return self._details.user_agent.family

    @property
    def version(self) -> str | None:  # type: ignore[override]
        return self._aggregate_version(self._details.user_agent)

    def _aggregate_version(self, details: ua_parser.OS | ua_parser.UserAgent) -> str | None:
        return '.'.join(
            part
            for key in ('major', 'minor', 'patch', 'patch_minor')
            if (part := dataclasses.asdict(details).get(key)) is not None
        )

    def __str__(self) -> str:
        return f'OS: {self.platform} - Browser: {self.browser} {self.version} - UA: {self.string}'


@lru_cache(64)
def load_user_config(username: str) -> dict[str, Any] | None:
    if any(c in punctuation for c in username):
        # The username is invalid. This should never happen, but let's be safe.
        return None
    user_config_path = get_homedir() / 'config' / 'users' / f'{username}.json'
    if not user_config_path.exists():
        return None
    with user_config_path.open() as _c:
        return json.load(_c)


@cache
def trusted_store() -> list[Certificate]:
    to_return: list[Certificate] = []
    try:
        with open(certifi.where(), "rb") as pems:
            to_return += load_pem_x509_certificates(pems.read())
    except Exception as e:
        logger.warning(f'Unable to open certifi CA bundle: {e}')
        raise e
    try:
        local_tsa_certs = get_homedir() / 'data' / 'tsa-certs'
        for cert_file in local_tsa_certs.glob('*.pem'):
            with cert_file.open('rb') as c:
                to_return += load_pem_x509_certificates(c.read())

    except Exception as e:
        logger.warning(f'Unable to open certifi CA bundle: {e}')
        raise e
    return to_return


@cache
def get_indexing(full: bool=False) -> Indexing:
    from .indexing import Indexing
    if get_config('generic', 'index_everything') and full:
        return Indexing(full_index=True)
    return Indexing()


def get_pickle_path(capture_dir: Path | str) -> Path | None:
    if isinstance(capture_dir, str):
        capture_dir = Path(capture_dir)

    pickle_file_xz = capture_dir / 'tree.pickle.xz'
    if pickle_file_xz.exists():
        return pickle_file_xz

    pickle_file_gz = capture_dir / 'tree.pickle.gz'
    if pickle_file_gz.exists():
        return pickle_file_gz

    pickle_file = capture_dir / 'tree.pickle'
    if pickle_file.exists():
        return pickle_file

    return None


def remove_pickle_tree(capture_dir: Path) -> None:
    pickle_path = get_pickle_path(capture_dir)
    if pickle_path and pickle_path.exists():
        pickle_path.unlink()


@lru_cache(maxsize=64)
def load_pickle_tree(capture_dir: Path, last_mod_time: int, logger: LookylooCacheLogAdapter) -> CrawledTree:
    pickle_path = get_pickle_path(capture_dir)
    tree = None
    try:
        if pickle_path:
            if pickle_path.suffix == '.xz':
                with lzma.open(pickle_path, 'rb') as _pg:
                    tree = pickle.load(_pg)
            elif pickle_path.suffix == '.gz':
                with gzip.open(pickle_path, 'rb') as _pg:
                    tree = pickle.load(_pg)
            else:  # not a GZ pickle
                with pickle_path.open('rb') as _p:
                    tree = pickle.load(_p)
    except pickle.UnpicklingError:
        logger.warning(f'Unpickling error, removing the pickle in {capture_dir}.')
        remove_pickle_tree(capture_dir)
    except EOFError:
        logger.warning(f'EOFError, removing the pickle in {capture_dir}.')
        remove_pickle_tree(capture_dir)
    except FileNotFoundError as e:
        logger.info(f'File not found: {e}')
    except Exception as e:
        logger.exception(f'Unexpected exception when unpickling: {e}')
        remove_pickle_tree(capture_dir)

    if tree:
        try:
            if tree.root_hartree.har.path.exists():
                return tree
            else:
                # The capture was moved.
                remove_pickle_tree(capture_dir)
        except Exception as e:
            logger.warning(f'The pickle is broken, removing: {e}')
            remove_pickle_tree(capture_dir)

    if list(capture_dir.rglob('*.har')) or list(capture_dir.rglob('*.har.gz')):
        raise TreeNeedsRebuild('We have HAR files and need to rebuild the tree.')
    # The tree doesn't need to be rebuilt if there are no HAR files.
    raise NoValidHarFile("Couldn't find HAR files")


def mimetype_to_generic(mimetype: str | None) -> str:
    if not mimetype or mimetype == 'none':
        return 'unset_mimetype'
    elif 'javascript' in mimetype or 'ecmascript' in mimetype or mimetype.startswith('js'):
        return 'js'
    elif (mimetype.startswith('image')
            or mimetype.startswith('img')
            or 'webp' in mimetype):
        return 'image'
    elif mimetype.startswith('text/css'):
        return 'css'
    elif 'json' in mimetype:
        return 'json'
    elif 'html' in mimetype:
        return 'html'
    elif ('font' in mimetype
            or 'woff' in mimetype
            or 'opentype' in mimetype):
        return 'font'
    elif ('octet-stream' in mimetype
            or 'application/x-protobuf' in mimetype
            or 'application/pkix-cert' in mimetype
            or 'application/x-123' in mimetype
            or 'application/x-binary' in mimetype
            or 'application/x-msdownload' in mimetype
            or 'application/x-thrift' in mimetype
            or 'application/x-troff-man' in mimetype
            or 'application/x-typekit-augmentation' in mimetype
            or 'application/grpc-web' in mimetype
            or 'model/gltf-binary' in mimetype
            or 'model/obj' in mimetype
            or 'application/wasm' in mimetype):
        return 'octet-stream'
    elif ('text' in mimetype or 'xml' in mimetype
            or mimetype.startswith('multipart')
            or mimetype.startswith('message')
            or 'application/x-www-form-urlencoded' in mimetype
            or 'application/vnd.oasis.opendocument.formula-template' in mimetype):
        return 'text'
    elif 'video' in mimetype:
        return 'video'
    elif ('audio' in mimetype or 'ogg' in mimetype):
        return 'audio'
    elif ('mpegurl' in mimetype
            or 'application/vnd.yt-ump' in mimetype):
        return 'livestream'
    elif ('application/x-shockwave-flash' in mimetype
            or 'application/x-shockware-flash' in mimetype):  # Yes, shockwaRe
        return 'flash'
    elif 'application/pdf' in mimetype:
        return 'pdf'
    elif ('application/gzip' in mimetype
          or 'application/zip' in mimetype):
        return 'archive'
    elif ('inode/x-empty' in mimetype):
        return 'empty'
    else:
        return 'unknown_mimetype'

# ##################### Seed stuff


def expire_in_sec(time: str | int | None) -> int:
    """
    Try to parse time value and return the amount of seconds.
    :param time: time value to parse
    :return: seconds until expire
    """
    if not time:
        return 0
    t_match = re.fullmatch(r'(\d+)([smhd]?)', str(time))
    if t_match is None:
        raise Exception(f"impossible to parse cache '{time}'")
    if not t_match.group(2) or t_match.group(2) == 's':
        return int(timedelta(seconds=int(t_match.group(1))).total_seconds())
    if t_match.group(2) == 'm':
        return int(timedelta(minutes=int(t_match.group(1))).total_seconds())
    if t_match.group(2) == 'h':
        return int(timedelta(hours=int(t_match.group(1))).total_seconds())
    if t_match.group(2) == 'd':
        return int(timedelta(days=int(t_match.group(1))).total_seconds())
    return 0


class Seed():

    def __init__(self) -> None:
        self.redis = Redis(unix_socket_path=get_socket_path('cache'), decode_responses=True)

    def get_task_uuid(self, seed: str) -> str | None:
        return self.redis.get(f'seed:{seed}')

    def add(self, task_uuid: str, time: str | int | None=None, seed: str | None=None) -> tuple[str, int]:
        expire = expire_in_sec(time)
        if not seed:
            seed = secrets.token_urlsafe()
        if expire:
            self.redis.setex(name=f'seed:{seed}', time=expire, value=task_uuid)
        else:
            # When seed is False (0, None)
            self.redis.set(name=f'seed:{seed}', value=task_uuid)
        return seed, expire


# copied from https://github.com/RyanDFIR/unfurl/blob/main/unfurl/utils.py
def safe_decompress(data: bytes, max_size: int = 500_000_000) -> bytes:
    """Decompress zlib or gzip data with a size limit to prevent zip bomb attacks.

    Uses wbits=47 (32 + MAX_WBITS) to auto-detect zlib or gzip format.

    :param data: Compressed bytes to decompress
    :param max_size: Maximum allowed decompressed size in bytes (defaults to 500M)
    :return: Decompressed bytes
    :raises ZipBomb: If decompressed data exceeds max_size
    :raises zlib.error: If decompression fails
    """
    decompressor = zlib.decompressobj(wbits=32 + zlib.MAX_WBITS)
    result = decompressor.decompress(data, max_size)
    if decompressor.unconsumed_tail:
        raise ZipBomb("Decompressed data exceeds size limit")
    return result
