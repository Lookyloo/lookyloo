#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import logging
import logging.config
import signal

from asyncio import Task
from pathlib import Path
from collections.abc import Generator

from lacuscore import LacusCore, CaptureStatus as CaptureStatusCore, CaptureResponse as CaptureResponseCore
from pylacus import PyLacus, CaptureStatus as CaptureStatusPy, CaptureResponse as CaptureResponsePy

from lookyloo import Lookyloo
from lookyloo_models import LookylooCaptureSettings, CaptureSettingsError
from lookyloo.exceptions import LacusUnreachable, DuplicateUUID, LacusUnknown
from lookyloo.default import AbstractManager, get_config, LookylooException
from lookyloo.helpers import get_captures_dir, LookylooCacheLogAdapter

from lookyloo.modules import FOX

logging.config.dictConfig(get_config('logging'))


class AsyncCapture(AbstractManager):

    def __init__(self, loglevel: int | None=None) -> None:
        super().__init__(loglevel)
        self.script_name = 'async_capture'
        self.only_global_lookups: bool = get_config('generic', 'only_global_lookups')
        self.capture_dir: Path = get_captures_dir()
        self.lookyloo = Lookyloo()

        self.captures: set[asyncio.Task[None]] = set()

        self.fox = FOX(config_name='FOX')
        if not self.fox.available:
            self.logger.warning('Unable to setup the FOX module')

    async def _trigger_captures(self, lacus: LacusCore) -> None:
        # Can only be called if LacusCore is used
        def clear_list_callback(task: Task[None]) -> None:
            self.captures.discard(task)
            self.unset_running()

        max_new_captures = get_config('generic', 'async_capture_processes') - len(self.captures)
        self.logger.debug(f'{len(self.captures)} ongoing captures.')
        if max_new_captures <= 0:
            self.logger.info(f'Max amount of captures in parallel reached ({len(self.captures)})')
            return None
        # If we're not using lacus, need to pass the tor and i2p proxies (if enabled) to consume queue
        known_proxies_urls = []
        if tor_proxy := get_config('generic', 'tor_proxy'):
            if ts := tor_proxy.get('server'):
                known_proxies_urls.append(ts)
        if i2p_proxy := get_config('generic', 'i2p_proxy'):
            if i2p_s := i2p_proxy.get('server'):
                known_proxies_urls.append(i2p_s)
        async for capture_task in lacus.consume_queue(max_new_captures, known_proxies_urls):
            self.captures.add(capture_task)
            self.set_running()
            capture_task.add_done_callback(clear_list_callback)

    def uuids_ready(self) -> Generator[tuple[LacusCore | PyLacus, str, LookylooCacheLogAdapter]]:
        '''Get the list of captures ready to be processed'''
        # Only check if the top 100 in the priority list are done, as they are the most likely ones to be ready
        # and if the list is very very long, iterating over it takes a very long time.
        for uuid in self.lookyloo.redis.zrevrangebyscore('to_capture', '+inf', '-inf', start=0, num=100):
            logger = LookylooCacheLogAdapter(self.logger, {'uuid': uuid})
            if not self.lookyloo.redis.exists(uuid):
                logger.info('No settings, clearing it up.')
                self.lookyloo.redis.zrem('to_capture', uuid)
                continue
            try:
                capture_settings = self.lookyloo.get_settings_to_capture(uuid)
            except Exception as e:
                logger.warning(f'Settings are broken, clearing them up: {e}.')
                self.lookyloo.redis.delete(uuid)
                continue

            if not capture_settings:
                logger.warning('Unable to get settings from redis, skip.')
                continue

            if capture_settings.not_queued:
                logger.info('Not queued, not ready for sure.')
                continue

            if not self.lookyloo.redis.hexists(uuid, 'uuid'):
                # old format, hset didn't contain the uuid
                self.lookyloo.redis.hset(uuid, 'uuid', uuid)
            try:
                lacus_status = self.lookyloo.get_lacus_capture_status(capture_settings)
                if lacus_status in [CaptureStatusPy.DONE, CaptureStatusCore.DONE]:
                    if capture_settings.remote_lacus_name:
                        yield self.lookyloo.lacus[capture_settings.remote_lacus_name], uuid, logger
                    else:
                        # It should not happen at this stage, the value has been set i fit was missing
                        logger.warning('Missing remote_lacus_name.')
            except LacusUnknown as e:
                # fallback to default lacus
                logger.warning(f'Unknown lacus, revert to default: {e}')
                self.lookyloo.redis.hset(uuid, 'remote_lacus_name', self.lookyloo.default_lacus)
            except Exception as e:
                logger.warning(f'Something went poorly when getting the status: {e}')

    def process_capture_queue(self) -> None:
        '''Process a query from the capture queue'''
        entries: CaptureResponseCore | CaptureResponsePy
        for lacus, uuid, logger in self.uuids_ready():
            if isinstance(lacus, LacusCore):
                entries = lacus.get_capture(uuid, decode=True)
            elif isinstance(lacus, PyLacus):
                entries = lacus.get_capture(uuid)
            else:
                # Should not happen
                raise LookylooException(f'lacus must be LacusCore or PyLacus, not {type(lacus)}.')
            log = 'Got the capture from Lacus'
            if runtime := entries.get('runtime'):
                log = f'{log} - Runtime: {runtime}'
            logger.info(log)

            queue: str | None = self.lookyloo.redis.getdel(f'{uuid}_mgmt')

            try:
                self.lookyloo.redis.sadd('ongoing', uuid)
                to_capture: LookylooCaptureSettings | None = self.lookyloo.get_capture_settings_queue(uuid)
                if (entries.get('error') is not None
                        and not self.lookyloo.redis.hget(uuid, 'not_queued')  # Not already marked as not queued
                        and (entries['error'] and entries['error'].startswith('No capture settings'))
                        and to_capture):
                    # The settings were expired too early but we still have them in lookyloo. Re-add to queue.
                    self.lookyloo.redis.hset(uuid, 'not_queued', 1)
                    self.lookyloo.redis.zincrby('to_capture', -1, uuid)
                    logger.info('Capture settings expired too early, re-adding to queue.')
                    continue
                if to_capture:
                    self.lookyloo.store_capture(
                        uuid, to_capture.listing,
                        private=to_capture.private,
                        browser=to_capture.browser,
                        parent=to_capture.parent,
                        categories=to_capture.categories,
                        downloaded_filename=entries.get('downloaded_filename'),
                        downloaded_file=entries.get('downloaded_file'),
                        video_filename=entries.get('video_filename'),
                        video_file=entries.get('video_file'),
                        error=entries.get('error'), har=entries.get('har'),
                        png=entries.get('png'), html=entries.get('html'),
                        frames=entries.get('frames'),
                        last_redirected_url=entries.get('last_redirected_url'),
                        cookies=entries.get('cookies'),
                        storage=entries.get('storage'),
                        capture_settings=to_capture,
                        potential_favicons=entries.get('potential_favicons'),
                        trusted_timestamps=entries.get('trusted_timestamps'),
                        console_messages=entries.get('console_messages'),
                        javascript_context=entries.get('javascript_context'),
                        auto_report=to_capture.auto_report,
                        monitor_capture=to_capture.monitor_capture,
                    )
                else:
                    logger.warning('Unable to get capture settings, it expired.')
                    self.lookyloo.redis.zrem('to_capture', uuid)
                    continue

            except CaptureSettingsError as e:
                # We shouldn't have a broken capture at this stage, but here we are.
                logger.error(f'Got a capture with invalid settings: {e}.')
            except DuplicateUUID as e:
                logger.critical(f'Duplicate UUID it should never happen, and deserves some investigation: {e}.')
            finally:
                self.lookyloo.redis.srem('ongoing', uuid)

            lazy_cleanup = self.lookyloo.redis.pipeline()
            if queue and self.lookyloo.redis.zscore('queues', queue):
                lazy_cleanup.zincrby('queues', -1, queue)
            lazy_cleanup.zrem('to_capture', uuid)
            lazy_cleanup.delete(uuid)
            # make sure to expire the key if nothing was processed for a while (= queues empty)
            lazy_cleanup.expire('queues', 600)
            lazy_cleanup.execute()
            logger.debug('Sucessfully stored.')

    async def _to_run_forever_async(self) -> None:
        if self.force_stop:
            return None

        try:
            if _l := self.lookyloo.lacus.get(self.lookyloo.default_lacus):
                if isinstance(_l, LacusCore):
                    await self._trigger_captures(_l)
            self.process_capture_queue()
        except LacusUnreachable:
            self.logger.error('Lacus is unreachable, retrying later.')
            await asyncio.sleep(120)

    async def _wait_to_finish_async(self) -> None:
        try:
            if isinstance(self.lookyloo.lacus[self.lookyloo.default_lacus], LacusCore):
                while self.captures:
                    self.logger.info(f'Waiting for {len(self.captures)} capture(s) to finish...')
                    await asyncio.sleep(5)
                self.process_capture_queue()
            self.logger.info('No more captures')
        except LacusUnreachable:
            self.logger.error('Lacus is unreachable, nothing to wait for')


def main() -> None:
    m = AsyncCapture()

    loop = asyncio.new_event_loop()
    loop.add_signal_handler(signal.SIGTERM, lambda: loop.create_task(m.stop_async()))

    try:
        loop.run_until_complete(m.run_async(sleep_in_sec=1))
    finally:
        loop.close()


if __name__ == '__main__':
    main()
