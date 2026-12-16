#!/usr/bin/env python3

from __future__ import annotations

import logging
import logging.config
import time

from datetime import timedelta
from pathlib import Path

from redis import Redis

from lookyloo import Indexing
from lookyloo.default import AbstractManager, get_config, get_socket_path
from lookyloo.helpers import remove_pickle_tree, load_pickle_tree
from lookyloo.exceptions import TreeNeedsRebuild


logging.config.dictConfig(get_config('logging'))


class BackgroundIndexer(AbstractManager):

    def __init__(self, full: bool=False, archives: bool=False, loglevel: int | None=None):
        super().__init__(loglevel)
        self.full_indexer = full
        self.index_archives = archives
        self.indexing = Indexing(full_index=self.full_indexer, archives=self.index_archives)
        if self.full_indexer:
            self.script_name = 'background_full_indexer'
        else:
            self.script_name = 'background_indexer'

        if self.index_archives:
            self.lookup_dirs = 'lookup_dirs_archived'
            self.script_name += '_archives'
        else:
            self.lookup_dirs = 'lookup_dirs'

        # Redis connector so we don't use the one from Lookyloo
        self.redis = Redis(unix_socket_path=get_socket_path('cache'), decode_responses=True)

        # The timedelta that means the indexing is slow and it is time to disable it on the public interface
        self.indexing_slow_delta = timedelta(minutes=1)

    def _to_run_forever(self) -> None:
        if self.index_archives and self.indexing.is_slow:
            self.logger.info('Indexing is slow, do not index archives.')
            return
        if self._check_indexes(self.lookup_dirs):
            self._check_indexes('lazy_index')
        self.force_reindex(quick=True)

        # Do not keep the cached pickles across loops.
        load_pickle_tree.cache_clear()

    def force_reindex(self, quick: bool=True) -> None:
        to_force_reindex = self.indexing.redis.hlen('lazy_force_reindex')
        if not to_force_reindex:
            self.logger.info('Nothing to force reindex.')
            return

        self.logger.info(f'{to_force_reindex} to force reindex.')
        __counter_shutdown_force = 0
        while self.indexing.redis.exists('lazy_force_reindex'):
            for uuid in self.indexing.redis.hrandfield('lazy_force_reindex', 100):
                if __counter_shutdown_force % 10 == 0:
                    if self.shutdown_requested():
                        self.logger.warning('Shutdown requested, breaking.')
                        break
                if capture_dir := self.indexing.redis.hget('lazy_force_reindex', uuid):
                    # might have been processed in the meantime.
                    self.indexing.force_reindex(str(uuid), capture_dir_str=capture_dir, background=True)
                __counter_shutdown_force += 1
            if __counter_shutdown_force % 1000 == 0:
                if quick:
                    self.logger.warning('Too many captures to reindex, breaking.')
                    break
                else:
                    to_force_reindex = self.indexing.redis.hlen('lazy_force_reindex')
                    self.logger.info(f'Reindexed {__counter_shutdown_force}, {to_force_reindex} to go.')
            if self.shutdown_requested():
                self.logger.warning('Shutdown requested, breaking.')
                break
        self.logger.info('Done with force reindexing.')

    def _check_indexes(self, key: str) -> bool:
        if not self.indexing.can_index():
            # There is no reason to run this method in multiple scripts.
            self.logger.info('Indexing already ongoing in another process.')
            return False
        self.logger.info(f'Check {self.script_name} ({key})...')
        __counter_shutdown_force = 0
        indexed_all = False

        clock_last_check = time.monotonic()
        clock_monitoring = time.monotonic()

        if key == 'lazy_index':
            _iterator = self.indexing.redis.hscan_iter
        else:
            _iterator = self.redis.hscan_iter

        # Can't use random keys there, as we're only popping the entries from lazy_index.
        for uuid, capture_dir in _iterator(key):
            if key == 'lazy_index':
                # remove uuid
                self.indexing.redis.hdel(key, uuid)

            __counter_shutdown_force += 1
            if __counter_shutdown_force % 100 == 0:
                # check the time, if it took more than 1 min to iterate over 100 hashes, it is slow
                new_time = time.monotonic()
                _td = timedelta(seconds=new_time - clock_last_check)
                if _td > self.indexing_slow_delta:
                    # it is slow.
                    if self.indexing.is_slow:
                        self.logger.warning(f'Indexing is still slow ({_td} for 100 UUIDs).')
                    else:
                        self.logger.warning(f'Indexing is slow ({_td} for 100 UUIDs).')
                        self.indexing.set_slow()
                    if self.index_archives:
                        # stop indexing archives if slow
                        self.logger.warning('Too slow, stop indexing archives.')
                        break
                else:
                    # all good
                    if self.indexing.is_slow:
                        self.logger.info('Indexing is not slow anymore.')
                        self.indexing.unset_slow()
                    # log entry for monitoring purposes
                    if __counter_shutdown_force % 50_000 == 0:
                        new_time_monitoring = time.monotonic()
                        _tdm = timedelta(seconds=new_time_monitoring - clock_monitoring)
                        self.logger.info(f'Indexing processed 50.000 UUIDs in {_tdm}.')
                        clock_monitoring = new_time_monitoring

                clock_last_check = new_time
                if self.shutdown_requested():
                    self.logger.warning('Shutdown requested, breaking.')
                    break

            if not self.full_indexer:
                # If we're not running the full indexer, check if the capture should be indexed.
                if not self.redis.exists(capture_dir):
                    # the entry isn't in the cache, flag as rebuild, skip index
                    self.redis.sadd('lazy_background_build', uuid)
                    continue

                if (self.redis.hexists(capture_dir, 'no_index')  # non-indexed capture
                        or self.redis.hexists(capture_dir, 'private')):  # private capture
                    # capture isn't public, skip
                    continue
            path = Path(capture_dir)
            try:
                self.indexing.index_capture(uuid, path, background=True)
            except TreeNeedsRebuild:
                self.logger.info(f'Cannot index {uuid} need to rebuild the tree first.')
                self.redis.sadd('lazy_background_build', uuid)
            except Exception as e:
                self.logger.warning(f'Error while indexing {uuid}: {e}')
                remove_pickle_tree(path)
                self.indexing.indexing_done(uuid)
        else:
            self.logger.info('... done.')
            indexed_all = True
        self.indexing.indexing_done()
        return indexed_all


def main() -> None:
    i = BackgroundIndexer()
    i.run(sleep_in_sec=60)


def main_archives() -> None:
    i = BackgroundIndexer(archives=True)
    i.run(sleep_in_sec=60)


def main_full_indexer() -> None:
    if not get_config('generic', 'index_everything'):
        raise Exception('Full indexer is disabled.')
    # NOTE: for now, it only indexes the captures that aren't archived.
    #       we will change that later, but for now, it's a good start.
    i = BackgroundIndexer(full=True)
    i.run(sleep_in_sec=60)


def main_full_indexer_archives() -> None:
    if not get_config('generic', 'index_everything'):
        raise Exception('Full indexer is disabled.')
    # NOTE: for now, it only indexes the captures that aren't archived.
    #       we will change that later, but for now, it's a good start.
    i = BackgroundIndexer(full=True, archives=True)
    i.run(sleep_in_sec=60)


def main_reindex() -> None:
    i = BackgroundIndexer()
    i.force_reindex(quick=False)


def main_reindex_full() -> None:
    i = BackgroundIndexer(full=True)
    i.force_reindex(quick=False)


if __name__ == '__main__':
    main()
