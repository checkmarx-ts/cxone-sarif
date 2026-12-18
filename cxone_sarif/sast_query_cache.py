from cxone_api import CxOneClient
from typing import Iterable, Any
from cxone_api.util import json_on_ok
import asyncio, uuid, logging
from cxone_api.low.sast_queries import get_sast_query_description


class QueryCache:

    @classmethod
    def __log(clazz) -> logging.Logger:
        return logging.getLogger(clazz.__name__)

    def __init__(self):
        self.__uuid = uuid.uuid4()
        self.__cache = {}
        self.__lock = asyncio.Lock()

    async def __populate(self, client: CxOneClient, query_ids: Iterable[int]) -> None:
        async with self.__lock:
            fetch = [x for x in query_ids if x not in self.__cache.keys()]

            # Set None as a placeholder; not all queries have descriptions.
            for placeholder_id in fetch:
                self.__cache[placeholder_id] = None

            if len(fetch) > 0:
                QueryCache.__log().debug(
                    f"Instance {self.__uuid}: requested {len(query_ids)}, cache miss for {len(fetch)}"
                )

                response_json = json_on_ok(
                    await get_sast_query_description(client, fetch)
                )
                updated = 0
                if response_json is not None:
                    for description in response_json:
                        this_qid = int(description["queryId"])
                        self.__cache[this_qid] = description
                        updated += 1

                QueryCache.__log().debug(
                    f"Instance {self.__uuid}: {updated} found from {len(fetch)} requested"
                )

    async def add(self, client: CxOneClient, query_ids: Iterable[int]) -> None:
        await self.__populate(client, query_ids)

    async def get(self, client: CxOneClient, query_id: int) -> Any:
        await self.__populate(client, [query_id])
        return self.__cache.get(query_id, None)
