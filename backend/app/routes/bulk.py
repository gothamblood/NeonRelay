"""Flux rapide (/bulk) : « $/sendfile --rapide », un fichier à pleine vitesse.

Le canal bruité (/channel) cache QUAND et COMBIEN on parle, au prix d'un débit
faible. Pour un gros fichier, l'utilisateur peut choisir la vitesse en sachant
ce qu'il révèle : un observateur voit qu'un transfert a lieu, sa taille
approximative et, en rapprochant les deux pics, qui le reçoit. Le CONTENU reste
chiffré de bout en bout (clé propre au transfert, transmise par le canal
bruité : le serveur ne l'a jamais).

  * POST /bulk/{token}/{transfert}  (expéditeur) : corps en Transfer-Encoding
    chunked. En-tête X-NeonRelay-Receivers = nombre de destinataires attendus.
  * GET  /bulk/{token}/{transfert}  (destinataire) : reçoit les octets tels
    quels, au fil de l'eau.

Le serveur ne fait que passer les octets d'une connexion aux autres, EN
MÉMOIRE (quelques Mo de tampon par destinataire) : rien sur disque, rien de
gardé après. Le plus lent des destinataires règle la vitesse (contre-pression).
Le transfert démarre quand tous les destinataires attendus sont là, ou après
BULK_WAIT secondes avec ceux qui sont arrivés ; un retardataire est refusé.

Journal : une ligne d'action avec l'id de boîte, sans taille ni contenu.
"""

import asyncio
import re
import time

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import Response, StreamingResponse
from starlette.requests import ClientDisconnect

from ..auth import resolve_token
from ..config import settings
from ..database import SessionLocal
from ..events import revocations
from ..logging_setup import log_action

router = APIRouter(prefix="/bulk", tags=["bulk"])

_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_RECEIVERS_HEADER = "x-neonrelay-receivers"
_END = None  # fin du flux, poussée dans chaque file


class _Transfer:
    def __init__(self, token_id: str) -> None:
        self.token_id = token_id
        self.created = time.monotonic()
        self.queues: list[asyncio.Queue] = []
        self.sender = False
        self.started = False
        self.arrived = asyncio.Event()   # un destinataire de plus, ou l'expéditeur


_transfers: dict[tuple[str, str], _Transfer] = {}


def _refuse(code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=code, detail=detail, headers={"Connection": "close"})


def _transfer_id(tid: str) -> str:
    tid = tid.lower()
    if not _ID_RE.match(tid):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Bad transfer id.")
    return tid


async def _authenticate(token_id: str, request: Request):
    async with SessionLocal() as session:
        return await resolve_token(token_id, request, session)


def _get_or_create(token_id: str, tid: str) -> _Transfer:
    """Sans « await » : atomique pour la boucle asyncio."""
    key = (token_id, tid)
    t = _transfers.get(key)
    if t is None:
        if sum(1 for k in _transfers if k[0] == token_id) >= settings.BULK_MAX_PER_BOX:
            raise _refuse(status.HTTP_429_TOO_MANY_REQUESTS, "Too many transfers for this box.")
        if len(_transfers) >= settings.BULK_MAX_TOTAL:
            raise _refuse(status.HTTP_503_SERVICE_UNAVAILABLE, "Server busy.")
        t = _transfers[key] = _Transfer(token_id)
    return t


def _drop(token_id: str, tid: str, t: _Transfer) -> None:
    if _transfers.get((token_id, tid)) is t:
        del _transfers[(token_id, tid)]


def _alive(t: _Transfer) -> bool:
    return not revocations.is_revoked(t.token_id)


@router.get("/{token_id}/{tid}")
async def bulk_down(token_id: str, tid: str, request: Request):
    tid = _transfer_id(tid)
    token = await _authenticate(token_id, request)
    t = _get_or_create(token.id, tid)
    if t.started:
        raise _refuse(status.HTTP_410_GONE, "Transfer already started.")
    if len(t.queues) >= settings.CHANNEL_MAX_LISTENERS:
        raise _refuse(status.HTTP_429_TOO_MANY_REQUESTS, "Too many receivers.")
    queue: asyncio.Queue = asyncio.Queue(maxsize=settings.BULK_QUEUE_CHUNKS)
    t.queues.append(queue)
    t.arrived.set()
    log_action("bulk.down.start", token=token.id)

    async def body():
        try:
            # L'expéditeur doit arriver à temps (sinon : fin du flux, vide).
            deadline = t.created + settings.BULK_WAIT * 2
            while not t.sender and time.monotonic() < deadline:
                if await request.is_disconnected():
                    return
                await asyncio.sleep(0.5)
            if not t.sender and not t.started:
                return                    # personne n'est venu : on libère tout de suite
            while True:
                try:
                    chunk = await asyncio.wait_for(queue.get(), settings.BULK_IDLE)
                except asyncio.TimeoutError:
                    return
                if chunk is _END or token.is_expired() or not _alive(t):
                    return
                yield chunk
        finally:
            if queue in t.queues:
                t.queues.remove(queue)
            if not t.sender and not t.queues:
                _drop(token.id, tid, t)
            log_action("bulk.down.stop", token=token.id)

    return StreamingResponse(body(), media_type="application/octet-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{token_id}/{tid}")
async def bulk_up(token_id: str, tid: str, request: Request):
    tid = _transfer_id(tid)
    try:
        expected = int(request.headers.get(_RECEIVERS_HEADER, "1"))
    except ValueError:
        expected = 0
    if not 1 <= expected <= settings.CHANNEL_MAX_LISTENERS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Bad receivers count.")
    token = await _authenticate(token_id, request)
    t = _get_or_create(token.id, tid)
    if t.sender:
        raise _refuse(status.HTTP_409_CONFLICT, "Transfer already has a sender.")
    t.sender = True
    log_action("bulk.up.start", token=token.id)
    reason = "done"
    try:
        deadline = time.monotonic() + settings.BULK_WAIT
        while len(t.queues) < expected and time.monotonic() < deadline:
            t.arrived.clear()
            try:
                await asyncio.wait_for(t.arrived.wait(), max(0.1, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                break
        if not t.queues:
            reason = "no-receiver"
            return Response(status_code=status.HTTP_408_REQUEST_TIMEOUT, headers={"Connection": "close"})
        t.started = True
        stream = request.stream().__aiter__()
        while True:
            try:
                # Un expéditeur muet ne garde pas sa place indéfiniment.
                chunk = await asyncio.wait_for(stream.__anext__(), settings.BULK_IDLE)
            except StopAsyncIteration:
                break
            except asyncio.TimeoutError:
                reason = "idle"
                for q in list(t.queues):
                    try:
                        q.put_nowait(_END)
                    except asyncio.QueueFull:
                        pass
                return Response(status_code=status.HTTP_408_REQUEST_TIMEOUT, headers={"Connection": "close"})
            if not chunk:
                continue
            if token.is_expired() or not _alive(t):
                reason = "revoked"
                return Response(status_code=status.HTTP_410_GONE, headers={"Connection": "close"})
            if not t.queues:
                reason = "receivers-gone"
                return Response(status_code=status.HTTP_410_GONE, headers={"Connection": "close"})
            for q in list(t.queues):
                try:
                    # Contre-pression : on attend le plus lent, mais pas indéfiniment.
                    await asyncio.wait_for(q.put(chunk), settings.BULK_IDLE)
                except asyncio.TimeoutError:
                    if q in t.queues:
                        t.queues.remove(q)
        for q in list(t.queues):
            try:
                await asyncio.wait_for(q.put(_END), settings.BULK_IDLE)
            except asyncio.TimeoutError:
                pass
    except ClientDisconnect:
        reason = "sender-gone"
        for q in list(t.queues):
            try:
                q.put_nowait(_END)
            except asyncio.QueueFull:
                pass
    finally:
        t.sender = False
        t.started = True
        _drop(token.id, tid, t)
        log_action("bulk.up.stop", token=token.id, reason=reason)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
