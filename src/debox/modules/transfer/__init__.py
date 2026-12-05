"""Transports: where files come from (``transfer.*``). See ``adapter.py``."""

from .adapter import FETCH, LIST, PROBE, RemoteEntry, TransportAdapter, TransportRegistry

__all__ = ["FETCH", "LIST", "PROBE", "RemoteEntry", "TransportAdapter", "TransportRegistry"]
