"""Built-in source kinds. Register more with register_source_kind(kind, factory)."""
from . import osv_mal, rss
from .base import ConfigError, SourceResult, build_source, register_source_kind

register_source_kind("rss", rss.from_config)
register_source_kind("osv_mal", osv_mal.from_config)

__all__ = ["ConfigError", "SourceResult", "build_source", "register_source_kind"]
