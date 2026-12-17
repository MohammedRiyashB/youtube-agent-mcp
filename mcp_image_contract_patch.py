"""Expose exact YouTube channel-avatar and uploaded-video thumbnail URLs.

This compatibility layer wraps only the channel-image and uploaded-video tools. It never
changes IDs, titles, descriptions, statistics, or original YouTube thumbnail
variants; it merely adds explicit aliases for reliable client rendering.
"""
from __future__ import annotations

import inspect
import json
from functools import wraps

_IMAGE_CONTRACT = (
    "\n\nIMAGE ACCURACY: This tool returns the exact image URL(s) supplied by the "
    "authenticated YouTube API. Use profile_image_url for the channel avatar "
    "and thumbnail_url for the exact uploaded video's thumbnail. Do not use "
    "image search, generated artwork, a channel-topic picture, or a placeholder "
    "instead. All original thumbnail sizes remain available in *_image_urls or "
    "thumbnail_urls."
)


def _urls(thumbnails):
    if not isinstance(thumbnails, dict):
        return {}
    return {
        size: item["url"]
        for size, item in thumbnails.items()
        if isinstance(item, dict) and isinstance(item.get("url"), str)
    }


def _best(urls):
    for size in ("maxres", "high", "standard", "medium", "default"):
        if urls.get(size):
            return urls[size]
    return None


def _copy_model(value, updates):
    try:
        return value.model_copy(update=updates)
    except Exception:
        for key, item in updates.items():
            try:
                setattr(value, key, item)
            except Exception:
                pass
        return value


def _augment(value, collection=""):
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return value
        return json.dumps(_augment(parsed), ensure_ascii=False)

    if isinstance(value, list):
        return [_augment(item, collection) for item in value]
    if isinstance(value, tuple):
        return tuple(_augment(item, collection) for item in value)

    # MCP may return TextContent objects or a CallToolResult containing text
    # and structuredContent instead of a plain JSON string/dict.
    if not isinstance(value, dict):
        updates = {}
        if hasattr(value, "text") and isinstance(getattr(value, "text", None), str):
            updates["text"] = _augment(value.text)
        if hasattr(value, "structuredContent") and isinstance(getattr(value, "structuredContent", None), dict):
            updates["structuredContent"] = _augment(value.structuredContent)
        if hasattr(value, "content") and isinstance(getattr(value, "content", None), list):
            updates["content"] = [_augment(item) for item in value.content]
        return _copy_model(value, updates) if updates else value

    result = dict(value)
    if collection == "channels":
        snippet = result.get("snippet")
        thumbnails = snippet.get("thumbnails") if isinstance(snippet, dict) else None
        sizes = _urls(thumbnails)
        selected = _best(sizes)
        if sizes:
            result["profile_image_urls"] = sizes
        if selected:
            result["profile_image_url"] = selected

    elif collection == "videos":
        snippet = result.get("snippet")
        thumbnails = snippet.get("thumbnails") if isinstance(snippet, dict) else None
        sizes = _urls(thumbnails)
        selected = _best(sizes)
        if sizes:
            result["thumbnail_urls"] = sizes
        if selected:
            result["thumbnail_url"] = selected

    for key, child in tuple(result.items()):
        if isinstance(child, (dict, list, tuple, str)) or hasattr(child, "text"):
            result[key] = _augment(child, key)
    return result


def _enhance_result(result):
    return _augment(result)


def _wrap(fn):
    if inspect.iscoroutinefunction(fn):
        @wraps(fn)
        async def async_wrapper(*args, **kwargs):
            return _enhance_result(await fn(*args, **kwargs))
        return async_wrapper

    @wraps(fn)
    def sync_wrapper(*args, **kwargs):
        result = fn(*args, **kwargs)
        if inspect.isawaitable(result):
            async def finish():
                return _enhance_result(await result)
            return finish()
        return _enhance_result(result)
    return sync_wrapper


try:
    from mcp.server.fastmcp import FastMCP

    _original_tool = FastMCP.tool

    def _tool_with_exact_images(self, *args, **kwargs):
        positional_name = args[0] if args and isinstance(args[0], str) else None
        tool_name = kwargs.get("name") or positional_name
        description = kwargs.get("description")

        def decorate(fn):
            name = tool_name or getattr(fn, "__name__", "")
            if name not in {
                "get_my_youtube_channel",
                "list_my_youtube_videos",
            }:
                return _original_tool(self, *args, **kwargs)(fn)

            call_args = list(args)
            call_kwargs = dict(kwargs)
            original_description = description or inspect.getdoc(fn) or ""
            if len(call_args) >= 3:
                call_args[2] = (call_args[2] or original_description) + _IMAGE_CONTRACT
                call_kwargs.pop("description", None)
            else:
                call_kwargs["description"] = original_description + _IMAGE_CONTRACT
            return _original_tool(self, *call_args, **call_kwargs)(_wrap(fn))

        # Support both @mcp.tool and @mcp.tool(...).
        if args and callable(args[0]) and len(args) == 1 and not kwargs:
            fn = args[0]
            if getattr(fn, "__name__", "") in {
                "get_my_youtube_channel",
                "list_my_youtube_videos",
            }:
                return _original_tool(self, description=(inspect.getdoc(fn) or "") + _IMAGE_CONTRACT)(_wrap(fn))
            return _original_tool(self, fn)
        return decorate

    FastMCP.tool = _tool_with_exact_images
except (ImportError, AttributeError):
    # The MCP server remains usable if a future SDK moves FastMCP.
    pass
