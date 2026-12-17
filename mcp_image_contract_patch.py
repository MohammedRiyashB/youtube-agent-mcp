"""Return real YouTube images as MCP image content blocks for ChatGPT clients.

The previous patch only exposed image URLs in JSON. This version preserves that
metadata AND emits actual ImageContent blocks, which compatible MCP clients can
render inline. Image downloads are restricted to YouTube image hosts and bounded
by byte/count limits. Image fetch failures never break the underlying API tool.
"""
from __future__ import annotations

import base64
import inspect
import json
import logging
from functools import wraps
from urllib.parse import urlparse

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, ImageContent, TextContent

_LOG = logging.getLogger("youtube_agent.image_content")

_IMAGE_CONTRACT = (
    "\n\nCHATGPT IMAGE OUTPUT: In addition to exact YouTube image URLs in the JSON "
    "metadata, this tool returns the original channel avatar or video thumbnail as "
    "an MCP image content block. Clients with MCP image rendering can display it "
    "inline. The image is not generated or substituted."
)
_ALLOWED_IMAGE_HOSTS = {"yt3.ggpht.com", "yt3.googleusercontent.com", "i.ytimg.com"}
_MAX_IMAGE_BYTES = 1_200_000
_MAX_TOTAL_IMAGE_BYTES = 3_000_000
_MAX_VIDEO_IMAGES = 6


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

    if not isinstance(value, dict):
        updates = {}
        if hasattr(value, "text") and isinstance(getattr(value, "text", None), str):
            updates["text"] = _augment(value.text)
        if hasattr(value, "structuredContent") and isinstance(getattr(value, "structuredContent", None), dict):
            updates["structuredContent"] = _augment(value.structuredContent)
        if hasattr(value, "content") and isinstance(getattr(value, "content", None), list):
            updates["content"] = [_augment(item) for item in value.content]
        if updates:
            try:
                return value.model_copy(update=updates)
            except Exception:
                for key, item in updates.items():
                    try:
                        setattr(value, key, item)
                    except Exception:
                        pass
        return value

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

    elif collection in {"videos", "items"}:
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


def _unwrap_result(result):
    if isinstance(result, CallToolResult):
        if isinstance(result.structuredContent, dict):
            return result.structuredContent
        for block in result.content or []:
            if isinstance(block, TextContent):
                try:
                    parsed = json.loads(block.text)
                    if isinstance(parsed, dict):
                        return parsed
                except (TypeError, ValueError):
                    continue
        return {"result_text": "Tool completed; structured data was not supplied."}

    if isinstance(result, dict):
        return result

    if isinstance(result, str):
        try:
            parsed = json.loads(result)
            return parsed if isinstance(parsed, dict) else {"result": parsed}
        except (TypeError, ValueError):
            return {"result_text": result}

    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        return structured

    text_value = getattr(result, "text", None)
    if isinstance(text_value, str):
        try:
            parsed = json.loads(text_value)
            if isinstance(parsed, dict):
                return parsed
        except (TypeError, ValueError):
            pass

    if hasattr(result, "model_dump"):
        try:
            dumped = result.model_dump(by_alias=True, mode="json")
            if isinstance(dumped, dict):
                return dumped
        except Exception:
            pass
    return {"result_text": str(result)}


def _image_targets(data, tool_name):
    found = []
    seen = set()

    def walk(node):
        if isinstance(node, dict):
            for key, label in (
                ("profile_image_url", "YouTube channel avatar"),
                ("thumbnail_url", "YouTube video thumbnail"),
            ):
                url = node.get(key)
                if isinstance(url, str) and url not in seen:
                    seen.add(url)
                    title = (
                        node.get("title")
                        or (node.get("snippet") or {}).get("title")
                        or "YouTube"
                    )
                    found.append((label, str(title), url))
            for value in node.values():
                walk(value)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item)

    walk(data)
    if tool_name == "get_my_youtube_channel":
        return [item for item in found if item[0] == "YouTube channel avatar"][:1]
    return [item for item in found if item[0] == "YouTube video thumbnail"][:_MAX_VIDEO_IMAGES]


def _valid_image_mime(content_type, data):
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    if mime in {"image/jpeg", "image/png", "image/webp", "image/gif"}:
        return mime
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "image/webp"
    return None


async def _download_image(client, url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_IMAGE_HOSTS:
        raise ValueError("Image URL host is not an approved YouTube image host")

    async with client.stream("GET", url, headers={"Accept": "image/avif,image/webp,image/png,image/jpeg"}) as response:
        response.raise_for_status()
        final_host = urlparse(str(response.url)).hostname
        if final_host not in _ALLOWED_IMAGE_HOSTS:
            raise ValueError("Image redirected outside approved YouTube image hosts")

        length = response.headers.get("content-length")
        if length and int(length) > _MAX_IMAGE_BYTES:
            raise ValueError("Image exceeds the per-image size limit")

        chunks = []
        total = 0
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > _MAX_IMAGE_BYTES:
                raise ValueError("Image exceeds the per-image size limit")
            chunks.append(chunk)

        data = b"".join(chunks)
        mime = _valid_image_mime(response.headers.get("content-type"), data)
        if not mime or not data:
            raise ValueError("YouTube did not return a supported image format")
        return data, mime


async def _make_mcp_result(result, tool_name):
    if isinstance(result, CallToolResult):
        source = _unwrap_result(result)
    else:
        source = _unwrap_result(result)

    data = _augment(source)
    text_block = TextContent(
        type="text",
        text=json.dumps(data, ensure_ascii=False, indent=2, default=str),
    )
    blocks = [text_block]
    total_bytes = 0

    targets = _image_targets(data, tool_name)
    if targets:
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(10.0),
                follow_redirects=True,
                max_redirects=2,
            ) as client:
                for label, title, url in targets:
                    try:
                        image_data, mime = await _download_image(client, url)
                        if total_bytes + len(image_data) > _MAX_TOTAL_IMAGE_BYTES:
                            break
                        total_bytes += len(image_data)
                        blocks.append(
                            TextContent(type="text", text=f"{label}: {title}")
                        )
                        blocks.append(
                            ImageContent(
                                type="image",
                                data=base64.b64encode(image_data).decode("ascii"),
                                mimeType=mime,
                            )
                        )
                    except Exception as exc:
                        _LOG.warning("Could not embed YouTube image for %s: %s", tool_name, exc)
        except Exception as exc:
            _LOG.warning("Image client failed for %s: %s", tool_name, exc)

    if len(blocks) == 1 and targets:
        blocks.append(
            TextContent(
                type="text",
                text="The YouTube image URL is available in the JSON, but inline image retrieval failed.",
            )
        )

    return CallToolResult(
        content=blocks,
        structuredContent=data,
        isError=False,
    )


def _wrap(fn, tool_name):
    if inspect.iscoroutinefunction(fn):
        @wraps(fn)
        async def async_wrapper(*args, **kwargs):
            return await _make_mcp_result(await fn(*args, **kwargs), tool_name)
        wrapped = async_wrapper
    else:
        @wraps(fn)
        async def async_wrapper(*args, **kwargs):
            result = fn(*args, **kwargs)
            if inspect.isawaitable(result):
                result = await result
            return await _make_mcp_result(result, tool_name)
        wrapped = async_wrapper

    # Return CallToolResult directly so FastMCP emits image content blocks
    # instead of serializing the response back into a plain JSON string.
    try:
        wrapped.__signature__ = inspect.signature(fn).replace(return_annotation=CallToolResult)
    except (TypeError, ValueError):
        pass
    annotations = dict(getattr(fn, "__annotations__", {}))
    annotations["return"] = CallToolResult
    wrapped.__annotations__ = annotations
    return wrapped


_original_tool = FastMCP.tool


def _tool_with_mcp_images(self, *args, **kwargs):
    positional_name = args[0] if args and isinstance(args[0], str) else None
    tool_name = kwargs.get("name") or positional_name
    description = kwargs.get("description")

    def decorate(fn):
        name = tool_name or getattr(fn, "__name__", "")
        if name not in {"get_my_youtube_channel", "list_my_youtube_videos"}:
            return _original_tool(self, *args, **kwargs)(fn)

        call_args = list(args)
        call_kwargs = dict(kwargs)
        original_description = description or inspect.getdoc(fn) or ""
        new_description = original_description + _IMAGE_CONTRACT
        if len(call_args) >= 3:
            call_args[2] = call_args[2] or new_description
            call_kwargs.pop("description", None)
        else:
            call_kwargs["description"] = new_description
        return _original_tool(self, *call_args, **call_kwargs)(_wrap(fn, name))

    # Support both @mcp.tool and @mcp.tool(...).
    if args and callable(args[0]) and len(args) == 1 and not kwargs:
        fn = args[0]
        name = getattr(fn, "__name__", "")
        if name in {"get_my_youtube_channel", "list_my_youtube_videos"}:
            return _original_tool(
                self,
                description=(inspect.getdoc(fn) or "") + _IMAGE_CONTRACT,
            )(_wrap(fn, name))
        return _original_tool(self, fn)
    return decorate


FastMCP.tool = _tool_with_mcp_images
