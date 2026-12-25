# SPDX-License-Identifier: Apache-2.0
"""Framing untrusted scan data for the LLM review prompt.

Every agent hands the model a block of candidate findings built from the scanned account's own
metadata: resource names, tag values, ARNs, principals. All of it is attacker-influenced, in the
sense that whoever can name or tag a resource in that account chooses part of it. Each agent's
system prompt therefore designates one region as DATA and tells the model to ignore instructions
found inside it.

That designation is only worth as much as the boundary around it, and the boundary used to be
`json.dumps` output pasted between literal `<input>` tags. `json.dumps` escapes quotes and
backslashes; it does NOT escape `<` or `>`. So a value containing `</input>` closed the block
early and placed attacker text where the system prompt says instructions live (#479).

`wrap_untrusted_input` is the one place that boundary is constructed, so the eight agents cannot
drift on it.
"""

from __future__ import annotations

import json
import re
from typing import Any

#: The tag pair the agent system prompts refer to by name.
INPUT_TAG = "input"

#: Any `<input>` or `</input>`, however spelled. Case-insensitive and whitespace-tolerant because
#: the reader is a language model, not an XML parser: `< / INPUT >` reads as a closing tag to it
#: long before a strict parser would agree, so matching only the exact literal would neutralize
#: the obvious spelling and pass the ones that still work.
_INPUT_TAG_RE = re.compile(rf"<\s*/?\s*{INPUT_TAG}\s*>", re.IGNORECASE)

#: What a neutralized tag becomes. Deliberately visible rather than silently deleted: a resource
#: genuinely named "</input>" should look odd in the model's view, not vanish, and a reviewer
#: reading a prompt dump should be able to tell that something was defanged.
TAG_PLACEHOLDER = "(redacted-tag)"


def neutralize_input_tags(text: str) -> str:
    """Strip anything that could open or close the untrusted-data block."""
    return _INPUT_TAG_RE.sub(TAG_PLACEHOLDER, text)


def wrap_untrusted_input(payload: Any) -> str:
    """Serialize `payload` and wrap it in the tag pair the system prompts designate as DATA.

    The serialized text is neutralized BEFORE wrapping, so no value inside the payload can end
    the block. Only the prompt is transformed; the payload itself, and therefore every finding
    written to S3, is untouched.

    A random per-call nonce delimiter (`<input-a3f9...>`) would also close this and would need no
    substitution at all. It is not used because the tag name appears verbatim in all eight system
    prompts, so a nonce means threading the delimiter through every one of them, and the value of
    that extra step is small once nothing in the payload can spell the tag.
    """
    return (
        f"<{INPUT_TAG}>\n{neutralize_input_tags(json.dumps(payload, default=str))}\n</{INPUT_TAG}>"
    )
