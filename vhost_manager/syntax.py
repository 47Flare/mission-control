"""Small tokenizers for the deliberately bounded configuration subsets."""

from __future__ import annotations

from dataclasses import dataclass

from .models import _Node

MAX_TOKEN_COUNT = 100_000


@dataclass(frozen=True, slots=True)
class Token:
    value: str
    line: int


def tokenize(text: str, *, newlines: bool, semicolons: bool = True,
             max_tokens: int = MAX_TOKEN_COUNT) -> tuple[Token, ...]:
    result: list[Token] = []
    word: list[str] = []
    line = 1
    word_line = 1
    quote: str | None = None
    escaped = False
    comment = False

    def flush():
        nonlocal word
        if word:
            if len(result) >= max_tokens:
                raise ValueError("syntax_token_limit_exceeded")
            result.append(Token("".join(word), word_line))
            word = []

    index = 0
    while index < len(text):
        char = text[index]
        if comment:
            if char != "\n":
                index += 1
                continue
            comment = False
        if quote:
            if escaped:
                word.append(char)
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            else:
                if char == "\n":
                    line += 1
                word.append(char)
            index += 1
            continue
        if char in "\"'":
            if not word:
                word_line = line
            quote = char
            index += 1
            continue
        if char == "#":
            flush()
            comment = True
            index += 1
            continue
        if char == "{":
            # Keep a complete interpolation token such as {http.vars.root};
            # structural Caddy/Nginx braces are separated by whitespace.
            end = text.find("}", index + 1, index + 258)
            if end > index + 1 and "\n" not in text[index:end] and not any(c.isspace() for c in text[index + 1:end]):
                if not word:
                    word_line = line
                word.extend(text[index:end + 1])
                index = end + 1
                continue
        if char == "}" and word:
            word.append(char)
            index += 1
            continue
        if char in "{}" or (semicolons and char == ";"):
            flush()
            if len(result) >= max_tokens:
                raise ValueError("syntax_token_limit_exceeded")
            result.append(Token(char, line))
            index += 1
            continue
        if char == "\n":
            flush()
            if newlines:
                if len(result) >= max_tokens:
                    raise ValueError("syntax_token_limit_exceeded")
                result.append(Token("\n", line))
            line += 1
            index += 1
            continue
        if char.isspace():
            flush()
            index += 1
            continue
        if not word:
            word_line = line
        word.append(char)
        index += 1
    flush()
    if quote or escaped:
        raise ValueError("syntax_unterminated_quote")
    return tuple(result)


def parse_nodes(tokens: tuple[Token, ...], *, newline_ends: bool) -> tuple[tuple[_Node, ...], tuple[str, ...]]:
    errors: list[str] = []
    position = 0
    max_depth = 64

    def block(nested: bool, depth: int = 0) -> tuple[_Node, ...]:
        nonlocal position
        if depth > max_depth:
            errors.append("syntax_nesting_limit_exceeded")
            brace_depth = 0
            while position < len(tokens):
                value = tokens[position].value
                position += 1
                if value == "{":
                    brace_depth += 1
                elif value == "}":
                    if brace_depth == 0:
                        break
                    brace_depth -= 1
            return ()
        nodes: list[_Node] = []
        args: list[str] = []
        line = 1
        while position < len(tokens):
            token = tokens[position]
            position += 1
            if token.value == "}":
                if args:
                    nodes.append(_Node(tuple(args), (), line))
                    args.clear()
                if not nested:
                    errors.append("syntax_unexpected_closing_brace")
                return tuple(nodes)
            if token.value == "{":
                children = block(True, depth + 1)
                nodes.append(_Node(tuple(args), children, line if args else token.line))
                args.clear()
                continue
            if token.value in {"\n", ";"}:
                if args:
                    nodes.append(_Node(tuple(args), (), line))
                    args.clear()
                continue
            if not args:
                line = token.line
            args.append(token.value)
        if args:
            nodes.append(_Node(tuple(args), (), line))
        if nested:
            errors.append("syntax_unclosed_block")
        return tuple(nodes)

    return block(False), tuple(errors)
