"""
Shell command parser.

SECURITY: This parser NEVER executes commands on the host system.
It only parses and validates command strings for simulation.
"""

import re
from dataclasses import dataclass
from typing import Any


@dataclass
class ParsedCommand:
    """Represents a parsed shell command."""

    command: str
    arguments: list[str]
    raw_input: str
    is_valid: bool
    error: str | None = None
    redirects: dict[str, str] | None = None
    pipe_to: str | None = None


class CommandParser:
    """
    Parses shell commands without executing them.

    SECURITY: This class only performs string parsing.
    It never invokes a shell or executes any code.
    """

    # Characters that could be dangerous in a real shell
    DANGEROUS_CHARS = ["`", "$(", "${", ";", "&&", "||", "|", ">", "<"]

    # Commands we explicitly support
    SUPPORTED_COMMANDS = {
        "pwd",
        "ls",
        "cd",
        "cat",
        "echo",
        "whoami",
        "id",
        "uname",
        "hostname",
        "date",
        "ps",
        "env",
        "history",
        "which",
        "find",
        "grep",
        "head",
        "tail",
        "touch",
        "mkdir",
        "rm",
        "lsattr",
        "chattr",
        "df",
        "free",
        "uptime",
        "w",
        "last",
        "exit",
        "quit",
        "help",
        "clear",
    }

    def parse(self, raw_input: str) -> ParsedCommand:
        """
        Parse a raw command string.

        SECURITY: This only performs string parsing.
        No commands are executed.
        """
        raw_input = raw_input.strip()

        if not raw_input:
            return ParsedCommand(
                command="",
                arguments=[],
                raw_input=raw_input,
                is_valid=False,
                error="Empty command",
            )

        # Check for null bytes
        if "\x00" in raw_input:
            return ParsedCommand(
                command="",
                arguments=[],
                raw_input=raw_input,
                is_valid=False,
                error="Null byte in command",
            )

        # Limit command length
        if len(raw_input) > 4096:
            return ParsedCommand(
                command="",
                arguments=[],
                raw_input=raw_input[:100] + "...",
                is_valid=False,
                error="Command too long",
            )

        # Parse the command
        parts = self._tokenize(raw_input)

        if not parts:
            return ParsedCommand(
                command="",
                arguments=[],
                raw_input=raw_input,
                is_valid=False,
                error="Empty command after parsing",
            )

        command = parts[0].lower()
        arguments = parts[1:] if len(parts) > 1 else []

        # Check for shell metacharacters and handle them safely
        has_pipe = "|" in raw_input
        has_redirect = ">" in raw_input or "<" in raw_input

        # For safety, we'll note these but still parse the primary command
        pipe_to = None
        redirects = None

        if has_pipe:
            # Split on pipe and take first command only
            pipe_parts = raw_input.split("|", 1)
            if len(pipe_parts) > 1:
                pipe_to = pipe_parts[1].strip()
            parts = self._tokenize(pipe_parts[0])
            if parts:
                command = parts[0].lower()
                arguments = parts[1:] if len(parts) > 1 else []

        if has_redirect:
            redirects = self._parse_redirects(raw_input)

        return ParsedCommand(
            command=command,
            arguments=arguments,
            raw_input=raw_input,
            is_valid=True,
            redirects=redirects,
            pipe_to=pipe_to,
        )

    def _tokenize(self, input_str: str) -> list[str]:
        """
        Tokenize a command string.

        Handles quoted strings and escape sequences.
        """
        tokens: list[str] = []
        current = ""
        in_single_quote = False
        in_double_quote = False
        i = 0

        while i < len(input_str):
            char = input_str[i]

            # Handle escape sequences
            if char == "\\" and i + 1 < len(input_str):
                next_char = input_str[i + 1]
                if in_double_quote:
                    if next_char in ('"', "\\", "$", "`", "\n"):
                        current += next_char
                        i += 2
                        continue
                else:
                    current += next_char
                    i += 2
                    continue

            # Handle quotes
            if char == "'" and not in_double_quote:
                in_single_quote = not in_single_quote
                i += 1
                continue

            if char == '"' and not in_single_quote:
                in_double_quote = not in_double_quote
                i += 1
                continue

            # Handle whitespace (token separator)
            if char.isspace() and not in_single_quote and not in_double_quote:
                if current:
                    tokens.append(current)
                    current = ""
                i += 1
                continue

            current += char
            i += 1

        if current:
            tokens.append(current)

        return tokens

    def _parse_redirects(self, input_str: str) -> dict[str, str]:
        """Parse output redirections."""
        redirects: dict[str, str] = {}

        # Simple regex for redirect patterns
        patterns = [
            (r">>(\S+)", "append"),
            (r">(\S+)", "write"),
            (r"<(\S+)", "read"),
        ]

        for pattern, redirect_type in patterns:
            match = re.search(pattern, input_str)
            if match:
                redirects[redirect_type] = match.group(1)

        return redirects

    def is_dangerous(self, raw_input: str) -> tuple[bool, str]:
        """
        Check if input contains potentially dangerous shell metacharacters.

        Returns (is_dangerous, reason).
        """
        dangerous_found = []

        for char in self.DANGEROUS_CHARS:
            if char in raw_input:
                dangerous_found.append(char)

        if dangerous_found:
            return True, f"Contains shell metacharacters: {', '.join(dangerous_found)}"

        return False, ""

    def is_supported(self, command: str) -> bool:
        """Check if a command is supported."""
        return command.lower() in self.SUPPORTED_COMMANDS

    def get_supported_commands(self) -> set[str]:
        """Get list of supported commands."""
        return self.SUPPORTED_COMMANDS.copy()
