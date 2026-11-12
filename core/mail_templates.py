"""Versioned plain-text email templates with safely escaped HTML output.

The registry is host-composed. This module does not load files, execute
expressions, access a database, or send messages.
"""
from __future__ import annotations

from dataclasses import dataclass
from html import escape
import re
from string import Formatter
from types import MappingProxyType
from typing import Mapping

_TEMPLATE_ID = re.compile(r"[a-z][a-z0-9_-]{0,62}(?:\.[a-z][a-z0-9_-]{0,62}){1,5}\Z")
_VARIABLE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_LOCALES = frozenset({"pt", "en"})


class MailTemplateError(ValueError):
    """A template definition or render request violates the Core contract."""


@dataclass(frozen=True)
class MailTemplateLocale:
    subject: str
    text: str


@dataclass(frozen=True)
class MailTemplate:
    template_id: str
    version: int
    variables: tuple[str, ...]
    locales: Mapping[str, MailTemplateLocale]

    def __post_init__(self):
        if not isinstance(self.template_id, str) or not _TEMPLATE_ID.fullmatch(self.template_id):
            raise MailTemplateError("invalid template ID")
        if type(self.version) is not int or self.version < 1:
            raise MailTemplateError("invalid template version")
        if (not isinstance(self.variables, tuple)
                or len(set(self.variables)) != len(self.variables)
                or any(not isinstance(name, str) or not _VARIABLE.fullmatch(name)
                       for name in self.variables)):
            raise MailTemplateError("invalid template variables")
        if not isinstance(self.locales, Mapping) or not self.locales:
            raise MailTemplateError("template locales are required")
        if set(self.locales) - _LOCALES:
            raise MailTemplateError("unsupported template locale")
        for content in self.locales.values():
            if not isinstance(content, MailTemplateLocale):
                raise MailTemplateError("invalid localized template")
            self._validate_text(content.subject, "subject", 240)
            self._validate_text(content.text, "body", 20000)
            self._validate_fields(content.subject)
            self._validate_fields(content.text)
        object.__setattr__(self, "locales", MappingProxyType(dict(self.locales)))

    @staticmethod
    def _validate_text(value, label, maximum):
        if (not isinstance(value, str) or not value or len(value) > maximum
                or "\r" in value or "\x00" in value):
            raise MailTemplateError(f"invalid template {label}")

    def _validate_fields(self, source):
        try:
            fields = set()
            for _, field, format_spec, conversion in Formatter().parse(source):
                if field is None:
                    continue
                if not _VARIABLE.fullmatch(field) or format_spec or conversion:
                    raise MailTemplateError("template expressions are not allowed")
                fields.add(field)
        except ValueError as exc:
            raise MailTemplateError("invalid template syntax") from exc
        if fields - set(self.variables):
            raise MailTemplateError("template uses undeclared variables")


@dataclass(frozen=True)
class RenderedMailTemplate:
    template_id: str
    version: int
    locale: str
    subject: str
    text: str
    html: str


class CoreMailTemplateRegistry:
    """Host-owned registry; template versions are immutable once registered."""

    def __init__(self, templates=()):
        self._templates = {}
        for template in templates:
            self.register(template)

    def register(self, template: MailTemplate) -> None:
        if not isinstance(template, MailTemplate):
            raise TypeError("a validated Core Mail template is required")
        key = (template.template_id, template.version)
        if key in self._templates:
            raise MailTemplateError("template version already registered")
        self._templates[key] = template

    def render(self, template_id: str, *, version: int, locale: str,
               variables: Mapping[str, str]) -> RenderedMailTemplate:
        template = self._templates.get((template_id, version))
        if template is None:
            raise MailTemplateError("template version is unavailable")
        if locale not in template.locales:
            raise MailTemplateError("template locale is unavailable")
        if not isinstance(variables, Mapping) or set(variables) != set(template.variables):
            raise MailTemplateError("template variables do not match declaration")
        for value in variables.values():
            if (not isinstance(value, str) or len(value) > 8192
                    or any(ord(char) < 32 and char not in "\n\t" for char in value)):
                raise MailTemplateError("invalid template variable")
        localized = template.locales[locale]
        subject = localized.subject.format_map(variables)
        text = localized.text.format_map(variables)
        if (not subject or len(subject) > 240 or "\r" in subject or "\n" in subject
                or any(ord(char) < 32 for char in subject)):
            raise MailTemplateError("rendered subject is invalid")
        html = "<!doctype html><html><body><p>" + escape(text).replace("\n", "<br>\n") + "</p></body></html>"
        return RenderedMailTemplate(template_id, version, locale, subject, text, html)


def core_mail_templates() -> CoreMailTemplateRegistry:
    """Return the built-in versioned Core templates supported today."""
    invitation = MailTemplate(
        template_id="core.account_invitation", version=1,
        variables=("display_name", "activation_url"),
        locales={
            "pt": MailTemplateLocale(
                subject="Convite da 47Flare para o Mission Control",
                text=("Olá {display_name},\n\n"
                      "Recebeste um convite da 47Flare para ativar o Mission Control.\n"
                      "Define a tua password nesta ligação, válida durante 48 horas:\n"
                      "{activation_url}\n\n"
                      "Se não esperavas este convite, ignora esta mensagem.\n")),
            "en": MailTemplateLocale(
                subject="47Flare invitation to Mission Control",
                text=("Hello {display_name},\n\n"
                      "You have received an invitation from 47Flare to activate Mission Control.\n"
                      "Set your password using this link, valid for 48 hours:\n"
                      "{activation_url}\n\n"
                      "If you were not expecting this invitation, ignore this message.\n")),
        })
    return CoreMailTemplateRegistry((invitation,))
