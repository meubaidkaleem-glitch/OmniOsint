"""Public profiles: whether an account with a given username exists on a platform.

Each platform is asked through its own official, documented public API; no
page is scraped and nothing is sent but the username. An account found is a
candidate association: the same name on two platforms does not show that one
person holds both. An account not found is recorded too, as of when it was
checked.

Profile details are what the account holder published. Where a platform
exposes the holder's wish not to be indexed (Mastodon's ``noindex`` and
``discoverable``), only the account's existence and address are kept.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from html import unescape
from typing import Any, ClassVar

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.net.http import HttpResponse
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    HealthResult,
    Indicator,
    IntelligenceProvider,
    Observation,
    ProviderMetadata,
    RateLimit,
    RawResult,
    RelatedEntity,
)
from omniosint.providers.common import check_status, compact, http_of, json_of, page_of
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse

CANDIDATE_NOTE = (
    "An account with this name exists on {platform}. A matching username is a candidate "
    "association: it does not show that the same person holds accounts with this name "
    "elsewhere."
)
MAX_TEXT = 500
_TAGS = re.compile(r"<[^>]+>")


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    text = unescape(_TAGS.sub(" ", value))
    text = " ".join(text.split())
    return text[:limit] or None


def _epoch(value: Any) -> str | None:
    if isinstance(value, int | float) and value > 0:
        return datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")
    return None


def _url(value: Any) -> str | None:
    return value if isinstance(value, str) and value.startswith(("https://", "http://")) else None


class PlatformProfileProvider(IntelligenceProvider):
    """One platform's public account lookup. Subclasses describe the platform."""

    platform: ClassVar[str]
    pattern: ClassVar[re.Pattern[str]]
    rule: ClassVar[str]
    case_sensitive: ClassVar[bool] = False
    not_found_statuses: ClassVar[Sequence[int]] = (404,)
    token_name: ClassVar[str | None] = None

    # ------------------------------------------------------------- subclass hooks
    def request(self, username: str) -> tuple[str, dict[str, str]]:
        """The URL and query parameters of the lookup."""
        raise NotImplementedError

    def account(self, document: Any) -> dict[str, Any] | None:
        """The account in a successful answer, or ``None`` when there is none."""
        raise NotImplementedError

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        """The attributes kept: what the holder published, and where."""
        raise NotImplementedError

    def links(self, account: dict[str, Any]) -> list[RelatedEntity]:
        return []

    def headers(self, context: CollectionContext) -> dict[str, str]:
        return {}

    def profile_url(self, username: str) -> str | None:
        return None

    # ------------------------------------------------------------- the contract
    def _username(self, indicator: Indicator) -> str:
        name = str(indicator.details.get("name") or indicator.value).lstrip("@")
        return name if self.case_sensitive else name.lower()

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if not self.pattern.fullmatch(self._username(indicator)):
            return f"Not a possible {self.platform} username: {self.rule}"
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        url, params = self.request(self._username(indicator))
        response = await http_of(context).get(url, params=params, headers=self.headers(context))
        self._check(response, context)
        return RawResult(pages=(page_of(response),))

    def _check(self, response: HttpResponse, context: CollectionContext) -> None:
        check_status(
            response,
            name=self.platform,
            allow=self.not_found_statuses,
            authenticated=bool(self.token_name and context.credentials.get(self.token_name)),
        )

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        username = self._username(indicator)
        account = None
        if page.status_code not in self.not_found_statuses:
            account = self.account(json_of(page, name=self.platform))
        if account is None:
            return [
                Observation(
                    kind="profile.absent",
                    entity_type=EntityType.USERNAME,
                    entity_value=indicator.value,
                    attributes=compact(
                        {
                            "platform": self.platform,
                            "username": username,
                            "checked_url": page.source_url,
                            "note": (
                                f"No {self.platform} account with this name was found when "
                                "checked. Accounts can be created, renamed or deleted later."
                            ),
                        }
                    ),
                    source_url=page.source_url,
                    raw_pointer="/pages/0",
                )
            ]
        details = self.profile(account)
        profile_url = details.get("profile_url") or self.profile_url(username)
        related: list[RelatedEntity] = []
        if profile_url:
            related.append(
                RelatedEntity(type=EntityType.URL, value=profile_url, relation="candidate_account")
            )
        related += [link for link in self.links(account) if link not in related]
        return [
            Observation(
                kind="profile.account",
                entity_type=EntityType.USERNAME,
                entity_value=indicator.value,
                attributes=compact(
                    {
                        "platform": self.platform,
                        **details,
                        "profile_url": profile_url,
                        "note": CANDIDATE_NOTE.format(platform=self.platform),
                    }
                ),
                related=tuple(related),
                source_url=page.source_url,
                provider_object_id=str(details.get("platform_id") or "")[:256] or None,
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            url, params = self.request(self.health_username)
            response = await http_of(context).get(url, params=params, headers=self.headers(context))
            self._check(response, context)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{self.platform} answered a lookup.")

    health_username: ClassVar[str] = "example"


def _capability(provider_id: str, platform: str) -> Capability:
    return Capability(
        id=f"{provider_id}.profile",
        name=f"{platform} account",
        description=(
            f"Whether a {platform} account with this username exists, and what its holder "
            "published on it, through the official public API."
        ),
        accepts=frozenset({IndicatorType.USERNAME}),
        cache_ttl_seconds=24 * 3600,
        timeout_seconds=20.0,
        max_pages=1,
    )


def _metadata(
    provider_id: str,
    platform: str,
    rate: RateLimit,
    homepage: str,
    terms: str,
    *,
    category: str = "social",
    optional: tuple[str, ...] = (),
) -> ProviderMetadata:
    return ProviderMetadata(
        id=provider_id,
        name=platform,
        category=category,
        version="1.0",
        description=f"Public account lookups on {platform} through its official API.",
        capabilities=(_capability(provider_id, platform),),
        rate_limit=rate,
        homepage_url=homepage,
        terms_note=terms,
        optional_credential_names=optional,
        source_kind="api",
        verified_live=True,
    )


# ---------------------------------------------------------------- GitHub
class GitHubProfiles(PlatformProfileProvider):
    platform = "GitHub"
    pattern = re.compile(r"^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$")
    rule = "1 to 39 letters, digits or single hyphens, not starting or ending with a hyphen."
    token_name = "github.token"  # noqa: S105 - the name of a stored credential
    health_username = "github"
    metadata = ProviderMetadata(
        id="github",
        name="GitHub",
        category="code",
        version="1.0",
        description="Public account lookups on GitHub through the official REST API.",
        capabilities=(_capability("github", "GitHub"),),
        # 60 unauthenticated requests an hour; a token raises it to 5,000.
        rate_limit=RateLimit(requests=60, per_seconds=3600.0, burst=10),
        homepage_url="https://docs.github.com/en/rest/users/users",
        terms_note="Unauthenticated use is limited to 60 requests an hour; a token raises it.",
        optional_credential_names=("github.token",),
        source_kind="api",
        verified_live=True,
    )

    def request(self, username: str) -> tuple[str, dict[str, str]]:
        return f"https://api.github.com/users/{username}", {}

    def headers(self, context: CollectionContext) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token := context.credentials.get("github.token"):
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def account(self, document: Any) -> dict[str, Any] | None:
        if not isinstance(document, dict) or "login" not in document:
            raise ProviderMalformedResponse("GitHub's answer has no login.")
        return document

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        return {
            "platform_id": account.get("id"),
            "username": account.get("login"),
            "account_type": account.get("type"),
            "display_name": _text(account.get("name"), 200),
            "bio": _text(account.get("bio")),
            "company": _text(account.get("company"), 200),
            "location": _text(account.get("location"), 200),
            "website": _url(account.get("blog")),
            "created_at": account.get("created_at"),
            "public_repositories": account.get("public_repos"),
            "followers": account.get("followers"),
            "profile_url": _url(account.get("html_url")),
        }

    def links(self, account: dict[str, Any]) -> list[RelatedEntity]:
        website = _url(account.get("blog"))
        return (
            [RelatedEntity(type=EntityType.URL, value=website, relation="linked_from_profile")]
            if website
            else []
        )


# ---------------------------------------------------------------- GitLab
class GitLabProfiles(PlatformProfileProvider):
    platform = "GitLab"
    pattern = re.compile(r"^[a-z0-9_][a-z0-9_.-]{0,254}$")
    rule = "letters, digits, underscores, dots and hyphens."
    token_name = "gitlab.token"  # noqa: S105 - the name of a stored credential
    health_username = "gitlab"
    metadata = _metadata(
        "gitlab",
        "GitLab",
        RateLimit(requests=5, per_seconds=1.0, burst=10),
        "https://docs.gitlab.com/api/users/",
        "Public user search of gitlab.com; works without a token.",
        category="code",
        optional=("gitlab.token",),
    )

    def request(self, username: str) -> tuple[str, dict[str, str]]:
        return "https://gitlab.com/api/v4/users", {"username": username}

    def headers(self, context: CollectionContext) -> dict[str, str]:
        token = context.credentials.get("gitlab.token")
        return {"PRIVATE-TOKEN": token} if token else {}

    def account(self, document: Any) -> dict[str, Any] | None:
        if not isinstance(document, list):
            raise ProviderMalformedResponse("GitLab's answer is not a list.")
        return document[0] if document and isinstance(document[0], dict) else None

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        return {
            "platform_id": account.get("id"),
            "username": account.get("username"),
            "display_name": _text(account.get("name"), 200),
            "state": account.get("state"),
            "profile_url": _url(account.get("web_url")),
        }


# ---------------------------------------------------------------- Codeberg
class CodebergProfiles(PlatformProfileProvider):
    platform = "Codeberg"
    pattern = re.compile(r"^[a-z0-9_][a-z0-9_.-]{0,39}$")
    rule = "up to 40 letters, digits, underscores, dots and hyphens."
    health_username = "forgejo"
    metadata = _metadata(
        "codeberg",
        "Codeberg",
        RateLimit(requests=2, per_seconds=1.0, burst=4),
        "https://codeberg.org/api/swagger",
        "Public Forgejo API of codeberg.org, run by a non-profit; asked gently.",
        category="code",
    )

    def request(self, username: str) -> tuple[str, dict[str, str]]:
        return f"https://codeberg.org/api/v1/users/{username}", {}

    def account(self, document: Any) -> dict[str, Any] | None:
        if not isinstance(document, dict) or "login" not in document:
            raise ProviderMalformedResponse("Codeberg's answer has no login.")
        return document

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        return {
            "platform_id": account.get("id"),
            "username": account.get("login"),
            "display_name": _text(account.get("full_name"), 200),
            "bio": _text(account.get("description")),
            "location": _text(account.get("location"), 200),
            "website": _url(account.get("website")),
            "created_at": account.get("created"),
            "followers": account.get("followers_count"),
            "profile_url": _url(account.get("html_url")),
        }

    def links(self, account: dict[str, Any]) -> list[RelatedEntity]:
        website = _url(account.get("website"))
        return (
            [RelatedEntity(type=EntityType.URL, value=website, relation="linked_from_profile")]
            if website
            else []
        )


# ---------------------------------------------------------------- Hacker News
class HackerNewsProfiles(PlatformProfileProvider):
    platform = "Hacker News"
    pattern = re.compile(r"^[A-Za-z0-9_-]{2,15}$")
    rule = "2 to 15 letters, digits, underscores or hyphens."
    case_sensitive = True
    health_username = "pg"
    metadata = _metadata(
        "hackernews",
        "Hacker News",
        RateLimit(requests=5, per_seconds=1.0, burst=10),
        "https://github.com/HackerNews/API",
        "Official read-only Firebase API of Hacker News. Usernames are case-sensitive.",
        category="username",
    )

    def request(self, username: str) -> tuple[str, dict[str, str]]:
        return f"https://hacker-news.firebaseio.com/v0/user/{username}.json", {}

    def account(self, document: Any) -> dict[str, Any] | None:
        if document is None:
            return None
        if not isinstance(document, dict) or "id" not in document:
            raise ProviderMalformedResponse("The Hacker News answer has no id.")
        return document

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        submitted = account.get("submitted")
        return {
            "username": account.get("id"),
            "bio": _text(account.get("about")),
            "created_at": _epoch(account.get("created")),
            "karma": account.get("karma"),
            "submissions": len(submitted) if isinstance(submitted, list) else None,
            "profile_url": f"https://news.ycombinator.com/user?id={account.get('id')}",
        }


# ---------------------------------------------------------------- Keybase
class KeybaseProfiles(PlatformProfileProvider):
    platform = "Keybase"
    pattern = re.compile(r"^[a-z0-9_]{2,16}$")
    rule = "2 to 16 lower-case letters, digits or underscores."
    health_username = "chris"
    metadata = _metadata(
        "keybase",
        "Keybase",
        RateLimit(requests=2, per_seconds=1.0, burst=4),
        "https://keybase.io/docs/api/1.0/call/user/lookup",
        "Public lookup API of Keybase.",
        category="username",
    )

    def request(self, username: str) -> tuple[str, dict[str, str]]:
        return (
            "https://keybase.io/_/api/1.0/user/lookup.json",
            {"usernames": username, "fields": "basics,profile,proofs_summary"},
        )

    def account(self, document: Any) -> dict[str, Any] | None:
        if not isinstance(document, dict) or not isinstance(document.get("them"), list):
            raise ProviderMalformedResponse("Keybase's answer has no results.")
        status = document.get("status") or {}
        if status.get("code") not in (0, None):
            raise ProviderMalformedResponse(f"Keybase answered with status {status.get('name')}.")
        first = document["them"][0] if document["them"] else None
        return first if isinstance(first, dict) else None

    @staticmethod
    def _proofs(account: dict[str, Any]) -> list[dict[str, Any]]:
        summary = account.get("proofs_summary") or {}
        return [
            proof
            for proof in summary.get("all") or []
            if isinstance(proof, dict) and proof.get("state") == 1
        ]

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        basics = account.get("basics") or {}
        profile = account.get("profile") or {}
        username = basics.get("username_cased") or basics.get("username")
        return {
            "platform_id": account.get("id"),
            "username": username,
            "display_name": _text(profile.get("full_name"), 200),
            "bio": _text(profile.get("bio")),
            "location": _text(profile.get("location"), 200),
            "created_at": _epoch(basics.get("ctime")),
            "signed_proofs": [
                compact(
                    {
                        "service": proof.get("proof_type"),
                        "name": proof.get("nametag"),
                        "account_url": _url(proof.get("service_url")),
                        "proof_url": _url(proof.get("proof_url")),
                    }
                )
                for proof in self._proofs(account)
            ],
            "signed_proofs_note": (
                "Accounts the Keybase user signed as their own: claims by the account holder, "
                "checked by Keybase when made, not by OmniOSINT."
            ),
            "profile_url": f"https://keybase.io/{username}" if username else None,
        }

    def links(self, account: dict[str, Any]) -> list[RelatedEntity]:
        return [
            RelatedEntity(type=EntityType.URL, value=url, relation="keybase_signed_proof")
            for proof in self._proofs(account)
            if (url := _url(proof.get("service_url")))
        ]


# ---------------------------------------------------------------- Bluesky
class BlueskyProfiles(PlatformProfileProvider):
    platform = "Bluesky"
    pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    rule = "a handle label: letters, digits and inner hyphens, up to 63 characters."
    not_found_statuses = (400,)
    health_username = "atproto"
    metadata = _metadata(
        "bluesky",
        "Bluesky",
        RateLimit(requests=5, per_seconds=1.0, burst=10),
        "https://docs.bsky.app/docs/api/app-bsky-actor-get-profile",
        "Public AppView API; checks the handle <username>.bsky.social only. Handles on "
        "custom domains are not found this way.",
        category="username",
    )

    def request(self, username: str) -> tuple[str, dict[str, str]]:
        return (
            "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile",
            {"actor": f"{username}.bsky.social"},
        )

    def account(self, document: Any) -> dict[str, Any] | None:
        if not isinstance(document, dict) or "did" not in document:
            raise ProviderMalformedResponse("Bluesky's answer has no DID.")
        return document

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        if page.status_code == 400:
            # 400 is also the answer to a malformed request: only "not found" means absent.
            document = json_of(page, name=self.platform)
            message = str(document.get("message", "")) if isinstance(document, dict) else ""
            if "not found" not in message.lower():
                raise ProviderMalformedResponse(f"Bluesky refused the lookup: {message[:200]}")
        return super().normalize(indicator, capability, raw)

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        handle = account.get("handle")
        return {
            "platform_id": account.get("did"),
            "username": handle,
            "display_name": _text(account.get("displayName"), 200),
            "bio": _text(account.get("description")),
            "created_at": account.get("createdAt"),
            "followers": account.get("followersCount"),
            "posts": account.get("postsCount"),
            "profile_url": f"https://bsky.app/profile/{handle}" if handle else None,
        }


# ---------------------------------------------------------------- Mastodon
class MastodonSocialProfiles(PlatformProfileProvider):
    platform = "mastodon.social"
    pattern = re.compile(r"^[a-z0-9_]{1,30}$")
    rule = "up to 30 letters, digits or underscores."
    health_username = "gargron"
    metadata = _metadata(
        "mastodon_social",
        "mastodon.social",
        RateLimit(requests=2, per_seconds=1.0, burst=4),
        "https://docs.joinmastodon.org/methods/accounts/#lookup",
        "Official API of the mastodon.social server only; Mastodon is federated and other "
        "servers are not checked. Accounts that ask not to be indexed are recorded without "
        "their profile details.",
        category="username",
    )

    # What is kept of the answer when the holder opted out of being indexed.
    WITHHELD_KEEPS: ClassVar[tuple[str, ...]] = (
        "id",
        "username",
        "acct",
        "url",
        "noindex",
        "discoverable",
    )

    def request(self, username: str) -> tuple[str, dict[str, str]]:
        return "https://mastodon.social/api/v1/accounts/lookup", {"acct": username}

    @staticmethod
    def opted_out(account: dict[str, Any]) -> bool:
        return bool(account.get("noindex")) or account.get("discoverable") is False

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        result = await super().collect(indicator, context)
        page = result.pages[0]
        if page.status_code in self.not_found_statuses:
            return result
        try:
            document = json.loads(page.content)
        except ValueError:
            return result  # normalize reports it as malformed
        if not isinstance(document, dict) or not self.opted_out(document):
            return result
        # The holder asked not to be indexed: their profile is not stored, not
        # even in the raw answer. What is kept says what was left out.
        kept = {key: document[key] for key in self.WITHHELD_KEEPS if key in document}
        kept["omniosint_withheld"] = (
            "The rest of the answer (profile details) was not stored because the account "
            "holder asked not to be indexed or discovered."
        )
        content = json.dumps(kept, ensure_ascii=False).encode()
        return replace(result, pages=(replace(page, content=content),))

    def account(self, document: Any) -> dict[str, Any] | None:
        if not isinstance(document, dict) or "id" not in document:
            raise ProviderMalformedResponse("The Mastodon answer has no id.")
        return document

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        base = {
            "platform_id": account.get("id"),
            "username": account.get("acct") or account.get("username"),
            "profile_url": _url(account.get("url")),
        }
        if self.opted_out(account):
            return {
                **base,
                "details_withheld": (
                    "The account holder asked not to be indexed or discovered, so only the "
                    "account's existence and address are recorded."
                ),
            }
        return {
            **base,
            "display_name": _text(account.get("display_name"), 200),
            "bio": _text(account.get("note")),
            "created_at": account.get("created_at"),
            "followers": account.get("followers_count"),
            "posts": account.get("statuses_count"),
            "bot": account.get("bot"),
        }


# ---------------------------------------------------------------- DEV
class DevProfiles(PlatformProfileProvider):
    """DEV (dev.to), the Forem community for developers: ``GET /api/users/by_username
    ?url=`` answers the public profile, 404 when there is none. Links to other
    accounts are the holder's own claims, not verified by DEV."""

    platform = "DEV"
    pattern = re.compile(r"^[a-z0-9_]{1,30}$")
    rule = "up to 30 letters, digits or underscores."
    health_username = "thepracticaldev"
    metadata = _metadata(
        "dev_to",
        "DEV",
        RateLimit(requests=2, per_seconds=1.0, burst=4),
        "https://developers.forem.com/api/v1",
        "Public Forem API of dev.to; no key is needed to read public profiles. Links to "
        "other accounts are what the holder entered, not verified.",
        category="username",
    )

    def request(self, username: str) -> tuple[str, dict[str, str]]:
        return "https://dev.to/api/users/by_username", {"url": username}

    def account(self, document: Any) -> dict[str, Any] | None:
        if not isinstance(document, dict) or "username" not in document:
            raise ProviderMalformedResponse("DEV's answer has no username.")
        return document

    def profile(self, account: dict[str, Any]) -> dict[str, Any]:
        return {
            "platform_id": account.get("id"),
            "username": account.get("username"),
            "display_name": _text(account.get("name"), 200),
            "bio": _text(account.get("summary")),
            "location": _text(account.get("location"), 200),
            "website": _url(account.get("website_url")),
            "created_at": _text(account.get("joined_at"), 60),
            "claimed_github": _text(account.get("github_username"), 60),
            "claimed_twitter": _text(account.get("twitter_username"), 60),
            "profile_url": f"https://dev.to/{account.get('username')}",
        }

    def links(self, account: dict[str, Any]) -> list[RelatedEntity]:
        links: list[RelatedEntity] = []
        website = _url(account.get("website_url"))
        if website:
            links.append(
                RelatedEntity(type=EntityType.URL, value=website, relation="linked_from_profile")
            )
        github = _text(account.get("github_username"), 60)
        if github and re.fullmatch(r"[A-Za-z0-9-]{1,39}", github):
            links.append(
                RelatedEntity(
                    type=EntityType.URL,
                    value=f"https://github.com/{github}",
                    relation="linked_from_profile",
                )
            )
        return links


PROFILE_PROVIDERS: tuple[type[PlatformProfileProvider], ...] = (
    GitHubProfiles,
    GitLabProfiles,
    CodebergProfiles,
    HackerNewsProfiles,
    KeybaseProfiles,
    BlueskyProfiles,
    MastodonSocialProfiles,
    DevProfiles,
)
