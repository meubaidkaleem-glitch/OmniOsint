"""What each relationship type means.

Providers name the relation of every entity an observation mentions
(``RelatedEntity.relation``); analysts can assert a small set of their own.
Each type has a reading in both directions, so an edge can be described from
either end. Types not listed here are still shown, under their own name.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RelationType:
    name: str
    label: str
    inverse: str
    # A provider's inference rather than something it observed: such an edge
    # stays a candidate however many sources report it.
    inferred: bool = False
    analyst: bool = False
    description: str = ""


_TYPES = (
    RelationType("resolves_to", "resolves to", "is resolved from"),
    RelationType("resolved_to", "resolved to (historically)", "was resolved from"),
    RelationType("alias_of", "is an alias of", "has the alias"),
    RelationType("mail_exchanger", "has the mail exchanger", "is the mail exchanger of"),
    RelationType("nameserver", "has the name server", "is a name server of"),
    RelationType("reverse_dns", "has the reverse name", "is the reverse name of"),
    RelationType("spf_include", "includes in SPF", "is included in the SPF of"),
    RelationType("registrar", "is registered through", "is the registrar of"),
    RelationType("registrant", "is registered to", "is the registrant of"),
    RelationType("within_network", "is within the network", "contains"),
    RelationType("network_holder", "is held by", "holds"),
    RelationType("origin_as", "is routed by", "routes"),
    RelationType("as_holder", "is held by", "holds the AS"),
    RelationType("announced_in", "is announced in", "covers"),
    RelationType("originated_by", "is originated by", "originates"),
    RelationType("announces", "announces", "is announced by"),
    RelationType("announced_by", "is announced by", "announces"),
    RelationType("certificate", "has the certificate", "is a certificate of"),
    RelationType("presented", "presented the certificate", "was presented by"),
    RelationType("named_in_certificate", "shares a certificate with the name", "is named with"),
    RelationType("shares_certificate", "shares a certificate with", "shares a certificate with"),
    RelationType("subdomain_seen", "has the subdomain", "is a subdomain seen under"),
    RelationType("found_for_domain", "was found for", "has the asset"),
    RelationType(
        "reported_vulnerability",
        "may be vulnerable to",
        "may affect",
        inferred=True,
        description=(
            "A provider's inference from product and version banners; the vulnerability "
            "is not verified."
        ),
    ),
    RelationType(
        "candidate_account",
        "may have the account",
        "may be an account of",
        inferred=True,
        description="The same username exists on the site; that does not show one owner.",
    ),
    RelationType("direct_parent", "has the direct parent", "is the direct parent of"),
    RelationType("ultimate_parent", "has the ultimate parent", "is the ultimate parent of"),
    RelationType("succeeded_by", "was succeeded by", "succeeded"),
    RelationType(
        "name_matches",
        "has a registered name matching",
        "has a name matched by",
        inferred=True,
        description="A registry entry whose name matches the text; not the same organisation.",
    ),
    RelationType(
        "mentioned_in",
        "is named in the article",
        "names",
        inferred=True,
        description="The name appears in the article, which may be about another with that name.",
    ),
    RelationType("authored_by", "lists as an author", "is listed as an author of"),
    RelationType("lists_work", "lists the work", "is listed in the record of"),
    RelationType("linked_from_profile", "links from its profile to", "is linked from the profile"),
    RelationType("keybase_signed_proof", "has a signed proof at", "is a signed proof of"),
    RelationType("affected_by", "is affected by", "affects"),
    RelationType("affects", "affects", "is affected by"),
    RelationType("found_in_sbom", "was found in the SBOM", "lists"),
    RelationType("component", "has the component", "is a component of"),
    RelationType("listed_in_sbom", "is listed in the SBOM", "lists"),
    RelationType("depends_on", "depends on", "is a dependency of"),
    RelationType(
        "number_range_holder",
        "is in a number range allocated to",
        "was allocated the number range of",
        inferred=True,
        description=(
            "The carrier the number's range was allocated to; the number may have been "
            "ported to another carrier."
        ),
    ),
    # Cloud attribution and network topology (Phase 8).
    RelationType(
        "cloud_range",
        "is in an address range published by",
        "publishes the address range of",
        description=(
            "The operator lists the address in its own published ranges. It says nothing "
            "about which of the operator's customers uses the address."
        ),
    ),
    RelationType(
        "has_address",
        "has the address",
        "is an address of",
        description="The device reported the address on one of its interfaces.",
    ),
    RelationType(
        "attached_to",
        "is attached to the segment",
        "has the attached device",
        description="The device reported an interface address in this network.",
    ),
    RelationType(
        "arp_neighbor",
        "has seen in its ARP table",
        "was seen in the ARP table of",
        description="The address was in the device's ARP cache: it was recently on a shared "
        "segment. It is not a physical link.",
    ),
    RelationType(
        "lldp_neighbor",
        "has the LLDP neighbour",
        "is an LLDP neighbour of",
        description="The device received LLDP advertisements from the neighbour on a port.",
    ),
    RelationType(
        "cdp_neighbor",
        "has the CDP neighbour",
        "is a CDP neighbour of",
        description="The device received CDP advertisements from the neighbour on a port.",
    ),
    RelationType("observed_alongside", "was observed alongside", "was observed alongside"),
    RelationType("probed_at", "was probed at", "was the probe target of"),
    # What a submitted image or document contains (Phase 9).
    RelationType(
        "mentions",
        "mentions",
        "is mentioned in",
        description="The identifier appears in the file's text: the file names it, nothing more.",
    ),
    RelationType("links_to", "links to", "is linked from"),
    RelationType(
        "message_from",
        "says it is from",
        "is the stated sender of",
        description="The message's From header, which the sender writes and can forge.",
    ),
    RelationType("message_to", "is addressed to", "is a stated recipient of"),
    RelationType("message_cc", "is copied to", "is a stated copy recipient of"),
    RelationType("message_reply_to", "asks for replies to", "is the stated reply address of"),
    RelationType(
        "received_from",
        "passed through",
        "relayed",
        description="An address in the message's Received lines. Only lines added by servers "
        "you trust are reliable; earlier ones can be forged.",
    ),
    RelationType("has_attachment", "has the attachment", "is attached to"),
    RelationType(
        "embedded_location",
        "states the location",
        "is the location stated in",
        description="Coordinates written into the file (EXIF GPS). They can be edited or "
        "wrong, and are not proof that anyone was there.",
    ),
    RelationType(
        "visually_similar_to",
        "looks similar to",
        "looks similar to",
        inferred=True,
        description="The images' perceptual hashes are close. Similar images are a lead to "
        "check, not proof that they show the same person, place or thing.",
    ),
    # Relationships that follow from the identifiers themselves.
    RelationType(
        "address_at",
        "is an address at",
        "receives mail for",
        description="The domain of an email address.",
    ),
    RelationType(
        "subdomain_of",
        "is a subdomain of",
        "has the subdomain",
        description="A name under a registrable domain.",
    ),
    RelationType("hosted_at", "is hosted at", "hosts", description="The host of a URL."),
    RelationType(
        "lookalike_domain",
        "has the registered lookalike",
        "is a lookalike of",
        inferred=True,
        description=(
            "A name made to look like the domain that exists in DNS. Says nothing about "
            "who registered it or why."
        ),
    ),
    # Relationships analysts assert.
    RelationType("associated_with", "is associated with", "is associated with", analyst=True),
    RelationType("owned_by", "is owned by", "owns", analyst=True),
    RelationType("operated_by", "is operated by", "operates", analyst=True),
    RelationType("used_by", "is used by", "uses", analyst=True),
    RelationType("contact_for", "is a contact for", "has the contact", analyst=True),
    RelationType("communicated_with", "communicated with", "communicated with", analyst=True),
    RelationType("hosts", "hosts", "is hosted by", analyst=True),
)

RELATION_TYPES: dict[str, RelationType] = {item.name: item for item in _TYPES}
ANALYST_RELATIONS: tuple[str, ...] = tuple(item.name for item in _TYPES if item.analyst)
STRUCTURAL_RELATIONS: tuple[str, ...] = ("address_at", "subdomain_of", "hosted_at")


def relation(name: str) -> RelationType:
    """The registered meaning of ``name``, or a neutral reading of an unknown one."""
    known = RELATION_TYPES.get(name)
    if known is not None:
        return known
    words = name.replace("_", " ")
    return RelationType(name, words, f"(inverse of) {words}")


def is_inferred(name: str) -> bool:
    return relation(name).inferred
