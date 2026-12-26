"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from omniosint.database.models.ai import AgentRun, AiCaseConsent, AiMessage, AiSession, AiToolCall
from omniosint.database.models.audit import AuditEvent
from omniosint.database.models.case import (
    AnalystNote,
    EvidenceReview,
    Finding,
    FindingEvidence,
    Indicator,
    Investigation,
    InvestigationEvidence,
    InvestigationMember,
    InvestigationScope,
)
from omniosint.database.models.collection import (
    CollectionJob,
    CollectionJobEvent,
    CollectionRequest,
    CollectionResult,
    Provider,
    ProviderUsage,
)
from omniosint.database.models.graph import (
    ConfidenceAssessment,
    EntityCandidate,
    GraphSnapshot,
    Relationship,
    RelationshipEvidence,
    RelationshipReview,
)
from omniosint.database.models.identity import (
    Permission,
    Role,
    User,
    UserSession,
    role_permissions,
    user_roles,
)
from omniosint.database.models.intel import Entity, Evidence, EvidenceSource, RawObject
from omniosint.database.models.monitoring import Alert, Watch, WatchRun
from omniosint.database.models.reporting import Report
from omniosint.database.models.scope import Scope, ScopeRule
from omniosint.database.models.search import SavedSearch, SearchHistoryEntry
from omniosint.database.models.system import ServiceInstance, SystemSetting
from omniosint.database.models.workflows import (
    Workflow,
    WorkflowRun,
    WorkflowRunStep,
    WorkflowVersion,
)

__all__ = [
    "AgentRun",
    "AiCaseConsent",
    "AiMessage",
    "AiSession",
    "AiToolCall",
    "Alert",
    "AnalystNote",
    "AuditEvent",
    "CollectionJob",
    "CollectionJobEvent",
    "CollectionRequest",
    "CollectionResult",
    "ConfidenceAssessment",
    "Entity",
    "EntityCandidate",
    "Evidence",
    "EvidenceReview",
    "EvidenceSource",
    "Finding",
    "FindingEvidence",
    "GraphSnapshot",
    "Indicator",
    "Investigation",
    "InvestigationEvidence",
    "InvestigationMember",
    "InvestigationScope",
    "Permission",
    "Provider",
    "ProviderUsage",
    "RawObject",
    "Relationship",
    "RelationshipEvidence",
    "RelationshipReview",
    "Report",
    "Role",
    "SavedSearch",
    "Scope",
    "ScopeRule",
    "SearchHistoryEntry",
    "ServiceInstance",
    "SystemSetting",
    "User",
    "UserSession",
    "Watch",
    "WatchRun",
    "Workflow",
    "WorkflowRun",
    "WorkflowRunStep",
    "WorkflowVersion",
    "role_permissions",
    "user_roles",
]
