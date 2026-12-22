/** Network Topology (/network-topology): internal networks found by authorised
 * discovery or imported, and the public infrastructure they reach. */
import { Upload } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router";

import { useCases } from "@/api/cases";
import { useScopes } from "@/api/queries";
import {
  useCaseTopology,
  useImportNetworkData,
  useInventory,
  useNetworks,
  useNetworkTopology,
} from "@/api/topology";
import type { ImportOut, InventoryItemOut, TopologyOut } from "@/api/types";
import { useCan } from "@/app/context";
import { TopologyCanvas } from "@/components/graph/TopologyCanvas";
import { Button } from "@/components/ui/button";
import {
  EmptyState,
  ErrorState,
  FormError,
  Notice,
} from "@/components/ui/feedback";
import { Field, Input, Select } from "@/components/ui/form";
import {
  Badge,
  DefinitionList,
  PageHeader,
  Panel,
  Skeleton,
} from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { formatDateTime } from "@/lib/format";
import { statusStyle } from "@/lib/graph";

const DEVICE_TYPES = [
  "router",
  "switch",
  "firewall",
  "server",
  "access_point",
  "endpoint",
] as const;
const FORMAT_HINTS: Record<string, string> = {
  lldpd_json:
    "lldpcli -f json show neighbors details (optionally after show chassis)",
  nmap_xml: "nmap ... -oX file.xml",
  cisco_cdp: "show cdp neighbors detail",
  cisco_lldp: "show lldp neighbors detail",
};

type Tab = "map" | "inventory" | "import";

export function TopologyPage() {
  const can = useCan();
  const [search, setSearch] = useSearchParams();
  const scopeId = search.get("network");
  const caseId = search.get("case");
  const tab = (search.get("tab") as Tab | null) ?? "map";
  const readable = can("evidence:read");

  function choose(next: Record<string, string | null>) {
    const params = new URLSearchParams(search);
    for (const [key, value] of Object.entries(next)) {
      if (value === null) params.delete(key);
      else params.set(key, value);
    }
    setSearch(params, { replace: true });
  }

  return (
    <>
      <PageHeader
        title="Network Topology"
        description="Internal networks discovered inside approved scopes or imported from devices, and the public infrastructure they reach. Only links a source reported are drawn."
      />
      {!readable ? (
        <Notice tone="warn">
          Your role cannot read evidence, so no topology can be shown.
        </Notice>
      ) : (
        <div className="space-y-4">
          <Chooser scopeId={scopeId} caseId={caseId} onChoose={choose} />
          {scopeId || caseId ? (
            <>
              <nav
                aria-label="Topology views"
                className="flex gap-1 border-b border-line"
              >
                {(
                  [
                    ["map", "Map"],
                    ...(scopeId ? ([["inventory", "Inventory"]] as const) : []),
                    ...(scopeId ? ([["import", "Import"]] as const) : []),
                  ] as Array<readonly [Tab, string]>
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    aria-current={tab === key ? "page" : undefined}
                    className={
                      tab === key
                        ? "border-b-2 border-accent px-3 py-1.5 text-sm text-fg"
                        : "px-3 py-1.5 text-sm text-fg-muted hover:text-fg"
                    }
                    onClick={() => choose({ tab: key })}
                  >
                    {label}
                  </button>
                ))}
              </nav>
              {tab === "inventory" && scopeId ? (
                <InventoryView scopeId={scopeId} />
              ) : tab === "import" && scopeId ? (
                <ImportForm scopeId={scopeId} />
              ) : scopeId ? (
                <NetworkMap scopeId={scopeId} />
              ) : caseId ? (
                <CaseMap caseId={caseId} />
              ) : null}
            </>
          ) : (
            <About />
          )}
        </div>
      )}
    </>
  );
}

function About() {
  return (
    <Panel title="How networks get here">
      <ul className="list-disc space-y-1 pl-5 text-sm text-fg-muted">
        <li>
          Run discovery from Universal Search in active mode with a discovery
          scope: Nmap host discovery and TCP connect scans (with the Nmap you
          installed) and read-only SNMP. Each job runs only inside the scope, on
          the ports it permits, after approval.
        </li>
        <li>
          Or import a file exported from a device or a scan you ran: lldpd JSON,
          Nmap XML, or Cisco CDP/LLDP text.
        </li>
        <li>
          Internal addresses and devices belong to the scope they were found in,
          so the same private address in two networks is never one entity, and a
          private device is never confused with a public host.
        </li>
      </ul>
    </Panel>
  );
}

function Chooser({
  scopeId,
  caseId,
  onChoose,
}: {
  scopeId: string | null;
  caseId: string | null;
  onChoose: (next: Record<string, string | null>) => void;
}) {
  const can = useCan();
  const networks = useNetworks();
  const scopes = useScopes(can("scopes:read"));
  const cases = useCases({ sort: "updated", limit: 50 }, can("cases:read"));
  const choices = useMemo(() => {
    const found = new Map<string, string>();
    for (const item of networks.data?.items ?? [])
      found.set(item.scope_id, item.name ?? item.scope_id);
    for (const scope of scopes.data?.items ?? []) {
      if (
        scope.mode !== "passive" &&
        scope.status === "active" &&
        !found.has(scope.id)
      ) {
        found.set(scope.id, `${scope.name} (nothing recorded yet)`);
      }
    }
    return [...found.entries()];
  }, [networks.data, scopes.data]);

  return (
    <Panel bodyClassName="flex flex-wrap items-end gap-4">
      <Field label="Internal network (scope)">
        {(props) => (
          <Select
            {...props}
            value={scopeId ?? ""}
            onChange={(event) =>
              onChoose({
                network: event.target.value || null,
                case: null,
                tab: null,
              })
            }
          >
            <option value="">Choose a network…</option>
            {choices.map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </Select>
        )}
      </Field>
      {can("cases:read") ? (
        <Field label="Or an investigation's infrastructure">
          {(props) => (
            <Select
              {...props}
              value={caseId ?? ""}
              onChange={(event) =>
                onChoose({
                  case: event.target.value || null,
                  network: null,
                  tab: null,
                })
              }
            >
              <option value="">Choose an investigation…</option>
              {(cases.data?.items ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {item.case_ref} {item.title}
                </option>
              ))}
            </Select>
          )}
        </Field>
      ) : null}
      {networks.isError ? (
        <ErrorState
          error={networks.error}
          onRetry={() => void networks.refetch()}
        />
      ) : null}
    </Panel>
  );
}

function NetworkMap({ scopeId }: { scopeId: string }) {
  const [includePublic, setIncludePublic] = useState(true);
  const topology = useNetworkTopology(scopeId, includePublic);
  return (
    <TopologyView
      query={topology}
      includePublic={includePublic}
      onIncludePublic={setIncludePublic}
      title="Network topology"
    />
  );
}

function CaseMap({ caseId }: { caseId: string }) {
  const [includePublic, setIncludePublic] = useState(true);
  const topology = useCaseTopology(caseId, includePublic);
  return (
    <TopologyView
      query={topology}
      includePublic={includePublic}
      onIncludePublic={setIncludePublic}
      title="Investigation infrastructure"
      caseId={caseId}
    />
  );
}

function TopologyView({
  query,
  includePublic,
  onIncludePublic,
  title,
  caseId,
}: {
  query: ReturnType<typeof useNetworkTopology>;
  includePublic: boolean;
  onIncludePublic: (value: boolean) => void;
  title: string;
  caseId?: string;
}) {
  const [selected, setSelected] = useState<string | null>(null);
  if (query.isPending) return <Skeleton className="h-64" />;
  if (query.isError)
    return (
      <ErrorState error={query.error} onRetry={() => void query.refetch()} />
    );
  const topology = query.data;
  const graph = topology.graph;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2" aria-label="Zones">
          {topology.zones.map((zone) => (
            <Badge
              key={zone.id}
              tone={
                zone.kind === "internet"
                  ? "accent"
                  : zone.kind === "internal"
                    ? "ok"
                    : "neutral"
              }
            >
              {zone.label}: {zone.nodes}
            </Badge>
          ))}
        </div>
        <label className="flex items-center gap-2 text-sm text-fg">
          <input
            type="checkbox"
            checked={includePublic}
            onChange={(event) => onIncludePublic(event.target.checked)}
          />
          Include public infrastructure
        </label>
      </div>
      {graph.notes.map((note) => (
        <Notice key={note}>{note}</Notice>
      ))}
      {graph.truncated ? (
        <Notice tone="warn">
          The topology is larger than one view shows; some nodes were left out.
        </Notice>
      ) : null}
      {graph.nodes.length ? (
        <div className="grid gap-3 lg:grid-cols-[1fr_320px]">
          <TopologyCanvas
            topology={topology}
            onSelectNode={setSelected}
            onClear={() => setSelected(null)}
            label={`${title}: ${graph.nodes.length} nodes and ${graph.edges.length} links in ${topology.zones.length} zones`}
          />
          <NodeDetails topology={topology} nodeId={selected} caseId={caseId} />
        </div>
      ) : (
        <EmptyState title="Nothing to draw yet">
          Run an approved discovery job in the scope, or import a file from the
          Import tab.
        </EmptyState>
      )}
      <LinksTable topology={topology} />
    </div>
  );
}

function NodeDetails({
  topology,
  nodeId,
  caseId,
}: {
  topology: TopologyOut;
  nodeId: string | null;
  caseId?: string;
}) {
  const node = topology.graph.nodes.find((item) => item.id === nodeId);
  if (!node) {
    return (
      <Panel title="Details">
        <p className="text-sm text-fg-muted">
          Select a node to see what it is and which zone it is in.
        </p>
      </Panel>
    );
  }
  const zone = topology.zones.find(
    (item) => item.id === topology.node_zones[node.id],
  );
  const links = topology.graph.edges.filter(
    (edge) => edge.source === node.id || edge.target === node.id,
  );
  return (
    <Panel title={node.label}>
      <DefinitionList
        items={[
          ["Type", node.type.replaceAll("_", " ")],
          ["Zone", zone?.label ?? "Outside any network"],
          [
            "Key",
            <span className="break-all font-mono text-xs">{node.key}</span>,
          ],
          ["Links", links.length],
          ["Last seen", formatDateTime(node.last_seen)],
        ]}
      />
      <div className="mt-3 flex flex-wrap gap-3 text-sm">
        <Link
          className="text-accent hover:underline"
          to={`/graph?entity=${node.id}`}
        >
          Open in the relationship graph
        </Link>
        {node.type === "ip_address" ? (
          <Link
            className="text-accent hover:underline"
            to={`/infrastructure/${node.id}`}
          >
            Address profile
          </Link>
        ) : null}
        {caseId ? (
          <Link
            className="text-accent hover:underline"
            to={`/investigations/${caseId}/graph`}
          >
            Case graph
          </Link>
        ) : null}
      </div>
    </Panel>
  );
}

/** The same links as the map, as a table: readable without the drawing. */
function LinksTable({ topology }: { topology: TopologyOut }) {
  const nodes = new Map(topology.graph.nodes.map((node) => [node.id, node]));
  if (!topology.graph.edges.length) return null;
  return (
    <Panel
      title="Links"
      description="Each link is a relationship a source reported, with its status."
    >
      <div className="overflow-x-auto">
        <Table>
          <THead>
            <TR>
              <TH>From</TH>
              <TH>Relationship</TH>
              <TH>To</TH>
              <TH>Status</TH>
              <TH>Sources</TH>
            </TR>
          </THead>
          <TBody>
            {topology.graph.edges.map((edge) => (
              <TR key={edge.id}>
                <TD className="break-all">
                  {nodes.get(edge.source)?.label ?? edge.source}
                </TD>
                <TD>{edge.label}</TD>
                <TD className="break-all">
                  {nodes.get(edge.target)?.label ?? edge.target}
                </TD>
                <TD>
                  <Badge tone={statusStyle(edge.status).tone}>
                    {statusStyle(edge.status).label}
                  </Badge>
                </TD>
                <TD className="text-xs text-fg-muted">
                  {edge.sources.join(", ")}
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </div>
    </Panel>
  );
}

function detail(item: InventoryItemOut, key: string): unknown {
  return (item as Record<string, unknown>)[key];
}

function list(value: unknown): string {
  return Array.isArray(value) && value.length ? value.join(", ") : "—";
}

function InventoryView({ scopeId }: { scopeId: string }) {
  const inventory = useInventory(scopeId);
  if (inventory.isPending) return <Skeleton className="h-64" />;
  if (inventory.isError)
    return (
      <ErrorState
        error={inventory.error}
        onRetry={() => void inventory.refetch()}
      />
    );
  const data = inventory.data;
  return (
    <div className="space-y-4">
      {data.notes.map((note) => (
        <Notice key={note}>{note}</Notice>
      ))}
      <Panel
        title={`Devices (${data.devices.length})`}
        description="Routers, switches and other devices, as their own reports or their neighbours describe them."
      >
        {data.devices.length ? (
          <div className="overflow-x-auto">
            <Table>
              <THead>
                <TR>
                  <TH>Device</TH>
                  <TH>Type</TH>
                  <TH>Addresses</TH>
                  <TH>Description</TH>
                  <TH>Sources</TH>
                  <TH>Last seen</TH>
                </TR>
              </THead>
              <TBody>
                {data.devices.map((item) => (
                  <TR key={item.entity_id}>
                    <TD>
                      <Link
                        className="text-accent hover:underline"
                        to={`/graph?entity=${item.entity_id}`}
                      >
                        {item.label}
                      </Link>
                    </TD>
                    <TD>
                      {item.type.replaceAll("_", " ")}
                      {detail(item, "type_basis") ? (
                        <span className="block text-xs text-fg-subtle">
                          from {String(detail(item, "type_basis"))}
                        </span>
                      ) : null}
                    </TD>
                    <TD className="font-mono text-xs">
                      {list(detail(item, "addresses"))}
                    </TD>
                    <TD
                      className="max-w-xs truncate text-xs"
                      title={String(detail(item, "description") ?? "")}
                    >
                      {String(
                        detail(item, "description") ??
                          detail(item, "platform") ??
                          "—",
                      )}
                    </TD>
                    <TD className="text-xs text-fg-muted">
                      {item.sources.join(", ")}
                    </TD>
                    <TD className="text-xs">
                      {formatDateTime(item.last_seen)}
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </div>
        ) : (
          <p className="text-sm text-fg-muted">No device recorded.</p>
        )}
      </Panel>
      <Panel
        title={`Hosts (${data.hosts.length})`}
        description="Addresses that answered a scan. Open ports are those of the latest scan of each host."
      >
        {data.hosts.length ? (
          <div className="overflow-x-auto">
            <Table>
              <THead>
                <TR>
                  <TH>Address</TH>
                  <TH>MAC</TH>
                  <TH>Open ports</TH>
                  <TH>Ports as of</TH>
                  <TH>Sources</TH>
                </TR>
              </THead>
              <TBody>
                {data.hosts.map((item) => (
                  <TR key={item.entity_id}>
                    <TD className="font-mono text-xs">
                      <Link
                        className="text-accent hover:underline"
                        to={`/infrastructure/${item.entity_id}`}
                      >
                        {item.label}
                      </Link>
                      {detail(item, "public") ? (
                        <Badge tone="accent">public</Badge>
                      ) : null}
                    </TD>
                    <TD className="font-mono text-xs">
                      {String(detail(item, "mac") ?? "—")}
                      {detail(item, "mac_vendor") ? (
                        <span className="block text-fg-subtle">
                          {String(detail(item, "mac_vendor"))}
                        </span>
                      ) : null}
                    </TD>
                    <TD className="font-mono text-xs">
                      {list(detail(item, "open_ports"))}
                    </TD>
                    <TD className="text-xs">
                      {formatDateTime(
                        detail(item, "ports_as_of") as string | null,
                      )}
                    </TD>
                    <TD className="text-xs text-fg-muted">
                      {item.sources.join(", ")}
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </div>
        ) : (
          <p className="text-sm text-fg-muted">No host recorded.</p>
        )}
      </Panel>
      <Panel
        title={`Segments (${data.segments.length})`}
        description="Networks that devices reported an interface in."
      >
        {data.segments.length ? (
          <ul className="space-y-1 font-mono text-sm">
            {data.segments.map((item) => (
              <li key={item.key}>{item.label}</li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-fg-muted">No segment recorded.</p>
        )}
      </Panel>
      {data.scans.length ? (
        <Panel
          title="Scans"
          description="A scan that found nothing is recorded too: absence in one scan is not proof a host does not exist."
        >
          <ul className="space-y-1 text-sm">
            {data.scans.map((scan) => (
              <li key={scan.evidence_id}>
                <span className="font-mono text-xs">{scan.target}</span> ·{" "}
                {scan.technique ?? "scan"} · {scan.hosts_up ?? "?"} up ·{" "}
                {formatDateTime(scan.at)}
              </li>
            ))}
          </ul>
        </Panel>
      ) : null}
    </div>
  );
}

function ImportForm({ scopeId }: { scopeId: string }) {
  const can = useCan();
  const upload = useImportNetworkData();
  const cases = useCases({ sort: "updated", limit: 50 }, can("cases:read"));
  const [file, setFile] = useState<File | null>(null);
  const [format, setFormat] = useState("");
  const [deviceName, setDeviceName] = useState("");
  const [deviceType, setDeviceType] = useState("");
  const [caseId, setCaseId] = useState("");
  const [result, setResult] = useState<ImportOut | null>(null);

  if (!can("collection:run")) {
    return (
      <Notice tone="warn">
        Importing network data needs the collection:run permission.
      </Notice>
    );
  }

  function send(event: FormEvent) {
    event.preventDefault();
    if (!file) return;
    setResult(null);
    upload.mutate(
      {
        scopeId,
        file,
        format,
        deviceName,
        deviceType,
        investigationId: caseId,
      },
      { onSuccess: setResult },
    );
  }

  return (
    <Panel
      title="Import network data"
      description="The file is kept encrypted as evidence in this scope's network. Nothing is contacted, and nothing in the file is run."
    >
      <form onSubmit={send} className="grid gap-3 md:grid-cols-2">
        <label className="block text-sm text-fg md:col-span-2">
          File
          <input
            type="file"
            accept=".json,.xml,.txt,.log"
            aria-label="Network data file"
            className="mt-1 block w-full text-sm text-fg-muted file:mr-3 file:rounded file:border file:border-line file:bg-surface-2 file:px-2 file:py-1 file:text-fg"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
          />
        </label>
        <Field
          label="Format"
          hint={format ? FORMAT_HINTS[format] : "Detected from the content."}
        >
          {(props) => (
            <Select
              {...props}
              value={format}
              onChange={(event) => setFormat(event.target.value)}
            >
              <option value="">Detect</option>
              <option value="lldpd_json">lldpd JSON</option>
              <option value="nmap_xml">Nmap XML</option>
              <option value="cisco_cdp">Cisco show cdp neighbors detail</option>
              <option value="cisco_lldp">
                Cisco show lldp neighbors detail
              </option>
            </Select>
          )}
        </Field>
        <Field
          label="Investigation"
          optional
          hint="The scope must be attached to it."
        >
          {(props) => (
            <Select
              {...props}
              value={caseId}
              onChange={(event) => setCaseId(event.target.value)}
            >
              <option value="">None</option>
              {(cases.data?.items ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {item.case_ref} {item.title}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field
          label="Device the table came from"
          optional
          hint="Needed when the file does not name it."
        >
          {(props) => (
            <Input
              {...props}
              value={deviceName}
              maxLength={200}
              onChange={(event) => setDeviceName(event.target.value)}
            />
          )}
        </Field>
        <Field label="Device type" optional hint="Recorded as your statement.">
          {(props) => (
            <Select
              {...props}
              value={deviceType}
              onChange={(event) => setDeviceType(event.target.value)}
            >
              <option value="">Not stated</option>
              {DEVICE_TYPES.map((type) => (
                <option key={type} value={type}>
                  {type.replace("_", " ")}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <div className="md:col-span-2 space-y-2">
          <Button
            type="submit"
            variant="primary"
            icon={<Upload className="size-4" />}
            loading={upload.isPending}
            disabled={!file}
          >
            Import file
          </Button>
          <FormError
            error={upload.error}
            fields={["device", "device_type", "scope_id", "file"]}
          />
          {result ? (
            <Notice
              tone={result.warnings.length ? "warn" : "info"}
              title="Imported"
            >
              {result.format}: {result.evidence_count} records, {result.devices}{" "}
              device(s), {result.hosts} host(s), {result.neighbours} neighbour
              entries.
              {result.warnings.map((warning) => (
                <span key={warning} className="block">
                  {warning}
                </span>
              ))}
            </Notice>
          ) : null}
        </div>
      </form>
    </Panel>
  );
}
