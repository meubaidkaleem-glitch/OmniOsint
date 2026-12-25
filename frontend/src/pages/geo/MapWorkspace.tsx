/** The geospatial workspace: locations in the evidence on a map, each with how
 * approximate it is and where it came from. Nothing is tracked live. */
import { MapPin, Search } from "lucide-react";
import { lazy, Suspense, useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router";

import { useCases } from "@/api/cases";
import { useGeoSettings, useMapPoints, usePlaceSearch, type MapLayer } from "@/api/geo";
import type { MapPointOut, PlaceOut } from "@/api/types";
import { useCan } from "@/app/context";
import type { Focus } from "@/components/map/EvidenceMap";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox, Field, Input, Select } from "@/components/ui/form";
import { Badge, DefinitionList, Panel, Skeleton } from "@/components/ui/surface";
import { formatDateTime } from "@/lib/format";
import { LAYERS, LAYER_BY_KEY, radiusLabel } from "@/lib/geo";
import { profilePath } from "@/lib/intelligence";

// Leaflet loads with the map, not with the rest of the interface.
const EvidenceMap = lazy(() =>
  import("@/components/map/EvidenceMap").then((module) => ({ default: module.EvidenceMap })),
);

export function MapWorkspace() {
  const can = useCan();
  const settings = useGeoSettings();
  const cases = useCases({ sort: "updated", limit: 50 }, can("cases:read"));
  const [caseId, setCaseId] = useState("");
  const [layers, setLayers] = useState<MapLayer[]>(LAYERS.map((layer) => layer.key));
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const filter = useMemo(() => ({ caseId, layers, since, until }), [caseId, layers, since, until]);
  const points = useMapPoints(filter);
  const [selected, setSelected] = useState<MapPointOut | null>(null);
  const [focus, setFocus] = useState<Focus | null>(null);
  const items = useMemo(() => (layers.length ? (points.data?.items ?? []) : []), [layers, points.data]);
  const counts = useMemo(() => {
    const found: Record<string, number> = {};
    for (const point of items) found[point.layer] = (found[point.layer] ?? 0) + 1;
    return found;
  }, [items]);

  function toggle(layer: MapLayer, on: boolean) {
    setSelected(null);
    setLayers((current) => (on ? [...current, layer] : current.filter((item) => item !== layer)));
  }

  return (
    <div className="space-y-4">
      {settings.data ? (
        <Notice tone={settings.data.tiles.enabled ? "info" : "warn"} title={settings.data.tiles.enabled ? "Map tiles" : "No map tiles"}>
          {settings.data.tiles.note}
        </Notice>
      ) : null}
      <Panel bodyClassName="flex flex-wrap items-end gap-4">
        <Field label="Investigation">
          {(props) => (
            <Select
              {...props}
              value={caseId}
              onChange={(event) => {
                setSelected(null);
                setCaseId(event.target.value);
              }}
            >
              <option value="">All the evidence you can see</option>
              {(cases.data?.items ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {item.case_ref} {item.title}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label="From" optional>
          {(props) => <Input {...props} type="date" value={since} onChange={(event) => setSince(event.target.value)} />}
        </Field>
        <Field label="To" optional>
          {(props) => <Input {...props} type="date" value={until} onChange={(event) => setUntil(event.target.value)} />}
        </Field>
        <fieldset className="flex flex-wrap gap-4">
          <legend className="sr-only">Layers</legend>
          {LAYERS.map((layer) => (
            <Checkbox
              key={layer.key}
              checked={layers.includes(layer.key)}
              onChange={(event) => toggle(layer.key, event.target.checked)}
              label={
                <span className="inline-flex items-center gap-1.5">
                  <span aria-hidden className="inline-block size-2.5 rounded-full" style={{ background: layer.colour }} />
                  {layer.label} ({counts[layer.key] ?? 0})
                </span>
              }
            />
          ))}
        </fieldset>
      </Panel>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,1fr)]">
        <div className="space-y-2">
          {settings.isPending ? (
            <Skeleton className="h-[560px]" />
          ) : settings.isError ? (
            <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />
          ) : (
            <Suspense fallback={<Skeleton className="h-[560px]" />}>
              <EvidenceMap
                points={items}
                tiles={settings.data.tiles}
                selectedId={selected?.id ?? null}
                onSelect={setSelected}
                focus={focus}
              />
            </Suspense>
          )}
          {points.isError ? <ErrorState error={points.error} onRetry={() => void points.refetch()} /> : null}
          {points.data?.truncated ? (
            <Notice tone="warn">Only the newest {points.data.items.length} locations are drawn. Narrow the investigation or dates to see the rest.</Notice>
          ) : null}
          {points.data && !items.length ? (
            <p className="text-sm text-fg-muted">
              No locations match. Locations come from images with GPS coordinates, IP addresses that were looked up, and
              coordinates you investigated.
            </p>
          ) : null}
        </div>
        <aside className="space-y-4">
          <PointDetails point={selected} />
          {settings.data ? <PlaceSearch enabled={settings.data.place_search} note={settings.data.place_search_note} onFound={setFocus} /> : null}
          <Panel title="Reading the map">
            <ul className="list-disc space-y-1 pl-5 text-sm text-fg-muted">
              {LAYERS.map((layer) => (
                <li key={layer.key}>
                  <span className="text-fg">{layer.label}:</span> {layer.help}
                </li>
              ))}
              {(settings.data?.notes ?? points.data?.notes ?? []).map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          </Panel>
        </aside>
      </div>
    </div>
  );
}

function PointDetails({ point }: { point: MapPointOut | null }) {
  if (!point) {
    return (
      <Panel title="Location">
        <p className="text-sm text-fg-muted">Choose a point on the map to see where it came from.</p>
      </Panel>
    );
  }
  const layer = LAYER_BY_KEY[point.layer as MapLayer];
  const profile = profilePath({ id: point.entity_id, type: point.entity_type });
  return (
    <Panel title={point.label} description={layer?.label}>
      <div className="space-y-3">
        <DefinitionList
          items={[
            ["About", profile ? <Link className="break-all text-accent hover:underline" to={profile}>{point.subject}</Link> : <span className="break-all">{point.subject}</span>],
            ["Coordinates", `${point.latitude.toFixed(5)}, ${point.longitude.toFixed(5)}`],
            ["Precision", radiusLabel(point)],
            ["Time", point.time ? `${formatDateTime(point.time)} (${point.time_basis})` : `Not stated (${point.time_basis})`],
            ["Source", point.source],
          ]}
        />
        <Notice tone="warn">{point.caveat}</Notice>
        <div className="flex flex-wrap gap-2">
          <Link className="text-sm text-accent hover:underline" to={`/search/evidence/${point.id}`}>
            Open the evidence
          </Link>
          {point.investigation_id ? <Badge>In an investigation</Badge> : null}
        </div>
      </div>
    </Panel>
  );
}

/** A place's bounding box, or a small one around its point. */
export function placeBox(place: PlaceOut): readonly [number, number, number, number] {
  const [south, north, west, east] = place.bounding_box ?? [];
  if (south !== undefined && north !== undefined && west !== undefined && east !== undefined) {
    return [south, north, west, east];
  }
  return [place.latitude - 0.01, place.latitude + 0.01, place.longitude - 0.01, place.longitude + 0.01];
}

function PlaceSearch({ enabled, note, onFound }: { enabled: boolean; note: string; onFound: (focus: Focus) => void }) {
  const can = useCan();
  const search = usePlaceSearch();
  const [text, setText] = useState("");

  function send(event: FormEvent) {
    event.preventDefault();
    if (text.trim().length >= 2) search.mutate(text.trim());
  }

  return (
    <Panel title="Go to a place" description={note}>
      {!enabled ? null : !can("collection:run") ? (
        <p className="text-sm text-fg-muted">Searching for a place needs the collection:run permission.</p>
      ) : (
        <div className="space-y-2">
          <form onSubmit={send} className="flex gap-2">
            <Input aria-label="Place name" placeholder="A town, street or landmark" value={text} maxLength={200} onChange={(event) => setText(event.target.value)} />
            <Button type="submit" icon={<Search className="size-4" />} loading={search.isPending} disabled={text.trim().length < 2}>
              Find
            </Button>
          </form>
          <FormError error={search.error} />
          {search.data ? (
            search.data.items.length ? (
              <ul className="space-y-1 text-sm">
                {search.data.items.map((place, index) => (
                  <li key={`${place.latitude},${place.longitude},${index}`}>
                    <button
                      type="button"
                      className="flex items-start gap-1.5 text-left text-accent hover:underline"
                      onClick={() => {
                        onFound({ box: placeBox(place), key: Date.now() });
                      }}
                    >
                      <MapPin className="mt-0.5 size-3.5 shrink-0" />
                      {place.display_name ?? place.name}
                    </button>
                  </li>
                ))}
                <li className="text-xs text-fg-subtle">{search.data.attribution}</li>
              </ul>
            ) : (
              <p className="text-sm text-fg-muted">No place found.</p>
            )
          ) : null}
        </div>
      )}
    </Panel>
  );
}
