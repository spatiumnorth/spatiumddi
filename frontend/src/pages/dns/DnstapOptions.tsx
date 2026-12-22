import { Radio } from "lucide-react";
import { Field } from "@/components/ui/field";
import type { DnstapForm } from "./dnstapForm";

/**
 * dnstap for a BIND9 server group (#5974): the card on the Options tab. Off by
 * default; nothing leaves the DNS server unless a network target is chosen.
 */

const KINDS = [
  ["client", "Client (queries asking for recursion, which is most of them)"],
  ["auth", "Authoritative (queries without the recursion bit)"],
  ["resolver", "Resolver (named's own queries to other servers)"],
  ["forwarder", "Forwarder (queries sent to forwarders)"],
  ["update", "Dynamic updates"],
] as const;

export function DnstapCard({
  form,
  onChange,
  disabled,
  lockTitle,
  note,
}: {
  form: DnstapForm;
  onChange: (next: DnstapForm) => void;
  disabled: boolean;
  lockTitle?: string;
  note: React.ReactNode;
}) {
  const set = (patch: Partial<DnstapForm>) => onChange({ ...form, ...patch });
  const input =
    "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50";
  return (
    <div className="space-y-3 rounded-md border p-4" title={lockTitle}>
      <div className="flex items-center justify-between">
        <h4 className="flex items-center gap-2 text-sm font-medium">
          <Radio className="h-4 w-4 text-muted-foreground" /> dnstap
        </h4>
        <label className="flex cursor-pointer items-center gap-2 text-sm">
          <input
            type="checkbox"
            aria-label="Enable dnstap"
            className="h-4 w-4"
            disabled={disabled}
            checked={form.enabled}
            onChange={(e) => set({ enabled: e.target.checked })}
          />
          Enable
        </label>
      </div>
      {!form.enabled && (
        <p className="text-xs text-muted-foreground">
          A binary feed of queries and responses (BIND9), cheaper than query
          logging. The DNS agent reads it on the server, filters it and writes
          it to a file or sends it to your collector.
        </p>
      )}
      {note}
      {form.enabled && (
        <>
          <fieldset className="space-y-1">
            <legend className="text-xs font-medium text-muted-foreground">
              Messages
            </legend>
            {KINDS.map(([kind, label]) => (
              <label key={kind} className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  disabled={disabled}
                  checked={form.types.includes(kind)}
                  onChange={(e) =>
                    set({
                      types: e.target.checked
                        ? [...form.types, kind]
                        : form.types.filter((t) => t !== kind),
                    })
                  }
                />
                {label}
              </label>
            ))}
            {form.types.some((t) => t.includes("-")) && (
              <p className="text-xs text-muted-foreground">
                Also set through the API:{" "}
                {form.types.filter((t) => t.includes("-")).join(", ")}
              </p>
            )}
          </fieldset>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Send to">
              <select
                className={input}
                disabled={disabled}
                value={form.target}
                onChange={(e) =>
                  set({ target: e.target.value as DnstapForm["target"] })
                }
              >
                <option value="file">A file on the DNS server</option>
                <option value="tcp">A collector over TCP</option>
                <option value="syslog">Syslog (UDP)</option>
              </select>
            </Field>
            {form.target === "file" ? (
              <Field label="File format">
                <select
                  className={input}
                  disabled={disabled}
                  value={form.format}
                  onChange={(e) =>
                    set({ format: e.target.value as DnstapForm["format"] })
                  }
                >
                  <option value="json">JSON, one message a line</option>
                  <option value="dnstap">dnstap frames (dnstap-read)</option>
                </select>
              </Field>
            ) : (
              <>
                <Field label="Collector host">
                  <input
                    className={input}
                    disabled={disabled}
                    value={form.host}
                    onChange={(e) => set({ host: e.target.value })}
                    placeholder="siem.example.com"
                  />
                </Field>
                <Field label="Collector port">
                  <input
                    className={input}
                    type="number"
                    min={1}
                    max={65535}
                    disabled={disabled}
                    value={form.port}
                    onChange={(e) => set({ port: e.target.value })}
                    placeholder={form.target === "syslog" ? "514" : "required"}
                  />
                </Field>
              </>
            )}
            {form.target === "file" && (
              <>
                <Field label="File size (MB, 1-100)">
                  <input
                    className={input}
                    type="number"
                    min={1}
                    max={100}
                    disabled={disabled}
                    value={form.maxMb}
                    onChange={(e) => set({ maxMb: e.target.value })}
                  />
                </Field>
                <Field label="Files kept (1-10)">
                  <input
                    className={input}
                    type="number"
                    min={1}
                    max={10}
                    disabled={disabled}
                    value={form.keep}
                    onChange={(e) => set({ keep: e.target.value })}
                  />
                </Field>
              </>
            )}
            <Field label="Sample: keep 1 query in">
              <input
                className={input}
                type="number"
                min={1}
                disabled={disabled}
                value={form.sample}
                onChange={(e) => set({ sample: e.target.value })}
              />
            </Field>
            <Field label="Only these zones (blank = all)">
              <input
                className={input}
                disabled={disabled}
                value={form.zones}
                onChange={(e) => set({ zones: e.target.value })}
                placeholder="example.com, corp.example.com"
              />
            </Field>
          </div>
          <p className="text-xs text-muted-foreground">
            The records hold client addresses and the names they asked for.
            {form.target === "file"
              ? " The file is /var/log/named/dnstap.log inside the DNS server's container: old files are rotated away, and all of them are lost when the container is recreated, as on an upgrade."
              : " They are sent unencrypted from each DNS server in the group to this address, so it must be reachable from them."}{" "}
            The records of the first seconds after a configuration reload are
            not captured. Not available on the OpenShift (UBI) image.
          </p>
        </>
      )}
    </div>
  );
}
