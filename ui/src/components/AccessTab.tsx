import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type ItemAccessType } from "../lib/api";
import { accountPath, classLabel, classTone } from "../lib/access";
import { Badge } from "./ui";
import { PreviewBadge } from "./CryptoBadges";

// W43-14: who can act on one item, as a section of the certificate and key
// detail pages. Accounts are the ones Kryptkeeper uses; roles are the console's.
export function AccessTab({ type, id }: { type: ItemAccessType; id: string }) {
  const q = useQuery({
    queryKey: ["access-item", type, id],
    queryFn: () => api.itemAccess(type, id),
    retry: false,
    enabled: id !== "",
  });
  const d = q.data?.data;
  const accounts = d?.accounts ?? [];
  const roles = d?.roles ?? [];

  return (
    <section aria-label="Access" className="space-y-3 text-sm">
      <h3 className="flex flex-wrap items-center gap-2 font-medium text-foreground">
        Access <PreviewBadge />
      </h3>
      {q.isLoading ? (
        <p className="text-muted-foreground">Reading access…</p>
      ) : q.error ? (
        <p role="alert" className="text-state-over">
          Access could not be read for this item.
        </p>
      ) : (
        <>
          <div>
            <div className="text-xs uppercase tracking-wide text-muted-foreground">
              Automation accounts
            </div>
            {accounts.length === 0 ? (
              <p className="mt-1 text-muted-foreground">
                No automation account reaches this item.
              </p>
            ) : (
              <ul className="mt-1 space-y-1">
                {accounts.map((a) => (
                  <li
                    key={`${a.credential_id}-${a.target_id ?? ""}`}
                    className="flex flex-wrap items-center gap-2"
                  >
                    <Link
                      to={accountPath(a.credential_id)}
                      className="text-primary hover:underline"
                    >
                      {a.name}
                    </Link>
                    {a.privilege_class ? (
                      <Badge tone={classTone(a.privilege_class)}>
                        {classLabel(a.privilege_class)}
                      </Badge>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div>
            <div className="text-xs uppercase tracking-wide text-muted-foreground">
              Roles
            </div>
            {roles.length === 0 ? (
              <p className="mt-1 text-muted-foreground">No role grants access to this item.</p>
            ) : (
              <ul className="mt-1 space-y-1">
                {roles.map((r) => (
                  <li key={r.role}>
                    <span className="font-medium text-foreground">{r.role}</span>
                    <span className="text-muted-foreground">
                      {" "}· {r.user_count} {r.user_count === 1 ? "user" : "users"}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}
